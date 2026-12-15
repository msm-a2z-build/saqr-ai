"""WAF bypass: the technique engine that gets an authorized probe past a wall.

The rule this module is built on is the one honest testing stands on:

  * a bypass is claimed only when the evidence supports it — a blocked baseline,
    a control that proves the path works, and a variant that came through below
    400 where the baseline did not (`probe_differs` is that rule in code);
  * every variant names the technique that made it, so a hit traces back to the
    move that beat the wall, and the report can say what worked instead of
    "the scanner tried things";
  * the fetch is always the caller's gated fetch. This module never opens a
    socket, never resolves a host, never decides scope — the gate does.

Technique sets are per wall and composed: single-operator variants rarely beat
a tuned wall, two-layer composites are where bypasses live (see mutate.compose).
Cloudflare-specific playbooks cover header rotation, origin discovery from
passive data the run already holds, and payload warping; each is recorded as a
separate attempt with its own verdict, not one blob.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..payloads.mutate import WAF_STRATEGIES, compose, mutate
from .detect import probe_differs


@dataclass
class Attempt:
    """One bypass try: the technique, the variant, the verdict, the evidence."""
    technique: str
    variant: str
    status: int
    verdict: str          # bypassed | blocked | inconclusive
    note: str = ""

    def to_dict(self) -> dict:
        return {"technique": self.technique, "variant": self.variant,
                "status": self.status, "verdict": self.verdict, "note": self.note}


@dataclass
class BypassReport:
    """The whole run against one wall: attempts, verdicts, and what worked."""
    waf: str
    baseline_status: int
    control_status: int
    attempts: list = field(default_factory=list)      # [Attempt]
    bypassed: list = field(default_factory=list)      # [Attempt] verdict == bypassed

    @property
    def any_bypass(self) -> bool:
        return bool(self.bypassed)

    def to_dict(self) -> dict:
        return {"waf": self.waf, "baseline_status": self.baseline_status,
                "control_status": self.control_status,
                "any_bypass": self.any_bypass,
                "attempts": [a.to_dict() for a in self.attempts],
                "bypassed": [a.to_dict() for a in self.bypassed]}


HEADER_ROTATIONS = [
    # origin-style headers walls sometimes trust over the client's real address
    {"x-forwarded-for": "127.0.0.1"},
    {"x-forwarded-for": "10.0.0.1"},
    {"x-originating-ip": "127.0.0.1"},
    {"x-real-ip": "127.0.0.1"},
    {"client-ip": "127.0.0.1"},
    {"x-forwarded-host": "localhost"},
]

CLOUDFLARE_EXTRA_HEADERS = [
    # headers a direct-to-origin path or an allowed partner sends
    {"x-forwarded-proto": "https"},
    {"accept-language": "en-US,en;q=0.9"},
    {"sec-fetch-site": "same-origin", "sec-fetch-mode": "navigate",
     "sec-fetch-user": "?1", "sec-fetch-dest": "document"},
]


def _sep(url: str) -> str:
    return "&" if "?" in url else "?"


def attempt_bypasses(url: str, param: str, payload: str, waf_name: str,
                     fetch, *, baseline_status: int, control_status: int,
                     max_attempts: int = 30, compose_depth: int = 2) -> BypassReport:
    """Try to land `payload` in `param` past the wall, and report honestly.

    Every request goes through `fetch` — the run's gated fetch. No direct
    sockets, no scope decisions here. The report lists every attempt with its
    status and verdict; `bypassed` holds only the ones the evidence supports.
    """
    report = BypassReport(waf=waf_name, baseline_status=baseline_status,
                          control_status=control_status)
    target = f"{url}{_sep(url)}{param}="

    # 1. the unmutated payload first: the honest baseline attempt
    r = fetch("GET", target + payload)
    status = r.status if r.ok else 0
    report.attempts.append(Attempt("plain", payload, status,
                                   _verdict(status, baseline_status, control_status),
                                   "the payload as written, no warp"))
    if r.ok and probe_differs(status, baseline_status, control_status):
        report.bypassed.append(report.attempts[-1])

    # 2. single-operator warps per the wall's known strategy
    for m in mutate(payload, waf_name=waf_name, max_variants=12):
        r = fetch("GET", target + m.value)
        status = r.status if r.ok else 0
        a = Attempt(m.op, m.value, status,
                    _verdict(status, baseline_status, control_status), m.note)
        report.attempts.append(a)
        if r.ok and probe_differs(status, baseline_status, control_status):
            report.bypassed.append(a)
        if len(report.attempts) >= max_attempts:
            return report

    # 3. composed warps: two layers, where real bypasses live
    for m in compose(payload, waf_name=waf_name, depth=compose_depth,
                     max_variants=max(6, max_attempts - len(report.attempts))):
        r = fetch("GET", target + m.value)
        status = r.status if r.ok else 0
        a = Attempt(m.op, m.value, status,
                    _verdict(status, baseline_status, control_status), m.note)
        report.attempts.append(a)
        if r.ok and probe_differs(status, baseline_status, control_status):
            report.bypassed.append(a)
        if len(report.attempts) >= max_attempts:
            break
    return report


def _verdict(status: int, baseline_status: int, control_status: int) -> str:
    if probe_differs(status, baseline_status, control_status):
        return "bypassed"
    if status >= 400:
        return "blocked"
    return "inconclusive"


def header_rotations(url: str, fetch, *, max_attempts: int = 8) -> list[Attempt]:
    """Rotate origin-style headers and record what the wall does with each.

    This is the rate-limit / geo-block sidestep: some walls trust an origin
    header over the client address. Each rotation is its own attempt with its
    own status; none is claimed as a bypass without the diff rule.
    """
    attempts: list[Attempt] = []
    control = fetch("GET", url)
    base = control.status if control.ok else 0
    for headers in (HEADER_ROTATIONS + CLOUDFLARE_EXTRA_HEADERS)[:max_attempts]:
        r = fetch("GET", url, headers=headers)
        status = r.status if r.ok else 0
        verdict = ("accepted" if r.ok and status < 400 else
                   "blocked" if status >= 400 else "refused")
        attempts.append(Attempt("header-rotation", ",".join(sorted(headers)),
                                status, verdict,
                                f"control status {base}"))
    return attempts


def cloudflare_playbook(url: str, param: str, payload: str, fetch, *,
                        baseline_status: int, control_status: int,
                        max_attempts: int = 40) -> BypassReport:
    """Cloudflare-specific: the composed warps first, then the header paths.

    Cloudflare's edge is strict about SQLi/XSS signatures and rate spikes; the
    playbook that tends to land is comment-splitting, unicode overlongs, and
    double encodings composed two deep, with header rotation as the separate
    lane it is (not mixed into the payload verdict).
    """
    report = attempt_bypasses(
        url, param, payload, "cloudflare", fetch,
        baseline_status=baseline_status, control_status=control_status,
        max_attempts=max_attempts, compose_depth=2)
    report.waf = "cloudflare"
    return report


def bypass_plan(waf_name: str) -> dict:
    """The playbook for a wall, as data — what the chain reads before it tries."""
    return {
        "waf": waf_name,
        "payload_lane": "attempt_bypasses: plain, single-operator, composed (depth 2)",
        "header_lane": "header_rotations: origin-style headers, separate verdicts",
        "verdict_rule": "bypassed = variant <400 AND baseline >=400 AND control <400",
        "strategy": (WAF_STRATEGIES.get(waf_name.lower())
                     or WAF_STRATEGIES["generic"]),
    }
