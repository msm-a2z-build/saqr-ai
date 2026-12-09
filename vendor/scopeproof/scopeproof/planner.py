"""Planning layer: read a page, model what is testable, decide what to test.

The planner sends nothing. It takes a recorded exchange, builds a model of the
page's inputs (forms, query parameters, cookies, links, technology hints) and
turns that model into a ranked list of test proposals.

Each proposal carries the exact requests it would send, the number of requests,
what a positive result would look like and why it is safe to run. A proposal is
a request for permission, not an action: nothing leaves the machine until a
named person approves that specific proposal.
"""
from __future__ import annotations

import hashlib
import json
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser

REDIRECT_PARAMS = (
    "next", "url", "return", "returnurl", "return_url", "redirect", "redirect_uri",
    "continue", "dest", "destination", "callback", "goto", "target",
)
ID_PARAMS = ("id", "user", "user_id", "account", "order", "invoice", "uid", "pid", "doc")
AUTH_WORDS = ("login", "signin", "sign-in", "auth", "session", "otp", "reset", "password")
MAX_LINKS = 40
MAX_PARAMS = 3


def header_pairs(value) -> list:
    """Header pairs from a live record or from a stored row (which holds JSON)."""
    if isinstance(value, str):
        try:
            value = json.loads(value or "[]")
        except ValueError:
            return []
    return [tuple(pair) for pair in (value or [])
            if isinstance(pair, (list, tuple)) and len(pair) == 2]


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list = []
        self.links: list = []
        self.scripts: list = []
        self.tech: list = []
        self.title = ""
        self._in_title = False
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "form":
            self._form = {
                "action": a.get("action", ""),
                "method": (a.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name", "")
            if name:
                self._form["inputs"].append({"name": name, "type": (a.get("type") or tag).lower()})
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.tech.append(a.get("content", ""))

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data):
        if self._in_title:
            self.title += data


@dataclass
class Surface:
    """What a page offers an attacker, read from the record alone."""

    url: str
    status: int = 0
    title: str = ""
    params: list = field(default_factory=list)          # [(name, value)]
    forms: list = field(default_factory=list)           # [{action, method, inputs}]
    links: list = field(default_factory=list)
    cookies: list = field(default_factory=list)         # [{name, attributes}]
    tech: list = field(default_factory=list)
    content_type: str = ""
    evidence_id: int = 0
    body_sha: str = ""

    @property
    def param_names(self) -> list:
        return [name for name, _value in self.params]

    @property
    def get_form_fields(self) -> list:
        """Named inputs on GET forms: they end up in the query string, so the
        gate's GET-only rule can carry them."""
        names = []
        for form in self.forms:
            if form.get("method") != "get":
                continue
            for item in form.get("inputs", []):
                if item["name"] not in names:
                    names.append(item["name"])
        return names

    @property
    def post_forms(self) -> list:
        return [f for f in self.forms if f.get("method") != "get"]

    def to_dict(self) -> dict:
        return {
            "url": self.url, "status": self.status, "title": self.title,
            "params": self.params, "forms": self.forms, "links": self.links[:MAX_LINKS],
            "cookies": self.cookies, "tech": self.tech,
            "content_type": self.content_type, "evidence_id": self.evidence_id,
            "body_sha": self.body_sha,
        }


def analyze(exchange: dict) -> Surface:
    """Build the surface model from one recorded exchange."""
    url = exchange.get("url") or ""
    pairs = header_pairs(exchange.get("resp_headers"))
    headers = {name.lower(): value for name, value in pairs}
    parsed = urllib.parse.urlsplit(url)
    surface = Surface(
        url=url,
        status=int(exchange.get("status") or 0),
        params=urllib.parse.parse_qsl(parsed.query, keep_blank_values=True),
        content_type=headers.get("content-type", ""),
        evidence_id=int(exchange.get("evidence_id") or 0),
        body_sha=hashlib.sha256(
            (exchange.get("resp_body") or "").encode("utf-8", "replace")).hexdigest(),
    )
    for key in ("server", "x-powered-by"):
        if headers.get(key):
            surface.tech.append(headers[key])
    for raw in [value for name, value in pairs if name.lower() == "set-cookie"]:
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if parts:
            surface.cookies.append({"name": parts[0].split("=", 1)[0], "attributes": parts[1:]})

    body = exchange.get("resp_body") or ""
    if "html" in surface.content_type.lower() or body.lstrip().lower().startswith("<!doctype"):
        parser = _PageParser()
        try:
            parser.feed(body[:400_000])
        except Exception:  # noqa: BLE001 - a broken page must not stop the plan
            pass
        surface.title = parser.title.strip()[:120]
        surface.tech.extend(parser.tech)
        for form in parser.forms:
            action = urllib.parse.urljoin(url, form.get("action") or url)
            surface.forms.append({
                "action": action, "method": form.get("method") or "get",
                "inputs": form.get("inputs", []),
            })
        for href in parser.links:
            if href.startswith(("javascript:", "mailto:", "#")):
                continue
            absolute = urllib.parse.urljoin(url, href)
            if absolute not in surface.links:
                surface.links.append(absolute)
    return surface


def hints(surface: Surface) -> dict:
    """Facts about the surface that decide which tests are worth proposing."""
    path = urllib.parse.urlsplit(surface.url).path.lower()
    names = [n.lower() for n in surface.param_names + surface.get_form_fields]
    return {
        "has_params": bool(surface.param_names),
        "param_count": len(surface.param_names),
        "input_count": len(names),
        "redirect_param": next((n for n in names if n in REDIRECT_PARAMS), ""),
        "id_param": next((n for n in names if n in ID_PARAMS), ""),
        "auth_page": any(word in path for word in AUTH_WORDS),
        "post_forms": len(surface.post_forms),
        "form_fields": names,
        "is_api": "/api/" in path or "json" in surface.content_type.lower(),
        "root": path in ("", "/"),
    }


def plan(surface: Surface, leads=None) -> list:
    """Ranked proposals for this page. Pure function: no network, no store.

    ``leads`` are retrieved advisory records the caller looked up. They shape the rationale
    and travel with the proposal, and they are never turned into a finding here.
    """
    from . import active, intel

    facts = hints(surface)
    lead_text = intel.lead_line(leads or [])
    proposals = []
    for index, test in enumerate(active.TESTS):
        why = test.applies(surface, facts)
        if not why:
            continue
        requests = test.build(surface, facts)
        if not requests:
            continue
        proposals.append({
            "test_id": test.id,
            "title": test.title,
            "why": (why + (" " + lead_text if lead_text else "")),
            "target": surface.url,
            "requests": requests,
            "request_count": len(requests),
            "risk": test.risk,
            "changes_state": test.changes_state,
            "expected": test.expected,
            "safe_because": test.safe_because,
            "priority": index + 1,
            "evidence_id": surface.evidence_id,
            "leads": list(leads or []),
        })
    return proposals


def manual_notes(surface: Surface) -> list:
    """Work the gate will not carry, handed to a person instead of run.

    A POST form cannot be exercised under a GET-only engagement, so it becomes a
    note with the reason, not a test the tool quietly skips.
    """
    notes = []
    facts = hints(surface)
    for form in surface.post_forms:
        notes.append({
            "url": form["action"],
            "title": "Review the POST form by hand",
            "rationale": (
                f"{surface.url} submits {len(form.get('inputs') or [])} field(s) with POST. "
                "This engagement permits GET, HEAD and OPTIONS only, so the tool will not "
                "submit the form; a tester with a test account should walk it and check "
                "validation, error text and authorization."
            ),
        })
    if facts["id_param"]:
        notes.append({
            "url": surface.url,
            "title": "Check object-level authorization by hand",
            "rationale": (
                f"This page takes an object identifier ({facts['id_param']}). Sign in as two "
                "accounts the client owns and confirm the second cannot read the first's object."
            ),
        })
    return notes
