"""WAF: detect the wall, then beat it — with evidence for every claim.

Two modules, one contract with the rest of the engine:

  * `detect` names the wall from its own responses (passive) and from shaped
    probes compared against a control (active); the block answer it records is
    the baseline every bypass variant must beat;
  * `bypass` sends warped variants and header lanes through the caller's gated
    fetch, and claims a bypass only when the diff rule holds — variant below
    400, baseline at or above 400, control below 400.

Nothing here talks to a host the gate has not already allowed. The module has
no sockets and wants none.
"""
from .detect import WafProfile, detect, detect_passive, probe_differs
from .bypass import (Attempt, BypassReport, attempt_bypasses, header_rotations,
                     cloudflare_playbook, bypass_plan)

__all__ = ["WafProfile", "detect", "detect_passive", "probe_differs",
           "Attempt", "BypassReport", "attempt_bypasses", "header_rotations",
           "cloudflare_playbook", "bypass_plan"]
