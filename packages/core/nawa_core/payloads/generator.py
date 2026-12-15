"""The generator: payloads aimed by the situation, not by a fixed list.

`generate(family, situation)` is the single call the tools and the chain use.
The situation is everything the engagement has learned so far — the code
reading, the WAF profile, the parameter's place and context, the backend the
error shapes named. The generator answers with an ordered battery: each payload
names its vector, its signal, and (when the wall demanded it) the mutation that
shaped it. Nothing here claims a result — the response does that.

`for_codemap(cm)` is the reading-driven battery: for every sink family the code
actually calls for, one plan, with the backend and engine hints the reading
named. That is the difference between a scanner and a brain: the battery comes
from what the target's own code said it does.
"""
from __future__ import annotations

import re

from .families import (FAMILY_BUILDERS, FAMILY_NAMES, BACKENDS, PLACES, Payload,
                       FamilyPlan)
from .mutate import compose, mutate, Mutation

VALID_FAMILIES = FAMILY_NAMES


def _backend_from(text: str) -> str:
    """Name the backend the error shapes / stack evidence point at. Unknown is honest."""
    t = (text or "").lower()
    if re.search(r"\bmysqli?\b|mysql", t):
        return "mysql"
    if "postgres" in t or "pgsql" in t or re.search(r"\bpg_\w", t):
        return "postgres"
    if re.search(r"\bmssql\b|sql server|sqlserver|@@version", t):
        return "mssql"
    if "sqlite" in t:
        return "sqlite"
    if "oracle" in t or "ora-" in t:
        return "oracle"
    if re.search(r"\bmongo\b|mongodb|\$where|bson", t):
        return "mongodb"
    return "unknown"


def _quote_context(sample: str) -> str:
    """The quote state around the parameter: in-string, numeric, or unknown."""
    if re.search(r"['\"]", sample or ""):
        return "quoted"
    if re.search(r"\b(id|page|num|count|limit|offset)\b", (sample or "").lower()):
        return "numeric"
    return "unknown"


def generate(family: str, *, backend: str = "unknown", place: str = "query",
             waf: str = "generic", quote_context: str = "unknown",
             os_hint: str = "unix", engine_hint: str = "",
             evade: bool = True, max_per_family: int = 40,
             compose_depth: int = 2) -> FamilyPlan:
    """One family's battery, aimed at the situation described by the arguments."""
    family = family.strip().lower()
    if family not in VALID_FAMILIES:
        raise ValueError(f"unknown family '{family}' — known: {', '.join(VALID_FAMILIES)}")
    if backend not in BACKENDS:
        backend = "unknown"
    if place not in PLACES:
        place = "query"

    kwargs = {}
    if family == "sqli":
        kwargs = {"backend": backend, "want_union": place in ("query", "body", "json")}
    elif family == "cmdi":
        kwargs = {"os_hint": os_hint}
    elif family == "ssti":
        kwargs = {"engine_hint": engine_hint}
    elif family == "traversal":
        kwargs = {"os_hint": os_hint}

    base: list[Payload] = list(FAMILY_BUILDERS[family](**kwargs))
    aimed = {"backend": backend, "place": place, "waf": waf,
             "quote_context": quote_context, "os_hint": os_hint,
             "engine_hint": engine_hint, "evade": evade}

    if not evade or waf in ("none", ""):
        plan = FamilyPlan(family, base[:max_per_family], aimed)
        return plan

    # the wall is in front: the cap counts the battery's plain shapes first —
    # time and union and error payloads must survive past the boolean block —
    # and each capped payload then carries its mutated variants ordered after it
    capped = base[:max_per_family]
    ordered: list[Payload] = []
    for p in capped:
        ordered.append(p)
        variants = compose(p.value, waf_name=waf, depth=compose_depth,
                           max_variants=6)
        for v in variants:
            ordered.append(Payload(
                family=p.family, vector=f"{p.vector}/{v.op}",
                value=v.value, signal=p.signal, backend=p.backend,
                note=f"mutation: {v.note}; base: {p.value[:60]}"))
    plan = FamilyPlan(family, ordered, aimed)
    return plan


def for_codemap(cm, *, waf: str = "generic", evade: bool = True,
                max_per_family: int = 40) -> list[FamilyPlan]:
    """The battery the code reading calls for: one plan per sink family found.

    A family with no sink in the code is not sent — unless the code reading is
    empty, in which case the honest fallback is the universal five (sqli, xss,
    cmdi, ssti, traversal) with `unknown` hints, and the note says why.
    """
    plans: list[FamilyPlan] = []
    families = cm.families() if cm is not None else []
    if not families:
        families = ["sqli", "xss", "cmdi", "ssti", "traversal"]
        note = "code reading found no sinks; the universal five go out, unaimed"
    else:
        note = f"battery aimed by {cm.files_scanned} scanned files"

    os_hint = "windows" if (cm is not None
                            and "windows" in " ".join(cm.stack.servers)) else "unix"
    engines = list(cm.stack.template_engines) if cm is not None else []
    engine_hint = engines[0] if engines else ""
    backend_hint = "unknown"

    for fam in families:
        if fam not in VALID_FAMILIES:
            continue
        plans.append(generate(
            fam, backend=backend_hint, waf=waf, os_hint=os_hint,
            engine_hint=engine_hint, evade=evade, max_per_family=max_per_family))
    if plans and note:
        plans[0].aimed["note"] = note
    return plans


def aimed_battery(cm, waf_profile=None, *, max_per_family: int = 40) -> list[FamilyPlan]:
    """The full situation-aware battery: reading + wall + endpoint shapes together.

    This is the call the chain's injection phases make: everything the engagement
    has learned feeds one ordered battery per family, with the wall's strategy
    applied to every payload that has to cross it.
    """
    waf = "generic"
    if waf_profile is not None:
        waf = getattr(waf_profile, "name", None) or "generic"
    return for_codemap(cm, waf=waf, evade=True, max_per_family=max_per_family)
