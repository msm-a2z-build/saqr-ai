"""Mutations: how a payload changes shape to survive a specific wall.

A mutation is an operator that rewrites a payload without changing what it
means to the vulnerable parser — `UNION` becomes `uNiOn`, a space becomes a
tab, a quote becomes its double-encoded form. The wall (the WAF profile) says
which operators to try and in which order; the generator applies them and
records which operator produced which variant, so a hit can be traced back to
the technique that beat the wall.

This module is technique-neutral: it does not decide whether testing is
authorized — the scope gate does that, before any variant is sent. Its job is
the same one any tester's toolbox does: encode, re-encode, and re-shape, and
say exactly what was done.
"""
from __future__ import annotations

import random
import urllib.parse

from dataclasses import dataclass


@dataclass
class Mutation:
    """One rewrite. `op` names the technique, `value` is the warped string."""
    op: str
    value: str
    note: str = ""

    def to_dict(self) -> dict:
        return {"op": self.op, "value": self.value, "note": self.note}


# ---- the operators -----------------------------------------------------------

def m_case(value: str) -> list[Mutation]:
    """Keyword case swaps. SQL/XML keywords are case-insensitive; filters are not."""
    words = ("union", "select", "or", "and", "sleep", "script", "alert", "onload",
             "onerror", "system", "exec", "concat", "information_schema", "null")
    out = []
    for w in words:
        if w in value.lower():
            out.append(Mutation("case-swap", value.replace(w, w.upper()),
                                f"{w} uppercased"))
            break   # one swap per variant; the operator list composes
    out.append(Mutation("case-random",
                        "".join(c.upper() if i % 2 else c.lower()
                                for i, c in enumerate(value)),
                        "alternating case"))
    return out


def m_whitespace(value: str) -> list[Mutation]:
    """Space substitutes that most parsers still accept."""
    subs = [("%09", "tab"), ("%0a", "newline"), ("%0b", "vertical tab"),
            ("%0d", "carriage return"), ("%a0", "nbsp byte"), ("+", "plus")]
    out = []
    if " " in value:
        for token, name in subs:
            out.append(Mutation("ws-sub", value.replace(" ", token), f"space->{name}"))
    else:
        out.append(Mutation("ws-add-tab", value.replace("=", "=%09", 1), "tab after first ="))
    return out


def m_comments(value: str) -> list[Mutation]:
    """SQL comment insertion splits keywords without changing the statement."""
    words = ("UNION", "SELECT", "OR", "AND", "SLEEP", "CONCAT", "INFORMATION_SCHEMA")
    out = []
    for w in words:
        if w in value.upper():
            broken = value.replace(w, "/**/" + w, 1)
            out.append(Mutation("comment-split", broken, f"/**/ before {w}"))
            break
    return out


def m_encode(value: str) -> list[Mutation]:
    """Encoding layers a strict parser unwinds but a signature may not see."""
    once = urllib.parse.quote(value, safe="")
    out = [
        Mutation("url-full", once, "fully percent-encoded"),
        Mutation("url-double", urllib.parse.quote(once, safe=""), "double-encoded"),
        Mutation("url-half", value.replace("'", "%27").replace('"', "%22"), "quotes only"),
    ]
    if "=" in value:
        out.append(Mutation("url-none-plus", urllib.parse.quote_plus(value, safe="="),
                            "quote_plus, = kept"))
    return out


def m_unicode(value: str) -> list[Mutation]:
    """Unicode tricks: overlong forms, fullwidth, non-shortest encodings."""
    out = []
    quoted = urllib.parse.quote(value, safe="")
    if "%" in quoted:
        out.append(Mutation("unicode-overlong", quoted.replace("%2e", "%c0%ae")
                            .replace("%2f", "%c0%af"), "overlong dot/slash"))
    fw = value.translate(str.maketrans("()'=<>/", "（）＇＝＜＞／"))
    if fw != value:
        out.append(Mutation("unicode-fullwidth", fw, "fullwidth punctuation"))
    out.append(Mutation("unicode-nul", value.replace("\x00", "%00"), "null byte encoded"))
    return out


def m_html_entities(value: str) -> list[Mutation]:
    """HTML entity forms the browser decodes after the filter ran."""
    table = {"(": "&#40;", ")": "&#41;", "<": "&lt;", ">": "&gt;",
             "'": "&#39;", '"': "&quot;", "/": "&#47;"}
    out = []
    ent = value
    for ch, enc in table.items():
        if ch in ent:
            ent = ent.replace(ch, enc)
    if ent != value:
        out.append(Mutation("html-entities", ent, "decimal entities"))
        out.append(Mutation("html-entities-hex", ent.replace("&#", "&#x"), "hex entities"))
    return out


def m_quotes(value: str) -> list[Mutation]:
    """Quote-shape swaps for filters that only strip one flavor."""
    if "'" in value and '"' not in value:
        return [Mutation("quote-swap", value.replace("'", '"'), "single->double")]
    if '"' in value and "'" not in value:
        return [Mutation("quote-swap", value.replace('"', "'"), "double->single")]
    if "'" in value and '"' in value:
        return [Mutation("quote-backtick", value.replace("'", "`"), "single->backtick")]
    return []


def m_hpp(value: str) -> list[Mutation]:
    """HTTP parameter pollution: the same value twice; walls and backends disagree
    about which copy wins, and either disagreement is signal."""
    return [Mutation("hpp-double", value, "send the parameter twice (same value)")]


def m_json_wrap(value: str) -> list[Mutation]:
    """JSON-escape forms for body contexts the wall scans as flat strings."""
    if '"' in value or "\\" in value:
        esc = value.replace("\\", "\\\\").replace('"', '\\"')
        return [Mutation("json-escape", esc, "json string escaping")]
    return []


def m_padding(value: str) -> list[Mutation]:
    """Padding noise: walls that trim, parsers that don't."""
    return [
        Mutation("pad-spaces", value + "  ", "trailing spaces"),
        Mutation("pad-comment", value + "/*x*/", "trailing comment"),
        Mutation("pad-prefix", value if value.startswith("/") else value,
                 "no prefix change (kept for composition)"),
    ]


# the order is the default strategy: cheap and quiet first
OPERATORS = {
    "case": m_case,
    "whitespace": m_whitespace,
    "comments": m_comments,
    "encode": m_encode,
    "unicode": m_unicode,
    "entities": m_html_entities,
    "quotes": m_quotes,
    "json": m_json_wrap,
    "padding": m_padding,
}

HPP = m_hpp     # applied once at the request level, not per-string


# ---- per-WAF strategies ------------------------------------------------------

WAF_STRATEGIES: dict[str, list[str]] = {
    # what each wall is known to be strict about, and what tends to land
    "cloudflare": ["case", "comments", "unicode", "whitespace", "entities", "encode"],
    "aws-waf": ["case", "whitespace", "encode", "unicode"],
    "imperva": ["case", "comments", "unicode", "encode", "whitespace"],
    "akamai": ["case", "whitespace", "encode"],
    "modsecurity": ["case", "comments", "whitespace", "unicode"],
    "f5": ["case", "comments", "encode"],
    "sucuri": ["case", "unicode", "entities"],
    "wallarm": ["case", "whitespace", "encode", "unicode"],
    "generic": ["case", "whitespace", "encode", "comments", "unicode", "entities"],
}


def mutate(value: str, waf_name: str = "generic", operators: list[str] | None = None,
           max_variants: int = 24, rng: random.Random | None = None) -> list[Mutation]:
    """Produce the variant set for one payload under one wall's strategy.

    The default is composition of the wall's strategy order with at most
    `max_variants` results. Every variant names the operator that made it, so
    the technique that beats the wall is traceable from the evidence.
    """
    strategy = operators or WAF_STRATEGIES.get(waf_name.lower(), WAF_STRATEGIES["generic"])
    out: list[Mutation] = []
    seen: set[str] = {value}
    for name in strategy:
        op = OPERATORS.get(name)
        if op is None:
            continue
        for m in op(value):
            if m.value in seen:
                continue
            seen.add(m.value)
            out.append(m)
            if len(out) >= max_variants:
                return out
    return out


def compose(value: str, waf_name: str = "generic", depth: int = 2,
            max_variants: int = 24, rng: random.Random | None = None) -> list[Mutation]:
    """Compose operators: a variant fed through a second operator.

    Single-operator variants rarely beat a tuned wall; two-layer composites are
    where the real bypasses live. Depth 2 keeps the set sane and the notes honest
    ("encode then case", not "everything").
    """
    first = mutate(value, waf_name, max_variants=max_variants)
    out = list(first)
    seen = {value, *(m.value for m in first)}
    for m in first[:8]:                      # compose the most promising first wave
        layer2 = mutate(m.value, waf_name, operators=None, max_variants=4)
        for m2 in layer2:
            if m2.value in seen:
                continue
            seen.add(m2.value)
            out.append(Mutation(f"{m.op}+{m2.op}", m2.value,
                                f"{m.note}; then {m2.note}"))
            if len(out) >= max_variants:
                return out
    return out
