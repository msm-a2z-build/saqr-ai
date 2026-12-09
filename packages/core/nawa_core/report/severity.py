"""CVSS 3.1 base score, computed from the vector, so a severity is a number a reviewer can check.

No judgement, no model, no rounding up because a report feels important. If the vector is
wrong the score is wrong, and the vector is printed next to the score so anyone can see it.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_changed": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class VectorError(ValueError):
    pass


@dataclass(frozen=True)
class Severity:
    score: float
    rating: str
    vector: str
    components: dict[str, str]


def _roundup(value: float) -> float:
    """CVSS 3.1 Appendix A: round up to one decimal, without float drift."""
    return math.ceil(round(value, 6) * 10) / 10


def rating_for(score: float) -> str:
    if score == 0.0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def parse_vector(vector: str) -> dict[str, str]:
    text = vector.strip()
    if text.startswith("CVSS:3.1/"):
        text = text[len("CVSS:3.1/"):]
    elif text.startswith("CVSS:3.0/"):
        raise VectorError("CVSS 3.0 vector given; use 3.1")
    parts = {}
    for chunk in text.split("/"):
        if not chunk:
            continue
        key, _, value = chunk.partition(":")
        if not value:
            raise VectorError(f"malformed component: {chunk}")
        parts[key.upper()] = value.upper()
    missing = [k for k in REQUIRED if k not in parts]
    if missing:
        raise VectorError("vector is missing: " + ", ".join(missing))
    extra = [k for k in parts if k not in REQUIRED]
    if extra:
        raise VectorError("vector has unknown components: " + ", ".join(extra))
    for key in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        table = WEIGHTS.get(key if key != "C" and key != "I" and key != "A" else "CIA", {})
        if key in ("S",):
            if parts[key] not in ("U", "C"):
                raise VectorError(f"bad S value: {parts[key]}")
            continue
        if parts[key] not in table:
            raise VectorError(f"bad {key} value: {parts[key]}")
    return parts


def score(vector: str) -> Severity:
    parts = parse_vector(vector)
    changed = parts["S"] == "C"
    iss = 1 - (1 - WEIGHTS["CIA"][parts["C"]]) * (1 - WEIGHTS["CIA"][parts["I"]]) * (1 - WEIGHTS["CIA"][parts["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = WEIGHTS["PR_changed" if changed else "PR"][parts["PR"]]
    exploitability = 8.22 * WEIGHTS["AV"][parts["AV"]] * WEIGHTS["AC"][parts["AC"]] * pr * WEIGHTS["UI"][parts["UI"]]
    if impact <= 0:
        base = 0.0
    elif changed:
        base = min(1.08 * (impact + exploitability), 10.0)
    else:
        base = min(impact + exploitability, 10.0)
    value = _roundup(base)
    canonical = "CVSS:3.1/" + "/".join(f"{k}:{parts[k]}" for k in REQUIRED)
    return Severity(score=value, rating=rating_for(value), vector=canonical, components=parts)


def from_text(text: str) -> Severity | None:
    match = re.search(r"CVSS:3\.[01]/[A-Za-z0-9:/.\-]+", text or "")
    return score(match.group(0)) if match else None
