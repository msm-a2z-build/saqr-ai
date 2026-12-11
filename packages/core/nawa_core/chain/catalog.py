"""The catalog: the methodology on disk, loaded once, validated hard.

The catalog lives in `data/chains/phases/*.yaml`, one file per phase. Loading
is not forgiving on purpose: duplicate step ids, a dependency on a step that
does not exist, a flag outside the vocabulary, a phase file without steps —
each of these is a broken methodology, and a broken methodology must refuse to
load rather than fail halfway through a run with hundreds of steps behind it.
"""
from __future__ import annotations

import os
from pathlib import Path

import yaml

from .models import ChainStep, ChainError, FLAG_VOCABULARY


class CatalogError(ChainError):
    """The catalog is broken; the message names the file and the row."""


DEFAULT_CHAINS_DIR = "data/chains"


def chains_dir() -> Path:
    """Where the phases live. `SAQR_CHAINS_DIR` wins, else the repo-relative default."""
    env = os.environ.get("SAQR_CHAINS_DIR", "").strip()
    return Path(env) if env else Path(DEFAULT_CHAINS_DIR)


class Catalog:
    """All phases, in order. `index()` answers 'which steps apply to this flag state?'."""

    def __init__(self, phases: list[dict], source: str) -> None:
        self.source = source
        self.phases = sorted(phases, key=lambda p: p["phase"])
        self.steps: list[ChainStep] = []
        for phase in self.phases:
            self.steps.extend(phase["steps"])
        self._ids = {s.id for s in self.steps}

    def __len__(self) -> int:
        return len(self.steps)

    def phase_count(self) -> int:
        return len(self.phases)

    def get(self, step_id: str) -> ChainStep | None:
        return next((s for s in self.steps if s.id == step_id), None)

    def family_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for s in self.steps:
            out[s.family] = out.get(s.family, 0) + 1
        return out

    def stats(self) -> dict:
        return {"source": self.source, "phases": self.phase_count(), "steps": len(self),
                "by_phase": {str(p["phase"]): p["name"] for p in self.phases},
                "families": self.family_counts(),
                "account_steps": sum(1 for s in self.steps if s.accounts)}

    def build_plan(self, flags: dict) -> tuple[list[ChainStep], list[dict]]:
        """The ordered plan for this target: applicable steps in catalog order,
        plus a skip record for every step that does not apply, with its reason.

        The plan is computed once at run start and recomputed never: what changed
        mid-run is not applicability (that is evidence the flags already hold),
        and re-planning mid-run would silently reorder the walk the person approved.
        """
        plan: list[ChainStep] = []
        skipped: list[dict] = []
        for step in self.steps:
            if step.applicable(flags):
                plan.append(step)
            else:
                skipped.append({"id": step.id, "title": step.title,
                                "why": step.why_not(flags)})
        return plan, skipped

    def validate(self) -> list[str]:
        """Structural checks beyond loading: ids unique, phases contiguous from 0,
        every flag referenced exists in the vocabulary. Returns the problem list."""
        problems: list[str] = []
        seen: dict[str, str] = {}
        for step in self.steps:
            if step.id in seen:
                problems.append(f"duplicate step id {step.id} (first at {seen[step.id]})")
            seen[step.id] = self.source
        phase_numbers = [p["phase"] for p in self.phases]
        if phase_numbers != list(range(len(phase_numbers))):
            problems.append(f"phase numbers are not contiguous from 0: {phase_numbers}")
        for step in self.steps:
            for key in list((step.when or {}).get("flags", {}) or {}):
                if key not in FLAG_VOCABULARY:
                    problems.append(f"{step.id}: unknown flag '{key}' in when.flags")
            for key in list((step.when or {}).get("unless", {}) or {}):
                if key not in FLAG_VOCABULARY:
                    problems.append(f"{step.id}: unknown flag '{key}' in when.unless")
            for flag in step.sets:
                if flag not in FLAG_VOCABULARY:
                    problems.append(f"{step.id}: unknown flag '{flag}' in sets")
            if step.accounts and not step.account_kind:
                problems.append(f"{step.id}: accounts=True but no account_kind named")
        return problems


def _parse_step(raw: dict, phase_number: int, path: Path, index: int) -> ChainStep:
    where = f"{path.name} step #{index}"
    for field_name in ("id", "title", "prompt"):
        if not str(raw.get(field_name, "")).strip():
            raise CatalogError(f"{where}: missing required field '{field_name}'")
    when = raw.get("when") or {}
    if not isinstance(when, dict):
        raise CatalogError(f"{where}: 'when' must be a mapping")
    unknown_keys = set(when.keys()) - {"flags", "unless"}
    if unknown_keys:
        raise CatalogError(f"{where}: unknown 'when' keys {sorted(unknown_keys)}")
    tools = raw.get("tools") or []
    sets = raw.get("sets") or []
    if not isinstance(tools, list) or not isinstance(sets, list):
        raise CatalogError(f"{where}: 'tools' and 'sets' must be lists")
    return ChainStep(
        id=str(raw["id"]).strip(),
        phase=int(raw.get("phase", phase_number)),
        family=str(raw.get("family", "")).strip(),
        title=str(raw["title"]).strip(),
        prompt=str(raw["prompt"]).strip(),
        refs=str(raw.get("refs", "")).strip(),
        when=when,
        accounts=bool(raw.get("accounts", False)),
        account_kind=str(raw.get("account_kind", "")).strip(),
        tools=[str(t) for t in tools],
        sets=[str(s) for s in sets],
    )


def _load_phase_file(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise CatalogError(f"{path.name}: YAML parse error: {exc}") from exc
    if not isinstance(data, dict):
        raise CatalogError(f"{path.name}: expected a mapping at the top level")
    for field_name in ("phase", "name", "goal", "steps"):
        if field_name not in data:
            raise CatalogError(f"{path.name}: missing required key '{field_name}'")
    steps_raw = data["steps"]
    if not isinstance(steps_raw, list) or not steps_raw:
        raise CatalogError(f"{path.name}: 'steps' must be a non-empty list")
    phase_number = int(data["phase"])
    steps = [_parse_step(raw, phase_number, path, i) for i, raw in enumerate(steps_raw)]
    for step in steps:
        if step.phase != phase_number:
            raise CatalogError(f"{path.name}: step {step.id} declares phase {step.phase}, "
                               f"file is phase {phase_number}")
    return {"phase": phase_number, "name": str(data["name"]).strip(),
            "goal": str(data["goal"]).strip(), "steps": steps}


def load_catalog(directory: str | Path | None = None) -> Catalog:
    """Load every `phase_*.yaml` in the directory. Missing directory is an error:
    an empty chain would look like work while doing none."""
    base = Path(directory) if directory else chains_dir()
    phase_dir = base / "phases" if (base / "phases").is_dir() else base
    if not phase_dir.is_dir():
        raise CatalogError(f"no chain directory at {phase_dir} (set SAQR_CHAINS_DIR or create it)")
    files = sorted(phase_dir.glob("phase_*.yaml"))
    if not files:
        raise CatalogError(f"no phase_*.yaml files in {phase_dir}")
    phases = [_load_phase_file(path) for path in files]
    catalog = Catalog(phases, source=str(phase_dir))
    problems = catalog.validate()
    if problems:
        raise CatalogError("catalog validation failed: " + "; ".join(problems[:20]))
    return catalog
