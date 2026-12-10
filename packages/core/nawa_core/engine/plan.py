"""Plans and their validation. A plan the model returns is data, and data is checked."""
from __future__ import annotations

import json
from dataclasses import dataclass, field


class PlanError(ValueError):
    pass


@dataclass
class Task:
    id: str
    title: str
    acceptance: str
    depends_on: list[str] = field(default_factory=list)
    role: str = "work"
    max_steps: int | None = None
    # what this task needs from a person before it can run. "account" is the one the brain loop
    # understands: a signed-in state the run does not have, which it asks for instead of guessing.
    needs: str = ""
    # which agent profile should run this task. Empty means the orchestrator picks one from the
    # registry with its matcher; a name the registry does not know runs the generic worker.
    agent: str = ""


@dataclass
class Plan:
    goal: str
    tasks: list[Task]

    def validate(self) -> "Plan":
        ids = [t.id for t in self.tasks]
        if not ids:
            raise PlanError("plan has no tasks")
        if len(ids) != len(set(ids)):
            raise PlanError("duplicate task ids")
        for task in self.tasks:
            for dep in task.depends_on:
                if dep not in ids:
                    raise PlanError("task " + task.id + " depends on unknown task " + dep)
                if dep == task.id:
                    raise PlanError("task " + task.id + " depends on itself")
        state: dict[str, int] = {}

        def visit(node: str) -> None:
            if state.get(node) == 1:
                raise PlanError("dependency cycle at " + node)
            if state.get(node) == 2:
                return
            state[node] = 1
            for dep in next(t for t in self.tasks if t.id == node).depends_on:
                visit(dep)
            state[node] = 2

        for task_id in ids:
            visit(task_id)
        return self

    def order(self) -> list[Task]:
        self.validate()
        done: list[Task] = []
        remaining = list(self.tasks)
        while remaining:
            done_ids = {t.id for t in done}
            ready = [t for t in remaining if all(d in done_ids for d in t.depends_on)]
            if not ready:
                raise PlanError("no task is ready; dependency cycle")
            done.extend(ready)
            remaining = [t for t in remaining if t not in ready]
        return done

    @classmethod
    def from_dict(cls, data: dict) -> "Plan":
        tasks = [
            Task(id=str(t["id"]), title=str(t.get("title", t["id"])), acceptance=str(t.get("acceptance", "")),
                 depends_on=list(t.get("depends_on", [])), role=str(t.get("role", "work")),
                 max_steps=(int(t["max_steps"]) if t.get("max_steps") else None),
                 needs=str(t.get("needs", "") or ""),
                 agent=str(t.get("agent", "") or ""))
            for t in data.get("tasks", [])
        ]
        return cls(goal=str(data.get("goal", "")), tasks=tasks)

    def to_json(self) -> str:
        return json.dumps({"goal": self.goal,
                           "tasks": [{"id": t.id, "title": t.title, "acceptance": t.acceptance,
                                      "depends_on": t.depends_on, "role": t.role,
                                      "needs": t.needs, "agent": t.agent} for t in self.tasks]},
                          ensure_ascii=False, indent=2)


class StaticPlanner:
    """A plan supplied by a person. Used by tests and the offline demo."""

    def __init__(self, plan: Plan) -> None:
        self.plan = plan.validate()

    def plan_for(self, goal: str, tools: list[dict]) -> Plan:
        return self.plan


PLANNER_PROMPT = (
    "You are the planner. Return JSON only, shaped like: "
    '{"goal": "...", "tasks": [{"id": "t1", "title": "...", "acceptance": "...", "depends_on": [], '
    '"needs": ""}]}. '
    "Every task needs an acceptance check a verifier can test against stored evidence. "
    "Never plan work on a target outside the scope. Maximum 6 tasks. "
    'Set needs to "account" when the task cannot be done without a signed-in session you do not have, '
    "and say which account in the title; never guess a credential and never plan around it."
)


class ModelPlanner:
    def __init__(self, router, role: str = "plan") -> None:
        self.router = router
        self.role = role

    def plan_for(self, goal: str, tools: list[dict]) -> Plan:
        from ..gateway.messages import Message

        messages = [
            Message(role="system", content=PLANNER_PROMPT),
            Message(role="user", content="Goal: " + goal + "\nTools: " + ", ".join(t["name"] for t in tools)),
        ]
        completion = self.router.complete(self.role, messages, [])
        if completion.error:
            raise PlanError("planner failed: " + completion.error)
        text = completion.text.strip()
        if text.startswith("```"):
            text = text.strip("`")
            text = text.split("\n", 1)[1] if "\n" in text else text
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PlanError("planner returned invalid JSON: " + str(exc)) from exc
        return Plan.from_dict(data).validate()
