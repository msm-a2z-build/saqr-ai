from nawa_core.engine.hybrid import Action, HybridBrain
from nawa_core.gateway.messages import Completion, Message


class StuckModel:
    """Reproduces the small-model failure: it keeps asking for the first action again."""
    name = "stuck"
    provider = "test"

    def __init__(self):
        self.calls = 0

    def complete(self, messages, tools, role="work"):
        self.calls += 1
        return Completion(text='{"action": "fetch"}', model="stuck", provider="test")


class GoodModel:
    name = "good"
    provider = "test"

    def complete(self, messages, tools, role="work"):
        return Completion(text='{"action": "record"}', model="good", provider="test")


def menu(messages):
    done = any(m.role == "tool" for m in messages)
    if not done:
        return [Action("fetch", {"url": "u"}, "fetch the page"), Action("finish", {"summary": "s"})]
    return [Action("record", {}, "record what was found"), Action("finish", {"summary": "s"})]


def default(messages, actions):
    return actions[0]


def test_a_stuck_model_cannot_stall_the_run():
    brain = HybridBrain(StuckModel(), menu, default)
    first = brain.complete([Message("user", "go")], [])
    assert first.tool_calls[0]["tool"] == "fetch"
    second = brain.complete([Message("user", "go"), Message("tool", "page body", name="fetch")], [])
    assert second.tool_calls[0]["tool"] == "record"
    report = brain.report()
    assert report["fallbacks"] == 1 and report["deterministic_chosen"] == 1


def test_a_competent_model_gets_its_choice():
    brain = HybridBrain(GoodModel(), menu, default)
    brain.complete([Message("user", "go")], [])
    second = brain.complete([Message("user", "go"), Message("tool", "page body")], [])
    assert second.tool_calls[0]["tool"] == "record"
    assert brain.report()["model_chosen"] == 1


def test_an_invented_action_is_refused_and_falls_back():
    class Inventor:
        name = "inventor"
        provider = "test"

        def complete(self, messages, tools, role="work"):
            return Completion(text='{"action": "delete_everything"}', model="inventor", provider="test")

    brain = HybridBrain(Inventor(), menu, default)
    out = brain.complete([Message("user", "go")], [])
    assert out.tool_calls[0]["tool"] == "fetch"
    assert brain.report()["fallbacks"] == 1
