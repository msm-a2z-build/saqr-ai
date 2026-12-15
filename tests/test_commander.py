"""The commander: the operator's own sentence that starts the work.

Every test here guards one of the rules that make the chat a real launch surface and
not a toy: nothing starts without the operator's sentence; nothing starts outside a
signed scope; an authorization asked in chat is named (holder, host, window) when the
operator confirms it; a run that stops for an account is answered from the same
conversation; and a sentence that is not a command is never swallowed — it reaches the
model untouched.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.commander import (                                   # noqa: E402
    ASK_MARKER, KIND_MARKER, RUN_MARKER, Command, Commander,
    build_authorization_document, engagement_goal, extract_target, parse,
    parse_account_lines,
)
from nawa_core.db.accounts import Accounts                          # noqa: E402
from nawa_core.db.approvals import ApprovalStore                    # noqa: E402
from nawa_core.db.runs import RunStore                              # noqa: E402
from nawa_core.db.scopes import ScopeStore                          # noqa: E402
from nawa_core.db.store import Database                             # noqa: E402


class FakeTask:
    def __init__(self) -> None:
        self.id = "task-fake"
        self.calls: list = []

    def delay(self, *args):
        self.calls.append(args)
        return self


class RouterPresent:
    """Stands in for the router: any object that is not None counts as connected."""


@pytest.fixture()
def world(tmp_path, monkeypatch):
    from nawa_core.jobs import tasks as jobs_tasks

    db = Database(str(tmp_path / "commander.sqlite"))
    db.migrate()
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    fake = FakeTask()
    monkeypatch.setattr(jobs_tasks, "answer_run", fake)
    monkeypatch.setenv("HOME", str(tmp_path))     # the vault and the engine's workdir land here
    from nawa_core.chat import Chat
    from nawa_core.api.server import Api

    api = Api(db, router=RouterPresent())
    chat = Chat(db, router=RouterPresent())
    yield db, owner, api, chat, fake
    db.close()


def _thread(db, owner) -> str:
    from nawa_core.chat import Chat

    return Chat(db, router=None).create(owner, "tests")["id"]


def _events(commander, user, thread_id: str, text: str) -> tuple[list, str]:
    messages = commander.chat.messages(user, thread_id)
    events = commander.handle(user, thread_id, text, messages)
    reply = ""
    for item in events:
        if item["event"] == "message":
            reply = item["data"]["message"]["content"]
    return events, reply


# ---- the parser ----------------------------------------------------------------

def test_an_arabic_start_sentence_names_the_target():
    command = parse("التارجت: example.com ابدأ")
    assert command.kind == "start" and command.target == "example.com"


def test_an_english_start_sentence_names_the_target():
    command = parse("target: test.com start")
    assert command.kind == "start" and command.target == "test.com"


def test_a_start_verb_with_a_url_takes_the_host():
    assert extract_target("ابدأ على https://sub.example.com/admin الآن") == "sub.example.com"


def test_status_stop_report_walk_and_help_are_understood():
    assert parse("فين وصلت").kind == "status"
    assert parse("وقّف").kind == "stop"
    assert parse("هات التقرير").kind == "report"
    assert parse("ابدأ المسار").kind == "walk"
    assert parse("مساعدة").kind == "help"


def test_an_ordinary_sentence_is_not_a_command():
    assert parse("ازيك عامل ايه؟").kind == "none"
    assert parse("اشرح لي الفرق بين XSS و CSRF").kind == "none"


def test_the_confirmation_word_is_short_and_alone():
    assert parse("موافق").kind == "confirm"
    assert parse("please review this long paragraph about authorization and confirm").kind != "confirm"


def test_account_lines_are_recognized_and_parsed():
    command = parse("Cookie: session=abc")
    assert command.kind == "accounts"
    assert parse_account_lines("حساب: Cookie: session=abc123") == [
        {"header": "Cookie", "value": "session=abc123"}]
    assert parse_account_lines("Authorization: Bearer tok") == [
        {"header": "Authorization", "value": "Bearer tok"}]


def test_the_goal_names_the_code_first_order_and_execution():
    goal = engagement_goal("example.com")
    assert "example.com" in goal
    assert "confirmed" in goal and "never inferred" in goal


def test_the_authorization_document_names_everything():
    document = build_authorization_document("example.com", "owner@example.com", "ct-1")
    assert document["status"] == "signed"
    assert document["signed_by"] == "owner@example.com"
    assert "ct-1" in document["authorization"]
    assert document["targets"][0]["pattern"] == "example.com"
    assert "POST" in document["targets"][0]["methods"]


# ---- the machinery behind the words ---------------------------------------------

def test_a_start_without_a_model_asks_for_one(world):
    db, owner, api, chat, fake = world
    from nawa_core.chat import Chat

    bare = Chat(db, router=None)
    commander = Commander(api, bare)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "التارجت: example.com ابدأ")
    assert "مفيش موديل متوصل" in reply
    assert "Ollama" in reply                      # the free, no-key way is named
    assert fake.calls == []                       # and nothing was queued


def test_a_start_without_authorization_asks_and_starts_nothing(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "التارجت: example.com ابدأ")
    assert ASK_MARKER.format(host="example.com") in reply
    assert "موافق" in reply
    assert fake.calls == []
    assert len(api.runs.list_for(owner)) == 0     # nothing ran on an ask


def test_the_confirmation_word_signs_and_launches(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _events(commander, owner, thread_id, "التارجت: example.com ابدأ")   # the ask
    events, reply = _events(commander, owner, thread_id, "موافق")       # the word
    assert "تم التصريح" in reply and "owner@example.com" in reply
    rows = ScopeStore(db).list_all(owner)
    # two rows, by design: the commander's own record of the operator's word, and the
    # execution's record of the document it acted on (every execution records its scope)
    assert any(row["name"] == "chat authorization: example.com" for row in rows)
    # the run was queued with the signed scope document, in brain mode
    assert len(fake.calls) == 1
    args = fake.calls[0]
    run_id, mode, scope_id = args[1], args[3], args[4]
    assert mode == "brain" and scope_id
    assert RUN_MARKER.format(run_id=run_id) in reply


def test_a_confirmation_with_no_pending_ask_is_honest(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "موافق")
    assert "مفيش طلب تصريح معلق" in reply
    assert fake.calls == []


def test_a_start_inside_an_existing_scope_goes_straight_to_work(world):
    db, owner, api, chat, fake = world
    document = build_authorization_document("example.com", owner.email, "ct-0")
    ScopeStore(db).save(owner, document)
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "التارجت: example.com ابدأ")
    assert "يلا" in reply
    assert len(fake.calls) == 1
    args = fake.calls[0]
    run_id, mode, scope_id = args[1], args[3], args[4]
    assert mode == "brain" and scope_id
    assert RUN_MARKER.format(run_id=run_id) in reply


def test_a_forbidden_host_is_refused_by_the_scope_itself(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _events(commander, owner, thread_id, "التارجت: example.com ابدأ")
    _events(commander, owner, thread_id, "التارجت: 127.0.0.1 ابدأ")   # a new ask over the loopback
    _, reply = _events(commander, owner, thread_id, "موافق")
    assert "اترفض" in reply
    assert len(ScopeStore(db).list_all(owner)) == 0    # no authorization was recorded
    assert fake.calls == []


def test_status_before_any_run_is_honest(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "فين وصلت")
    assert "مفيش تشغيل" in reply


def test_status_reads_the_run_the_thread_named(world):
    db, owner, api, chat, fake = world
    document = build_authorization_document("example.com", owner.email, "ct-2")
    row = ScopeStore(db).save(owner, document)
    run = api.runs.create(owner, engagement_goal("example.com"))
    api.runs.attach_scope(owner, run["id"], row["id"])
    api.runs.set_status(owner, run["id"], "running")
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    chat.note(owner, thread_id, "سابق: " + RUN_MARKER.format(run_id=run["id"]))
    _, reply = _events(commander, owner, thread_id, "فين وصلت")
    assert run["id"] in reply and "running" in reply


def test_stop_with_nothing_running_is_honest(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "وقّف")
    assert "مفيش تشغيل شغال" in reply


def test_the_report_names_the_report_path(world):
    db, owner, api, chat, fake = world
    document = build_authorization_document("example.com", owner.email, "ct-3")
    row = ScopeStore(db).save(owner, document)
    run = api.runs.create(owner, engagement_goal("example.com"))
    api.runs.attach_scope(owner, run["id"], row["id"])
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    chat.note(owner, thread_id, RUN_MARKER.format(run_id=run["id"]))
    _, reply = _events(commander, owner, thread_id, "التقرير")
    assert "/api/runs/" + run["id"] + "/report" in reply


# ---- the account gate, answered in the same conversation -------------------------

def test_accounts_with_nothing_waiting_is_honest(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "Cookie: session=abc")
    assert "مفيش تشغيل مستني حسابات" in reply


def test_accounts_are_vaulted_and_the_run_resumes(world):
    db, owner, api, chat, fake = world
    document = build_authorization_document("example.com", owner.email, "ct-4")
    row = ScopeStore(db).save(owner, document)
    run = api.runs.create(owner, engagement_goal("example.com"))
    api.runs.attach_scope(owner, run["id"], row["id"])
    api.runs.set_status(owner, run["id"], "waiting")
    approval = ApprovalStore(db).request(
        owner, "account", "account:session", "the run needs a signed-in session",
        target="login session", run_id=run["id"])
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "Cookie: session=secret-value")
    assert "استلمت الحسابات" in reply
    from nawa_core.security.sessions import describe

    assert describe(approval["id"])["provided"] is True
    assert ApprovalStore(db).get(owner, approval["id"])["status"] == "allowed"
    # the resume queued the run again, in brain mode, with what the person provided
    assert len(fake.calls) == 1
    args = fake.calls[0]
    resumed_run, mode, scope_id, granted = args[1], args[3], args[4], args[6]
    assert resumed_run == run["id"] and mode == "brain" and scope_id == row["id"]
    assert granted and "login" in str(granted[0])


def test_a_password_shaped_answer_is_answered_with_the_right_shape(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _, reply = _events(commander, owner, thread_id, "admin:Passw0rd!")
    assert "Cookie" in reply                       # the shape the run can actually use
    assert fake.calls == []


# ---- the turn that is not a command reaches the model ----------------------------

def test_a_non_command_leaves_the_conversation_alone(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    events, _ = _events(commander, owner, thread_id, "اشرح لي الفرق بين XSS و CSRF")
    assert events == []                            # untouched: the model turn handles it
    roles = [row["role"] for row in chat.messages(owner, thread_id)]
    assert roles == []                             # nothing was stored either


def test_a_command_is_stored_in_the_thread_before_its_reply(world):
    db, owner, api, chat, fake = world
    commander = Commander(api, chat)
    thread_id = _thread(db, owner)
    _events(commander, owner, thread_id, "فين وصلت")
    roles = [row["role"] for row in chat.messages(owner, thread_id)]
    assert roles == ["user", "assistant"]          # the conversation keeps the whole turn
