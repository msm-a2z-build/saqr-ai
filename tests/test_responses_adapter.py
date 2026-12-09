"""The Responses API adapter, checked against the event shapes the relay actually sends.

No network here. The events below were copied in shape from a live stream from the relay the adapter
was written for (`api.xingchiapi.com`): a message item, then a `function_call` item whose arguments
arrive as deltas and are repeated whole in the `.done` event. The adapter used to read only the text
deltas, so a model asking for a tool looked like a model saying it would use one, and no tool ran.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.gateway.messages import Message                     # noqa: E402
from nawa_core.gateway.responses_adapter import ResponsesBrain    # noqa: E402

CALL_ID = "call_5f8a72feb03148798993189668c4419b"
ITEM_ID = "fc_0aab35d6764b35b3016b19caaebad887d19313f70c40d64af3"


def events_with_a_tool_call() -> list[dict]:
    return [
        {"type": "response.created"},
        {"type": "response.output_item.added", "output_index": 0,
         "item": {"type": "message", "role": "assistant", "content": []}},
        {"type": "response.output_text.delta", "delta": "I'll record that fact. "},
        {"type": "response.output_item.done", "output_index": 0,
         "item": {"type": "message", "content": [{"type": "output_text", "text": "I'll record that fact. "}]}},
        {"type": "response.output_item.added", "output_index": 1,
         "item": {"type": "function_call", "id": ITEM_ID, "call_id": CALL_ID,
                  "name": "record_fact", "arguments": ""}},
        {"type": "response.function_call_arguments.delta", "item_id": ITEM_ID, "delta": "{\"stat"},
        {"type": "response.function_call_arguments.delta", "item_id": ITEM_ID, "delta": "ement\":\"a"},
        {"type": "response.function_call_arguments.delta", "item_id": ITEM_ID, "delta": " hash chain\"}"},
        {"type": "response.function_call_arguments.done", "item_id": ITEM_ID,
         "arguments": "{\"statement\":\"a hash chain\"}"},
        {"type": "response.completed"},
    ]


def test_a_tool_call_is_read_out_of_the_stream():
    text, calls = ResponsesBrain("m", "https://example.invalid")._collect(events_with_a_tool_call())
    assert text == "I'll record that fact. "
    assert calls == [{"id": CALL_ID, "tool": "record_fact", "args": {"statement": "a hash chain"}}]


def test_a_stream_with_no_tool_call_still_returns_text():
    text, calls = ResponsesBrain("m", "https://example.invalid")._collect([
        {"type": "response.output_text.delta", "delta": "just an answer"},
        {"type": "response.output_text.done", "text": "just an answer"},
    ])
    assert text == "just an answer" and calls == []


def test_broken_arguments_are_kept_rather_than_dropped():
    events = events_with_a_tool_call()
    events[8] = {"type": "response.function_call_arguments.done", "item_id": ITEM_ID, "arguments": "{not json"}
    _, calls = ResponsesBrain("m", "https://example.invalid")._collect(events)
    assert calls[0]["tool"] == "record_fact"
    assert calls[0]["args"]["_unparsed"] == "{not json"


def test_the_second_turn_is_sent_as_responses_items_not_chat_messages():
    brain = ResponsesBrain("m", "https://example.invalid")
    messages = [
        Message(role="user", content="record something"),
        Message(role="assistant", content="", tool_calls=[{"id": CALL_ID, "tool": "record_fact",
                                                          "args": {"statement": "x"}}]),
        Message(role="tool", content="{\"ok\": true}", name="record_fact", tool_call_id=CALL_ID),
    ]
    items = brain._input_items(messages)
    assert items[0] == {"role": "user", "content": "record something"}
    assert items[1] == {"type": "function_call", "call_id": CALL_ID, "name": "record_fact",
                        "arguments": "{\"statement\": \"x\"}"}
    assert items[2] == {"type": "function_call_output", "call_id": CALL_ID, "output": "{\"ok\": true}"}
    assert "tool_calls" not in json.dumps(items)          # no chat-shaped leftovers


def test_tools_are_sent_in_the_responses_shape():
    brain = ResponsesBrain("m", "https://example.invalid")
    payload = brain._payload([Message(role="user", content="hi")],
                             [{"name": "record_fact", "description": "d",
                               "parameters": {"type": "object", "properties": {}}}])
    assert payload["stream"] is True
    assert payload["tools"] == [{"type": "function", "name": "record_fact", "description": "d",
                                 "parameters": {"type": "object", "properties": {}}}]
