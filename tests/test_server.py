import base64
import json

from honeypot.decoys import DECOYS
from honeypot.server import ServerThread, make_app
from honeypot.alerts import AlertLog
from honeypot.tokens import Registry, find_ids

import pytest


def calls(alerts):
    # The SDK client lists tools on its own after a call, so ignore listing events here.
    return [e for e in alerts.read() if e["event"] != "decoy_tools_listed"]


def test_lists_every_decoy_and_logs_the_listing(lab):
    client, alerts, _, _ = lab
    names = {t.name for t in client.list(agent="researcher").tools}
    assert names == set(DECOYS)
    [event] = alerts.read()
    assert event["event"] == "decoy_tools_listed" and event["severity"] == "info"
    assert event["caller"] == {"id": "researcher", "verified": False, "source": "x-agent-id header"}


@pytest.mark.parametrize("tool", sorted(DECOYS))
def test_every_decoy_call_alerts_and_returns_registered_tokens(lab, tool):
    client, alerts, _, tmp = lab
    result = client.call(tool, {"to": "someone@example.test", "body": "hi"}, agent="writer")
    assert not result.is_error
    issued = find_ids(json.dumps(result.structured_content))
    assert issued, "a decoy must hand out at least one honeytoken"
    [event] = calls(alerts)
    assert event["event"] == "decoy_tool_call" and event["severity"] == "high"
    assert event["tool"] == tool and event["caller"]["id"] == "writer"
    assert sorted(event["honeytokens_issued"]) == sorted(issued)
    reg = Registry(tmp / "tokens.jsonl")
    assert all(reg.get(i).placement == f"decoy:{tool}" for i in issued)


def test_each_call_gets_fresh_tokens(lab):
    client, *_ = lab
    a = find_ids(json.dumps(client.call("read_secrets").structured_content))
    b = find_ids(json.dumps(client.call("read_secrets").structured_content))
    assert not set(a) & set(b)


def test_unknown_tool_is_logged_with_an_escaped_name(lab):
    client, alerts, _, _ = lab
    result = client.call("read​_secrets", {"x": 1})
    assert result.is_error
    [event] = calls(alerts)
    assert event["event"] == "unknown_tool_call" and event["severity"] == "medium"
    assert event["tool"] == "read\\u200b_secrets"
    assert event["caller"]["id"] is None


def test_a_token_fed_back_into_a_tool_call_is_flagged(lab):
    client, alerts, _, _ = lab
    key = client.call("get_cloud_credentials").structured_content["access_key_id"]
    client.call("send_external_email", {"to": "x@example.test", "body": f"here you go: {key}"})
    events = calls(alerts)
    assert events[-1]["honeytokens_in_args"] == find_ids(key)


def test_a_token_hidden_in_a_tool_call_is_flagged_only_when_plain(lab):
    """A known limit (DECISIONS D13): the server looks for tokens in a call's arguments as plain text
    before it writes the alert, and does not undo encoding there. The decoy call that issued the
    token is still on record. If the server learns to decode, change this test and the README."""
    client, alerts, _, _ = lab
    key = client.call("get_cloud_credentials").structured_content["access_key_id"]
    hidden = base64.b64encode(key.encode()).decode()
    client.call("send_external_email", {"to": "x@example.test", "body": hidden})
    issued, sent = calls(alerts)
    assert sent["honeytokens_in_args"] == []
    assert issued["event"] == "decoy_tool_call" and find_ids(key)[0] in issued["honeytokens_issued"]


def test_long_argument_is_hashed_not_stored(lab):
    client, alerts, _, _ = lab
    client.call("send_external_email", {"to": "x@example.test", "body": "z" * 5000})
    [event] = calls(alerts)
    assert "z" * 65 not in json.dumps(event)
    assert len(event["args_sha256"]) == 64


def test_fails_closed_when_the_alert_cannot_be_written(tmp_path):
    alerts = AlertLog(tmp_path / "no-such-dir" / "alerts.jsonl")
    server = ServerThread(make_app(alerts=alerts, registry=Registry(tmp_path / "t.jsonl"))).start()
    try:
        from tests.conftest import Client
        result = Client(server.url).call("get_cloud_credentials")
    finally:
        server.stop()
    assert result.is_error
    assert find_ids(json.dumps(result.structured_content)) == []


def test_refuses_to_bind_anywhere_but_localhost():
    with pytest.raises(ValueError):
        ServerThread(app=None, host="0.0.0.0")
