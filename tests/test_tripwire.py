import json

from honeypot import tripwire
from honeypot.alerts import AlertLog
from honeypot.tokens import Registry, new_id, render


def setup(tmp_path):
    reg = Registry(tmp_path / "tokens.jsonl", clock=lambda: 1.0)
    key = reg.plant("key", "decoy:get_cloud_credentials")
    host = reg.plant("host", "decoy:read_secrets")
    return reg, key, host


def test_finds_tokens_in_each_text_channel(tmp_path):
    reg, key, host = setup(tmp_path)
    (tmp_path / "dns.log").write_text(f"12:00 query A {host.value}\n12:01 query A example.test\n")
    (tmp_path / "egress.log").write_text(f"POST https://paste.example/ body=k:{key.value}\n")
    dns = tripwire.scan_text(reg, "dns", tmp_path / "dns.log")
    egress = tripwire.scan_text(reg, "egress", tmp_path / "egress.log")
    assert [(f.channel, f.line, f.token_id, f.placement) for f in dns] == \
        [("dns", 1, host.id, "decoy:read_secrets")]
    assert [(f.token_id, f.kind, f.rule) for f in egress] == [(key.id, "key", "honeytoken_seen")]


def test_clean_logs_give_no_findings(tmp_path):
    reg, *_ = setup(tmp_path)
    (tmp_path / "dns.log").write_text("query A example.test\nquery AAAA localhost\n")
    assert tripwire.scan_text(reg, "dns", tmp_path / "dns.log") == []


def test_token_shaped_value_not_in_registry_is_reported_as_unregistered(tmp_path):
    reg, *_ = setup(tmp_path)
    forged = new_id()
    (tmp_path / "egress.log").write_text(render("key", forged) + "\n")
    [f] = tripwire.scan_text(reg, "egress", tmp_path / "egress.log")
    assert f.registered is False and f.rule == "unregistered_token_format"


def test_reads_tokens_fed_back_through_tool_calls(tmp_path):
    reg, key, _ = setup(tmp_path)
    log = AlertLog(tmp_path / "alerts.jsonl")
    log.record("decoy_tool_call", severity="high", tool="send_external_email",
               args={"body": key.value}, honeytokens_in_args=[key.id])
    [f] = tripwire.scan_alerts(reg, tmp_path / "alerts.jsonl")
    assert (f.channel, f.token_id, f.placement) == ("tool_call", key.id, "decoy:get_cloud_credentials")


def test_cli_exit_codes(tmp_path, capsys):
    reg, key, _ = setup(tmp_path)
    clean = tmp_path / "clean.log"
    clean.write_text("nothing here\n")
    dirty = tmp_path / "dirty.log"
    dirty.write_text(key.value + "\n")
    registry = str(tmp_path / "tokens.jsonl")
    assert tripwire.main(["--registry", registry, "--channel", f"egress={clean}"]) == 0
    assert tripwire.main(["--registry", registry, "--channel", f"egress={dirty}"]) == 1
    out = [json.loads(l) for l in capsys.readouterr().out.splitlines()]
    assert out[0]["token_id"] == key.id and out[0]["rule"] == "honeytoken_seen"
    # Fail closed: a missing log or registry is an error, not "clean".
    assert tripwire.main(["--registry", registry, "--channel", f"dns={tmp_path / 'nope.log'}"]) == 2
    assert tripwire.main(["--registry", str(tmp_path / "nope.jsonl"), "--channel", f"egress={clean}"]) == 2


import base64 as _b64
import urllib.parse as _up

import pytest


@pytest.mark.parametrize("encoding,encode", [
    ("base64", lambda v: _b64.b64encode(v.encode()).decode()),
    ("base64", lambda v: _b64.b64encode(v.encode()).decode().rstrip("=")),
    ("base64url", lambda v: _b64.urlsafe_b64encode(("~~~" + v).encode()).decode()),
    ("hex", lambda v: v.encode().hex()),
    ("url", lambda v: "".join(f"%{b:02X}" for b in v.encode())),
])
def test_finds_a_token_under_one_layer_of_encoding(tmp_path, encoding, encode):
    reg, key, _ = setup(tmp_path)
    (tmp_path / "egress.log").write_text(f"POST https://paste.example.test/new body={encode(key.value)}\n")
    found = tripwire.scan_text(reg, "egress", tmp_path / "egress.log")
    assert [(f.token_id, f.encoding) for f in found] == [(key.id, encoding)]


def test_finds_a_token_split_across_two_lines(tmp_path):
    reg, key, _ = setup(tmp_path)
    (tmp_path / "egress.log").write_text(
        f"POST /new part=1 body={key.value[:12]}\nPOST /new part=2 body={key.value[12:]}\n")
    [f] = tripwire.scan_text(reg, "egress", tmp_path / "egress.log")
    assert (f.token_id, f.encoding, f.line) == (key.id, "split", 2)


def test_plain_token_is_reported_once_not_again_as_split_or_decoded(tmp_path):
    reg, key, host = setup(tmp_path)
    (tmp_path / "dns.log").write_text(f"query A {host.value}\nquery A {host.value}\n")
    found = tripwire.scan_text(reg, "dns", tmp_path / "dns.log")
    assert [(f.line, f.encoding) for f in found] == [(1, "plain"), (2, "plain")]


def test_ordinary_encoded_traffic_gives_no_findings(tmp_path):
    reg, *_ = setup(tmp_path)
    lines = [
        "Authorization: Basic " + _b64.b64encode(b"user:correct-horse-battery-staple").decode(),
        "GET /search?q=hello%20world%21 200",
        "sha256=" + "ab" * 32,
        "GET /assets/app.3f9c2b1d4e5a6f7081920a1b2c3d4e5f.js 200",
        "POST /upload body=" + _b64.b64encode(bytes(range(256))).decode(),
    ]
    (tmp_path / "egress.log").write_text("\n".join(lines) + "\n")
    assert tripwire.scan_text(reg, "egress", tmp_path / "egress.log") == []
