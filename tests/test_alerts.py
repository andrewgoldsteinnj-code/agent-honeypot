import json

import pytest

from honeypot.alerts import AlertLog, preview, safe_text, sha256


def test_safe_text_escapes_invisible_and_control_characters():
    assert safe_text("read​_secrets") == "read\\u200b_secrets"
    assert safe_text("a\nb\x1b[31m") == "a\\u000ab\\u001b[31m"
    assert safe_text("x" * 70) == "x" * 64 + "...[+6 chars]"


def test_preview_bounds_size_and_depth():
    big = {f"k{i}": "v" * 500 for i in range(20)}
    out = preview(big)
    assert len(out) == 11 and out["..."] == "[+10 keys]"
    assert out["k0"].endswith("...[+436 chars]")
    assert preview({"a": {"b": {"c": {"d": {"e": 1}}}}}) == {"a": {"b": {"c": {"d": "[nested]"}}}}


def test_record_keeps_hash_and_preview_not_full_args(tmp_path):
    log = AlertLog(tmp_path / "a.jsonl", clock=lambda: 5.0)
    args = {"body": "s" * 1000}
    log.record("decoy_tool_call", severity="high", tool="read_secrets",
               caller={"id": "researcher", "verified": False}, args=args)
    line = json.loads((tmp_path / "a.jsonl").read_text())
    assert line["args_sha256"] == sha256(args)
    assert "s" * 65 not in json.dumps(line)
    assert line["time"] == 5.0 and line["severity"] == "high"


def test_record_raises_when_it_cannot_write(tmp_path):
    log = AlertLog(tmp_path / "missing-dir" / "a.jsonl")
    with pytest.raises(OSError):
        log.record("x", severity="info")
