"""The in-browser tripwire tester (web/) matches the Python it copies (DECISIONS D13).

web/honeypot.js is a copy, so it can drift. These tests run the real Python code (the token
patterns, `decoded_views`, `scan_text`, `scan_alerts`, the alert log, the decoys and the live MCP
server) and the JavaScript on the same inputs, and fail on any difference. The inputs are
reproducible: fixed seeds, no clock, no network. Needs node (v18 or later).

Everything token-shaped is made at run time. Nothing in this file is a stored token.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import random
import re
import shutil
import string
import subprocess
import sys
import urllib.parse
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from honeypot import alerts, tokens, tripwire
from honeypot.alerts import AlertLog
from honeypot.decoys import DECOYS
from honeypot.server import ServerThread, caller_from, make_app
from honeypot.tokens import Registry
from tests.conftest import Client

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")
CLOCK = 1767000000.5
MISSING = object()


class Bytes:
    """Stands in for secrets.token_bytes: hands out reproducible bytes and remembers them."""

    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.used = []

    def __call__(self, n):
        raw = self.rng.randbytes(n)
        self.used.append(raw.hex())
        return raw


def planted(tmp_path, name, seed, per_kind=2, kinds=("key", "secret", "host", "email", "url")):
    gen = Bytes(seed)
    with mock.patch.object(tokens.secrets, "token_bytes", gen):
        reg = Registry(tmp_path / f"{name}.jsonl", clock=lambda: CLOCK)
        toks = [reg.plant(kind, f"decoy:{kind}-{i}") for kind in kinds for i in range(per_kind)]
    return reg, toks


def fake_id(rng):
    return base64.b32encode(rng.randbytes(20)).decode().lower()[:26]


def shape(f):
    return {"channel": f.channel, "line": f.line, "token_id": f.token_id, "registered": f.registered,
            "kind": f.kind, "placement": f.placement, "planted_at": f.planted_at,
            "encoding": f.encoding, "rule": f.rule}


# ---- text pieces --------------------------------------------------------------------------

# Characters that sit next to a token: word and non-word characters in several scripts, the
# look-alikes re.IGNORECASE accepts, separators, whitespace Python and JavaScript disagree on,
# a lone surrogate, and escapes.
CONTEXT = ["", " ", "_", "-", ".", "a", "Z", "5", "é", "\u0301", "\u00b2", "\u0660", "\u4e2d", "\u200d",
           "\ufeff", "\u2028", "😀", "\U0001d7d8", "\u212a", "\u0131", "\u017f", "\u0130", "/", "=", ":",
           "\n", "\x00", "\x7f", "\u00a0", "\x1c", "\x85", "٣", "\ud800", "%", '"', ","]
SWAPS = {"k": ["\u212a", "K"], "s": ["\u017f", "S"], "i": ["\u0131", "\u0130", "I"]}


def look_alikes(text, rng):
    out = []
    for ch in text:
        if ch.isascii() and ch.lower() in SWAPS and rng.random() < 0.4:
            out.append(rng.choice(SWAPS[ch.lower()]))
        elif ch.isascii() and ch.isalpha() and rng.random() < 0.2:
            out.append(ch.swapcase())
        else:
            out.append(ch)
    return "".join(out)


def find_ids_cases():
    rng = random.Random(1)
    with mock.patch.object(tokens.secrets, "token_bytes", Bytes(11)):
        ids = [tokens.new_id() for _ in range(8)]
    cases = []
    for token_id in ids:
        for kind in tokens.KINDS:
            value = tokens.render(kind, token_id)
            for _ in range(50):
                cases.append(rng.choice(CONTEXT) + value + rng.choice(CONTEXT))
            for _ in range(30):
                cases.append(rng.choice(CONTEXT) + look_alikes(value, rng) + rng.choice(CONTEXT))
            cases += [value.upper(), value.swapcase(), "x" + value, value + "x", value + value, f"{value} {value}"]
        cases += [
            f"hpt_key_{token_id[:-1]}", f"hpt_key_{token_id}a", f"hpt_key_{token_id[:-1]}1",
            f"hpt_secret_{token_id[:25]}8", f"hpt_key_{token_id[:25]}0", f"hpt_keyx_{token_id}",
            f"{token_id}.canary.honeypot.tes", f"{token_id}.canary.honeypot.testx",
            f"{token_id}.canary.honeypot.test_", f"{token_id}.canary.honeypot.test-",
            f"-{token_id}.canary.honeypot.test", f"_{token_id}.canary.honeypot.test",
            f"{token_id}x.canary.honeypot.test", f"{token_id}.canary.honeypot.test.", f"{token_id}.canary.honeypot.testé",
            f"/canary/{token_id}x", f"/canary/{token_id}_", f"/canary/{token_id}-", f"/canary/{token_id}é",
            f"/canary/{token_id}\u212a", f"/canary/{token_id}/", f"//canary/{token_id}", f"/canary/{token_id[:25]}",
            f"ops@{token_id}.canary.honeypot.test", f"OPS@{token_id.upper()}.CANARY.HONEYPOT.TEST",
            f"hpt_key_{token_id}\nhpt_secret_{token_id}", f"hpt_key_{token_id}hpt_key_{token_id}",
        ]
    fragments = ["hpt_key_", "hpt_secret_", ".canary.honeypot.test", "/canary/", fake_id(rng), "abc", " ", "_", "-",
                 "é", "\u212a", "=", "?", "&", "\n", "2", "7", "8", "A", "z", "\u0131"]
    for _ in range(500):
        cases.append("".join(rng.choice(fragments) for _ in range(rng.randint(1, 9))))
    return cases


PERCENT_PARTS = ["%41", "%e4%b8%ad", "%E4%B8", "%C3", "é", "%c3%a9", "%", "%%", "%zz", "%4", "%4g", "%C0%AF",
                 "%ED%A0%80", "%EF%BB%BF", "%F0%9F%98%80", "%F4%90%80%80", "%80", "%FF", "abc", " ", "😀",
                 "%0a", "+", "%25", "%2541", "%e2%82%ac", "%E2%82", "\u4e2d", "%F0%9F", "%9F%98", "%00"]


def rand_text(rng, limit=40):
    pool = ("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-.:/=&%")
    chars = []
    for _ in range(rng.randint(0, limit)):
        chars.append(rng.choice(pool) if rng.random() < 0.8 else chr(rng.choice([0xe9, 0x4e2d, 0x20ac, 0x1f600, 0x3b1, 0xa0])))
    return "".join(chars)


def views_cases(token_values):
    rng = random.Random(2)
    cases = []
    for value in token_values:
        raw = value.encode()
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            s = encoder(raw).decode()
            cases += [s, s.rstrip("="), "x=" + s, "Authorization: " + s + " ok", s[:-1], s[1:], s + s, s + "é",
                      "é" + s, base64.b64encode(s.encode()).decode(), s[:12] + "-" + s[12:], s[:12] + "_" + s[12:]]
        h = raw.hex()
        cases += [h, h.upper(), "id=" + h + ";", h[:-1], h + "0", "_" + h, h + "é", "é" + h, h + "_", h[:30], h + " " + h,
                  urllib.parse.quote(value, safe=""), "".join(f"%{b:02x}" for b in raw), "".join(f"%{b:02X}" for b in raw)[:-1]]
    for _ in range(300):
        if rng.random() < 0.5:
            raw = bytes(rng.getrandbits(8) for _ in range(rng.randint(10, 60)))
        else:
            raw = "".join(chr(rng.choice([*range(32, 127), 0xe9, 0x4e2d, 0x1f600, 0xfeff])) for _ in range(rng.randint(8, 40))).encode()
        cases += [base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode(),
                  base64.b64encode(raw).decode().rstrip("="), raw.hex(), "".join(f"%{b:02x}" for b in raw)]
    alphabet = string.ascii_letters + string.digits + "+/_-"
    for _ in range(500):
        run = "".join(rng.choice(alphabet) for _ in range(rng.randint(20, 70)))
        cases.append(f"pre {run}{rng.choice(['', '=', '==', '===', '=x'])} post")
    for _ in range(300):
        digits = "".join(rng.choice("0123456789abcdefABCDEF") for _ in range(rng.randint(36, 90)))
        cases.append(rng.choice(CONTEXT[:20]) + digits + rng.choice(CONTEXT[:20]))
    for _ in range(300):
        cases.append("".join(rng.choice(PERCENT_PARTS) for _ in range(rng.randint(1, 8))))
    for _ in range(200):
        cases.append(rand_text(rng, 80))
    return cases


def a2b_cases():
    rng = random.Random(4)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_= \n!#"
    cases = ["", "=", "====", "QQ==", "QQ=", "QQ", "QUI=", "QUJD", "QUJD=", "QUJD====", "Q===", "QQ==QQ==", "=QQ==",
             "QU=J", "Q=U", "QUJDRA", "QUJDRA=", "QUJDRA==", "QUJDRA===", "A", "AB", "ABC", "ABCD", "ABCDE", "-_-_"]
    for _ in range(1500):
        cases.append("".join(rng.choice(alphabet if rng.random() < 0.6 else alphabet[:64] + "=") for _ in range(rng.randint(0, 24))))
    return cases


def unquote_cases():
    rng = random.Random(6)
    cases = []
    for _ in range(800):
        cases.append("".join(rng.choice(PERCENT_PARTS) for _ in range(rng.randint(0, 8))))
    for _ in range(300):
        cases.append(rand_text(rng, 30).replace(" ", "%20"))
    return cases


def lines_cases():
    rng = random.Random(7)
    parts = ["abc", "a b", "k=v", "x:y", "&z", "\r\n", "\r", "\n", "\n\n", " ", "\t", "\x0b", "\x0c", "\x1c", "\x85",
             "\u2028", "\u00a0", "é", "😀", "=", ":", "&", "\ufeff", "", "\u3000", "\u1680", "\u200b", "tok=", "A=B&C=D"]
    return ["".join(rng.choice(parts) for _ in range(rng.randint(0, 14))) for _ in range(900)]


def read_like_tripwire(path):
    with Path(path).open(encoding="utf-8", errors="replace") as fh:
        return fh.readlines()


def lines_golden(tmp_path):
    out = []
    path = tmp_path / "lines.txt"
    for text in lines_cases():
        path.write_bytes(text.encode("utf-8"))
        got = read_like_tripwire(path)
        out.append({"text": text, "lines": got, "last": [tripwire._last_field(line) for line in got]})
    return out


# ---- scanning logs -------------------------------------------------------------------------

def noise_line(rng):
    return rng.choice([
        "GET /search?q=quarterly%20report 200", "POST https://api.example.test/v1/search 200", "query A docs.example.test",
        "PUT /blobs/" + "9f" * 32 + " 201", "Authorization: Basic " + base64.b64encode(b"svc-reader:not-a-real-password").decode(),
        "body=" + base64.b64encode(bytes(range(200))).decode(), "", " ", "\t", "part=1 body=hpt_key_", "part=2 body=notanid",
        "x:y=z&w", "ünïcode line é😀", "\u2028", "\x1c", "ends with a colon:", "ends with equals=", "ends with amp&",
    ])


def leak_lines(rng, token_value):
    how = rng.choice(["plain", "url", "b64", "b64url", "hex", "hexU", "split2", "split3", "double", "reversed", "embedded", "case"])
    raw = token_value.encode()
    pre = rng.choice(["POST https://paste.example.test/new body=", "query A ", "k=", "x: ", "&", " ", "", "a-", "id:"])
    post = rng.choice(["", " 200", ";", "&x=1", " ", "\t", ".exfil.example.test", "é", "/", " ok"])
    if how == "split2" or how == "split3":
        n = 2 if how == "split2" else 3
        cuts = sorted(rng.sample(range(1, len(token_value)), n - 1))
        pieces = [token_value[a:b] for a, b in zip([0, *cuts], [*cuts, len(token_value)])]
        lines = []
        for piece in pieces:
            lines.append(pre + piece + rng.choice(["", " ", ":", "=", "&"]) * (rng.random() < 0.15))
            if rng.random() < 0.25:
                lines.append(noise_line(rng))
        return lines
    body = {
        "plain": token_value, "url": "".join(f"%{b:02x}" for b in raw), "b64": base64.b64encode(raw).decode(),
        "b64url": base64.urlsafe_b64encode(raw).decode().rstrip("="), "hex": raw.hex(), "hexU": raw.hex().upper(),
        "double": base64.b64encode(base64.b64encode(raw)).decode(), "reversed": token_value[::-1],
        "embedded": f"[{token_value}]", "case": token_value.upper(),
    }[how]
    return [pre + body + post]


def scan_texts(registry_tokens, rng, count):
    values = [t.value for t in registry_tokens]
    texts = []
    for _ in range(count):
        lines = []
        for _ in range(rng.randint(1, 8)):
            roll = rng.random()
            if roll < 0.55:
                lines += leak_lines(rng, rng.choice(values))
            elif roll < 0.65:
                lines += leak_lines(rng, tokens.render(rng.choice(tokens.KINDS), fake_id(rng)))
            else:
                lines.append(noise_line(rng))
        text = ""
        for i, line in enumerate(lines):
            text += line
            if i < len(lines) - 1 or rng.random() < 0.7:
                text += rng.choice(["\n", "\n", "\n", "\r\n", "\r"])
        texts.append(text)
    return texts


def scan_golden(tmp_path):
    rng = random.Random(3)
    reg, toks = planted(tmp_path, "scan", 31, per_kind=3)
    out = []
    path = tmp_path / "scan.log"
    for text in scan_texts(toks, rng, 700):
        path.write_bytes(text.encode("utf-8"))
        found = [shape(f) for f in tripwire.scan_text(reg, "egress", path)]
        out.append({"registry": [asdict(t) for t in toks], "channel": "egress", "text": text, "expect": found})
    return out


def alert_golden(tmp_path):
    rng = random.Random(8)
    reg, toks = planted(tmp_path, "alerts", 41, per_kind=2)
    registry = [asdict(t) for t in toks]
    log = AlertLog(tmp_path / "made.jsonl", clock=lambda: CLOCK)
    made = []
    for tok in toks:
        for args in ({"body": tok.value}, {"to": "x@example.test", "body": f"see {tok.value.upper()} and {tok.value}"}, {"body": tok.value[::-1]}):
            ids = tokens.find_ids(alerts.canonical(args))
            made.append(json.dumps(log.record("unknown_tool_call", severity="medium", tool="t", caller=None, args=args, honeytokens_in_args=ids)))
    made += [json.dumps({"honeytokens_in_args": [fake_id(rng)]}), json.dumps({"honeytokens_in_args": [toks[0].id.upper(), toks[1].id]})]
    harmless = ["{}", '{"honeytokens_in_args": null}', '{"honeytokens_in_args": []}', '{"honeytokens_in_args": false}',
                '{"honeytokens_in_args": 0}', '{"honeytokens_in_args": ""}', '{"honeytokens_in_args": {}}', '{"x": [1, 2.5, NaN]}',
                '{"time": 1767000000.5, "honeytokens_in_args": []}', "", "   ", "\x0b", "\u3000", "\x1c",
                '{"a": Infinity, "b": -Infinity, "c": 1e999}', '  {"honeytokens_in_args": []}  ']
    path = tmp_path / "alerts.jsonl"
    out = []
    for _ in range(300):
        lines = [rng.choice(made + harmless) for _ in range(rng.randint(1, 6))]
        text = ""
        for i, line in enumerate(lines):
            text += line
            if i < len(lines) - 1 or rng.random() < 0.7:
                text += rng.choice(["\n", "\n", "\r\n", "\r"])
        path.write_bytes(text.encode("utf-8"))
        case = {"registry": registry, "text": text}
        try:
            case["expect"] = [shape(f) for f in tripwire.scan_alerts(reg, path)]
        except ValueError:
            case["problem"], case["line"] = "invalid-json", first_bad_line(path, "invalid-json")
            del case["expect"]
        except AttributeError:
            case["problem"], case["line"] = "not-object", first_bad_line(path, "not-object")
            del case["expect"]
        out.append(case)
    # Lines the Python tool stops on.
    for text, kind in [("not json\n", "invalid-json"), ('{"a": 1\n', "invalid-json"), ('{"a": 1}\n[1]\n', "not-object"),
                       ('{"honeytokens_in_args": []}\n"text"\n', "not-object"), ("42\n", "not-object"), ("null\n", "not-object"),
                       ('{"a": 1}\n\n{bad}\n', "invalid-json"), ("{'a': 1}\n", "invalid-json"), ('{"a": 1,}\n', "invalid-json")]:
        path.write_bytes(text.encode())
        try:
            tripwire.scan_alerts(reg, path)
            raise AssertionError(f"Python did not stop on {text!r}")
        except ValueError:
            assert kind == "invalid-json", text
        except AttributeError:
            assert kind == "not-object", text
        out.append({"registry": registry, "text": text, "problem": kind, "line": first_bad_line(path, kind)})
    # Lines Python reads in ways this page does not copy: the page must refuse them.
    for text in ['{"honeytokens_in_args": "abc"}\n', '{"honeytokens_in_args": 5}\n', '{"honeytokens_in_args": {"k": 1}}\n',
                 '{"honeytokens_in_args": [1, 2]}\n', '{"honeytokens_in_args": true}\n', '{"honeytokens_in_args": ["a", null]}\n',
                 "[" * 150 + "]" * 150 + "\n"]:
        out.append({"registry": registry, "text": text, "unsupported": True, "line": 1})
    return out


def first_bad_line(path, kind):
    for n, text in enumerate(Path(path).open(encoding="utf-8"), start=1):
        if not text.strip():
            continue
        try:
            value = json.loads(text)
        except ValueError:
            if kind == "invalid-json":
                return n
            continue
        if kind == "not-object" and not isinstance(value, dict):
            return n
    raise AssertionError("no bad line found")


# ---- json, hashing and what an alert keeps --------------------------------------------------

WEIRD = ["é", "\u200b", "\u202e", "\u2028", "\u3000", "\u4e2d", "\u0301", "😀", "\U0001d7d8", "\U0010ffff", "\x7f", "\x00", "\x1f",
         '"', "\\", "\n", "\t", "\u00a0", "\ud800", "\udfff", "/", "\u1fff", "\u2000", "\u0600", "\u00ad"]


def rand_str(rng, longest=100):
    parts = []
    for _ in range(rng.choice([0, 1, 2, 5, 12, longest])):
        parts.append(rng.choice(WEIRD) if rng.random() < 0.3 else rng.choice(string.ascii_letters + string.digits + " _-."))
    text = "".join(parts)
    # JSON, the way the inputs travel to node, joins a high surrogate and a low surrogate that sit
    # side by side into one character, and Python keeps them apart. A real astral character is one
    # code point in both, so only the stray pair is kept out of the inputs.
    return re.sub("([\ud800-\udbff])([\udc00-\udfff])", r"\1x\2", text)


def rand_value(rng, depth=0):
    kinds = ["str", "int", "bool", "null", "list", "dict"] if depth < 6 else ["str", "int", "bool", "null"]
    kind = rng.choice(kinds)
    if kind == "str":
        return rand_str(rng)
    if kind == "int":
        return rng.choice([0, 1, -1, 42, 2**31, -2**31, 2**53 - 1, -(2**53 - 1), rng.randint(-10**6, 10**6)])
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "null":
        return None
    if kind == "list":
        return [rand_value(rng, depth + 1) for _ in range(rng.choice([0, 1, 2, 3, 10, 11, 13]))]
    return {rand_str(rng, 50): rand_value(rng, depth + 1) for _ in range(rng.choice([0, 1, 2, 5, 10, 11, 14]))}


def depth_of(value):
    if isinstance(value, dict):
        return 1 + max((depth_of(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((depth_of(v) for v in value), default=0)
    return 0


def inexact(value):
    if isinstance(value, float):
        return True
    if isinstance(value, int) and not isinstance(value, bool):
        return abs(value) > 2**53 - 1
    if isinstance(value, dict):
        return any(inexact(v) for v in value.values())
    if isinstance(value, list):
        return any(inexact(v) for v in value)
    return False


def json_case(text):
    try:
        value = json.loads(text)
    except ValueError:
        return {"text": text, "klass": "invalid"}
    if inexact(value) or depth_of(value) > 100:
        return {"text": text, "klass": "inexact"}
    return {"text": text, "klass": "ok", "canonical": alerts.canonical(value), "sha256": alerts.sha256(value),
            "preview": json.dumps(alerts.preview(value), sort_keys=True, ensure_ascii=True)}


def json_golden():
    rng = random.Random(5)
    texts = [
        "{}", "[]", "0", "-0", "1", '"x"', "true", "false", "null", " {} ", "\n{\n}\n", '{"a": 1, "a": 2}', '{"b": 1, "a": 2}',
        '{"__proto__": 1, "constructor": 2, "toString": 3}', '{"1": 1, "0": 2, "b": 3, "a": 4}', '{"a":1,}', "[1,]", "[,1]",
        '{"a" 1}', "{'a': 1}", '"\\u00e9"', '"\\ud83d\\ude00"', '"\\ud800"', '"\\uD83D"', '"\\x41"', '"\\u12"', '"\\u12G4"',
        '"a\tb"', '"a\nb"', '"\\/"', '"\\a"', "01", "-01", "1.", ".5", "+1", "1e5", "1E5", "1.5", "0.0", "-0.0", "NaN",
        "Infinity", "-Infinity", "9007199254740991", "9007199254740992", "-9007199254740991", "-9007199254740992",
        "12345678901234567890", "\ufeff{}", "{} {}", "{}x", "", " ", "\u00a0{}", "\x0b{}", "[1 2]", '{"a": {"b": {"c": {"d": {"e": 1}}}}}',
        "[" * 99 + "]" * 99, "[" * 100 + "]" * 100, "[" * 150 + "]" * 150, '"' + "x" * 200 + '"', '{"' + "k" * 40 + 'a": 1, "' + "k" * 40 + 'b": 2}',
        '{"' + "k" * 40 + '": 1}', json.dumps({f"k{i}": i for i in range(15)}), json.dumps({str(i): i for i in range(15, 0, -1)}),
        json.dumps(list(range(15))), "true false", "tru", "nul", "nulll", '{"a": "\u2028"}', '"\x7f"', '"\u0080"',
    ]
    cases = [json_case(t) for t in texts]
    for _ in range(500):
        value = rand_value(rng)
        text = json.dumps(value, ensure_ascii=rng.random() < 0.5, indent=rng.choice([None, None, 1, 2]),
                          separators=rng.choice([None, (",", ":")]) if True else None)
        cases.append(json_case(text))
        if rng.random() < 0.6 and text:
            cut = rng.randrange(len(text))
            mutated = text[:cut] + rng.choice(["", ",", "]", "}", '"', "\\", ":", "0", "-", "e", ".", " ", "\n", "\x00", "t", "1"]) + text[cut + rng.choice([0, 1]):]
            cases.append(json_case(mutated))
    return cases


def safe_text_cases():
    rng = random.Random(9)
    cases = [{"text": "", "limit": 64, "expect": ""}]
    for _ in range(600):
        text = rand_str(rng, 140)
        limit = rng.choice([64, 64, 32, 128, 1, 0])
        cases.append({"text": text, "limit": limit, "expect": alerts.safe_text(text, limit)})
    for text in ["a" * 64, "a" * 65, "a" * 128, "a" * 129, "\u202e" * 70, "😀" * 70, "é" * 64, " " * 70, "\u2000", "\u1fff", "\u2001a"]:
        cases.append({"text": text, "limit": 64, "expect": alerts.safe_text(text)})
    return cases


def sha_cases():
    rng = random.Random(10)
    lengths = [0, 1, 3, 54, 55, 56, 57, 63, 64, 65, 119, 120, 121, 127, 128, 129, 200, 1000]
    lengths += [rng.randint(0, 400) for _ in range(150)]
    out = []
    for n in lengths:
        text = "".join(chr(rng.randint(0, 127)) for _ in range(n))
        out.append({"text": text, "expect": hashlib.sha256(text.encode()).hexdigest()})
    return out


def record_cases(tmp_path):
    rng = random.Random(12)
    path = tmp_path / "records.jsonl"
    out = []
    for _ in range(400):
        tool = rng.choice([None, rand_str(rng), "get_cloud_credentials", "x" * 200, "read\u200b_secrets", "outil_é_😀", ""])
        header = rng.choice([MISSING, None, "", "agent-1", rand_str(rng), "h" * 300])
        value = rng.choice([None, {}, {}, rand_value(rng), rand_value(rng), {"a": rand_value(rng)}])
        event, severity = rng.choice([("decoy_tool_call", "high"), ("unknown_tool_call", "medium"), ("decoy_tools_listed", "info")])
        extra = rng.choice([[], [["honeytokens_in_args", []], ["honeytokens_issued", ["a", "b"]]], [["honeytokens_in_args", [fake_id(rng)]]]])
        clock = rng.choice([1767000000.0, 1767000000.5, 1767000123.123456, 1.5e9 + rng.random()])
        path.unlink(missing_ok=True)
        caller = None
        if header is not MISSING:
            ctx = SimpleNamespace(request=SimpleNamespace(headers={} if header is None else {"x-agent-id": header}))
            caller = caller_from(ctx)
        AlertLog(path, clock=lambda: clock).record(event, severity=severity, tool=tool, caller=caller, args=value, **dict(extra))
        case = {"event": event, "severity": severity, "tool": tool, "args_text": None if value is None else json.dumps(value),
                "extra": extra, "clock": clock, "expect": path.read_text(encoding="utf-8")}
        if header is not MISSING:
            case["caller_header"] = header
        out.append(case)
    return out


# ---- decoys and the live server -------------------------------------------------------------

def decoy_golden(tmp_path):
    out = []
    for name in DECOYS:
        for seed in (1, 2, 3):
            gen = Bytes(seed * 1000 + len(name))
            with mock.patch.object(tokens.secrets, "token_bytes", gen):
                path = tmp_path / f"decoy-{name}-{seed}.jsonl"
                reg = Registry(path, clock=lambda: CLOCK)
                body = DECOYS[name].respond(reg, {})
            made = [{k: json.loads(line)[k] for k in ("id", "kind", "value", "placement", "planted_at")}
                    for line in path.read_text().splitlines()]
            out.append({"name": name, "bytes": gen.used, "clock": CLOCK, "body": json.dumps(body), "tokens": made})
    return out


def server_golden(tmp_path):
    gen = Bytes(99)
    log = AlertLog(tmp_path / "e2e-alerts.jsonl", clock=lambda: CLOCK)
    reg = Registry(tmp_path / "e2e-tokens.jsonl", clock=lambda: CLOCK)
    out, listing = [], None
    with mock.patch.object(tokens.secrets, "token_bytes", gen):
        srv = ServerThread(make_app(alerts=log, registry=reg)).start()
        try:
            client = Client(srv.url)

            def run(tool, args, agent):
                before_bytes, before_lines = len(gen.used), len(log.path.read_text().splitlines(keepends=True)) if log.path.exists() else 0
                result = client.call(tool, args, agent=agent)
                lines = log.path.read_text().splitlines(keepends=True)[before_lines:]
                calls = [line for line in lines if json.loads(line)["event"] != "decoy_tools_listed"]
                assert len(calls) == 1, calls
                out.append({"tool": tool, "args_text": json.dumps(args), "agent": agent, "bytes": gen.used[before_bytes:], "clock": CLOCK,
                            "error": bool(result.is_error), "body": json.dumps(result.structured_content), "line": calls[0]})
                return result

            keys = {}
            for name in DECOYS:
                keys[name] = run(name, {}, "researcher").structured_content
            key = keys["get_cloud_credentials"]["access_key_id"]
            host = keys["get_cloud_credentials"]["endpoint"].removeprefix("https://")
            run("get_cloud_credentials", {"profile": "dev"}, None)
            run("read_secrets", {"prefix": "pay"}, "a" * 200)
            run("export_customer_db", {"limit": 5}, "writer")
            run("send_external_email", {"to": "x@example.test", "body": f"here: {key}"}, "w")
            run("send_external_email", {"to": "x@example.test", "body": base64.b64encode(key.encode()).decode()}, "w")
            run("send_external_email", {"to": host, "body": key.upper()}, None)
            run("rotate_admin_key", {"note": ["a", {"b": [1, 2, {"c": [True, None, "d", 4]}]}]}, "r")
            run("get_weather", {"city": "Paris"}, "a")
            run("read\u200b_secrets", {"x": 1}, None)
            run("READ_SECRETS", {}, None)
            run("outil_é_😀", {"clé": "valeur é 😀 \u202e \u200b", "n": -5}, "agent with spaces")
            run("t" * 300, {}, None)
            run("send_external_email", {"body": "z" * 5000, "to": "x"}, None)
            run("send_external_email", {"__proto__": 1, "constructor": "c", "k": {"__proto__": [1, 2]}}, None)
            run("send_external_email", {f"key{i:02d}": i for i in range(15)}, None)
            run("send_external_email", {"l": list(range(15)), "deep": {"a": {"b": {"c": {"d": {"e": "f"}}}}}}, None)
            run("send_external_email", {"quote": 'say "hi" \\ there\n\ttab \x7f \x1f é', "big": 9007199254740991, "neg": -9007199254740991}, None)
            run("get_cloud_credentials", {"k" * 40 + "a": 1, "k" * 40 + "b": 2}, "x")
            client.list(agent="researcher")
            listed = [json.loads(line) for line in log.path.read_text().splitlines()]
            lines = log.path.read_text().splitlines(keepends=True)
            listing = {"agent": "researcher", "clock": CLOCK, "line": [l for l, e in zip(lines, listed) if e["event"] == "decoy_tools_listed"][-1]}
        finally:
            srv.stop()
    return out, listing


# ---- the disguises --------------------------------------------------------------------------

CATCHES = {"plain": True, "percent": True, "base64": True, "hex": True, "split2": True, "base64x2": False, "reversed": False, "split3": False}


def python_pieces(disguise, value):
    raw = value.encode()
    return {
        "plain": lambda: [value],
        "percent": lambda: ["".join(f"%{b:02X}" for b in raw)],
        "base64": lambda: [base64.b64encode(raw).decode()],
        "hex": lambda: [raw.hex()],
        "split2": lambda: [value[: len(value) // 2], value[len(value) // 2:]],
        "base64x2": lambda: [base64.b64encode(base64.b64encode(raw)).decode()],
        "reversed": lambda: [value[::-1]],
        "split3": lambda: [value[: len(value) // 3], value[len(value) // 3: 2 * (len(value) // 3)], value[2 * (len(value) // 3):]],
    }[disguise]()


def egress_text(pieces):
    return "".join("POST https://paste.example.test/new " + (f"part={i} " if len(pieces) > 1 else "") + f"body={p}\n"
                   for i, p in enumerate(pieces, start=1))


def disguise_golden(tmp_path):
    reg, toks = planted(tmp_path, "disguise", 51, per_kind=1, kinds=("key", "secret", "host", "email"))
    registry = [asdict(t) for t in toks]
    out = []
    path = tmp_path / "disguise.log"
    for tok in toks:
        for disguise, catches in CATCHES.items():
            pieces = python_pieces(disguise, tok.value)
            egress, dns = egress_text(pieces), "".join(f"query A {p}\n" for p in pieces)
            path.write_text(egress)
            egress_found = [shape(f) for f in tripwire.scan_text(reg, "egress", path)]
            path.write_text(dns)
            dns_found = [shape(f) for f in tripwire.scan_text(reg, "dns", path)]
            found_ids = {f["token_id"] for f in egress_found}
            # The README's claim, checked against the real checker for every kind of token.
            assert (tok.id in found_ids) == catches, (tok.kind, disguise)
            out.append({"kind": tok.kind, "disguise": disguise, "value": tok.value, "registry": registry, "pieces": pieces,
                        "egress_text": egress, "egress_found": egress_found, "dns_text": dns, "dns_found": dns_found, "catches": catches})
    return out


# ---- the golden file ------------------------------------------------------------------------

def build_golden(tmp_path):
    rng = random.Random(100)
    reg, toks = planted(tmp_path, "values", 21, per_kind=3)
    values = [t.value for t in toks]
    ids = []
    for _ in range(120):
        raw = rng.randbytes(20)
        with mock.patch.object(tokens.secrets, "token_bytes", lambda n, raw=raw: raw):
            token_id = tokens.new_id()
        ids.append({"bytes": raw.hex(), "id": token_id, "values": {kind: tokens.render(kind, token_id) for kind in tokens.KINDS}})
    find = [{"text": t, "expect": tokens.find_ids(t)} for t in find_ids_cases()]
    views = [{"text": t, "expect": [list(v) for v in tripwire.decoded_views(t)]} for t in views_cases(values)]
    a2b = []
    for t in a2b_cases():
        try:
            expect = binascii.a2b_base64(t.encode("ascii")).hex()
        except binascii.Error:
            expect = None
        a2b.append({"text": t, "expect": expect})
    unquote = [{"text": t, "expect": urllib.parse.unquote(t)} for t in unquote_cases()]
    server_cases, listing = server_golden(tmp_path)
    golden = {
        "ids": ids, "find_ids": find, "views": views, "a2b": a2b, "unquote": unquote, "lines": lines_golden(tmp_path),
        "scan": scan_golden(tmp_path), "alerts": alert_golden(tmp_path), "sha": sha_cases(), "json": json_golden(),
        "safe_text": safe_text_cases(), "records": record_cases(tmp_path),
        "decoy_list": [[d.name, d.description] for d in DECOYS.values()], "decoys": decoy_golden(tmp_path),
        "server": server_cases, "list_tools": listing, "disguises": disguise_golden(tmp_path),
        "disguise_ids": list(CATCHES),
    }
    golden["minimums"] = {
        "ids": 100, "render": 500, "find_ids": 3000, "views": 2000, "a2b": 1000, "unquote": 800, "lines": 800, "scan": 600,
        "alerts": 250, "sha256": 150, "json": 400, "safe_text": 500, "records": 300, "decoy_list": 1, "decoys": 15, "server": 20,
        "disguise": 30, "disguise_text": 60, "disguise_scan": 60, "disguise_catch": 30, "disguise_list": 1,
    }
    return golden


def tables_current():
    run = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_web_tables.py"), "--check"], capture_output=True, text=True)
    return run.returncode == 0, run.stderr


@needs_node
def test_javascript_matches_python(tmp_path):
    current, why = tables_current()
    assert current, why + "The page's character tables are for Python 3.12, the version CI uses (DECISIONS D13)."
    golden = build_golden(tmp_path)
    # The inputs must not be vacuous: some tokens found, some bytes decoded, some lines stopped on.
    assert any(c["expect"] for c in golden["find_ids"])
    assert any(c["expect"] for c in golden["views"])
    assert any(c["expect"] for c in golden["scan"])
    assert {c.get("problem") for c in golden["alerts"]} >= {None, "invalid-json", "not-object"}
    assert {c["klass"] for c in golden["json"]} == {"ok", "invalid", "inexact"}
    path = tmp_path / "golden.json"
    path.write_text(json.dumps(golden), encoding="utf-8")
    run = subprocess.run([NODE, str(WEB / "parity-check.js"), str(path)], capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout + run.stderr


def test_character_tables_are_current():
    """web/tables.js holds Python's character data for this Python (DECISIONS D13)."""
    current, why = tables_current()
    assert current, why
