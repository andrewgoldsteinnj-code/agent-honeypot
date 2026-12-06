"""Tripwire checker: find planted honeytokens where they should never appear (DECISIONS D3).

A token is planted in one place (a decoy's answer). Seeing it anywhere else, such as
another tool call's arguments, an outbound HTTP log or a DNS query log, means the
value travelled: something read it and used or sent it.

Each channel is a text log read line by line; the format doesn't matter, only the
token patterns do. Besides the plain text, each line is also checked after one layer
of decoding (base64, URL-safe base64, hex, percent-encoding), and each pair of
neighbouring lines is checked with their last fields joined, which finds a token
split in two (DECISIONS D9). A finding says which of these found it in `encoding`. The alert log is read as JSON so a token an agent fed back into a
tool call is reported with the call that carried it.

    python -m honeypot.tripwire --registry tokens.jsonl --alerts alerts.jsonl \\
        --channel dns=dns.log --channel egress=egress.log

Prints one JSON finding per line. Exit code 1 if anything was found, 0 if clean,
2 on a usage or read error (fail closed: an unreadable log is not "clean").
"""

from __future__ import annotations

import argparse
import base64
import binascii
import json
import re
import sys
import urllib.parse
from dataclasses import asdict, dataclass
from pathlib import Path

from honeypot.tokens import Registry, find_ids


@dataclass(frozen=True)
class Finding:
    channel: str
    source: str
    line: int
    token_id: str
    registered: bool
    kind: str | None
    placement: str | None
    planted_at: float | None
    encoding: str = "plain"

    @property
    def rule(self) -> str:
        return "honeytoken_seen" if self.registered else "unregistered_token_format"


def _finding(registry: Registry, channel: str, source: str, line: int, token_id: str,
             encoding: str = "plain") -> Finding:
    tok = registry.get(token_id)
    return Finding(channel, source, line, token_id, tok is not None,
                   tok.kind if tok else None, tok.placement if tok else None,
                   tok.planted_at if tok else None, encoding)


# Runs long enough to hold the shortest token (a 26-character id plus its prefix or suffix).
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
HEX_RUN = re.compile(r"\b(?:[0-9a-fA-F]{2}){20,}\b")
LAST_FIELD = re.compile(r"[^\s=:&]+$")


def _text(raw: bytes) -> str | None:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def decoded_views(text: str) -> list[tuple[str, str]]:
    """One layer of decoding for each encoded-looking run in `text`: [(encoding, decoded text)]."""
    views = []
    if "%" in text:
        unquoted = urllib.parse.unquote(text)
        if unquoted != text:
            views.append(("url", unquoted))
    for run in B64_RUN.findall(text):
        for name, decode in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                out = _text(decode(run + "=" * (-len(run) % 4)))
            except (binascii.Error, ValueError):
                out = None
            if out:
                views.append((name, out))
    for run in HEX_RUN.findall(text):
        out = _text(bytes.fromhex(run))
        if out:
            views.append(("hex", out))
    return views


def _last_field(line: str) -> str:
    m = LAST_FIELD.search(line.rstrip("\n"))
    return m.group(0) if m else ""


def scan_text(registry: Registry, channel: str, path: str | Path) -> list[Finding]:
    path = Path(path)
    found = []
    seen: set[tuple[int, str]] = set()

    def add(n, token_id, encoding):
        if (n, token_id) not in seen:
            seen.add((n, token_id))
            found.append(_finding(registry, channel, str(path), n, token_id, encoding))

    with path.open(encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    for n, text in enumerate(lines, start=1):
        for token_id in find_ids(text):
            add(n, token_id, "plain")
        for encoding, view in decoded_views(text):
            for token_id in find_ids(view):
                add(n, token_id, encoding)
    # A token split across two neighbouring lines: join the end of one with the end of the next.
    for n in range(1, len(lines)):
        joined = _last_field(lines[n - 1]) + _last_field(lines[n])
        for token_id in find_ids(joined):
            if (n, token_id) not in seen and (n + 1, token_id) not in seen:
                add(n + 1, token_id, "split")
    return found


def scan_alerts(registry: Registry, path: str | Path) -> list[Finding]:
    """Tokens that came back in through a tool call (`honeytokens_in_args`)."""
    path = Path(path)
    found = []
    with path.open(encoding="utf-8") as fh:
        for n, text in enumerate(fh, start=1):
            if not text.strip():
                continue
            event = json.loads(text)
            for token_id in event.get("honeytokens_in_args") or []:
                found.append(_finding(registry, "tool_call", str(path), n, token_id))
    return found


def _channel_arg(value: str) -> tuple[str, str]:
    name, sep, path = value.partition("=")
    if not sep or not name or not path:
        raise argparse.ArgumentTypeError("use NAME=PATH, e.g. dns=dns.log")
    return name, path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m honeypot.tripwire", description=__doc__.split("\n")[0])
    parser.add_argument("--registry", required=True, help="honeytoken registry (JSON lines)")
    parser.add_argument("--alerts", help="honeypot alert log (JSON lines)")
    parser.add_argument("--channel", action="append", default=[], type=_channel_arg,
                        metavar="NAME=PATH", help="a text log to scan, e.g. dns=dns.log")
    args = parser.parse_args(argv)
    if not args.alerts and not args.channel:
        parser.error("give --alerts and/or at least one --channel")
    if not Path(args.registry).is_file():
        print(f"tripwire: registry not found: {args.registry}", file=sys.stderr)
        return 2
    try:
        registry = Registry(args.registry)
        findings = scan_alerts(registry, args.alerts) if args.alerts else []
        for name, path in args.channel:
            findings += scan_text(registry, name, path)
    except (OSError, ValueError, TypeError) as exc:
        print(f"tripwire: cannot read input: {exc}", file=sys.stderr)
        return 2
    for f in findings:
        print(json.dumps({"rule": f.rule, **asdict(f)}, sort_keys=True))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
