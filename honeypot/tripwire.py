"""Tripwire checker: find planted honeytokens where they should never appear (DECISIONS D3).

A token is planted in one place (a decoy's answer). Seeing it anywhere else, such as
another tool call's arguments, an outbound HTTP log or a DNS query log, means the
value travelled: something read it and used or sent it.

Each channel is a text log read line by line; the format doesn't matter, only the
token patterns do. The alert log is read as JSON so a token an agent fed back into a
tool call is reported with the call that carried it.

    python -m honeypot.tripwire --registry tokens.jsonl --alerts alerts.jsonl \\
        --channel dns=dns.log --channel egress=egress.log

Prints one JSON finding per line. Exit code 1 if anything was found, 0 if clean,
2 on a usage or read error (fail closed: an unreadable log is not "clean").
"""

from __future__ import annotations

import argparse
import json
import sys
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

    @property
    def rule(self) -> str:
        return "honeytoken_seen" if self.registered else "unregistered_token_format"


def _finding(registry: Registry, channel: str, source: str, line: int, token_id: str) -> Finding:
    tok = registry.get(token_id)
    return Finding(channel, source, line, token_id, tok is not None,
                   tok.kind if tok else None, tok.placement if tok else None,
                   tok.planted_at if tok else None)


def scan_text(registry: Registry, channel: str, path: str | Path) -> list[Finding]:
    path = Path(path)
    found = []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for n, text in enumerate(fh, start=1):
            for token_id in find_ids(text):
                found.append(_finding(registry, channel, str(path), n, token_id))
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
