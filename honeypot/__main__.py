"""Run the decoy MCP server on localhost.

    python -m honeypot [--port 8010] [--alerts alerts.jsonl] [--registry tokens.jsonl]
"""

from __future__ import annotations

import argparse
import time

from honeypot.alerts import AlertLog
from honeypot.server import ServerThread, make_app
from honeypot.tokens import Registry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m honeypot")
    parser.add_argument("--port", type=int, default=8010)
    parser.add_argument("--alerts", default="alerts.jsonl")
    parser.add_argument("--registry", default="tokens.jsonl")
    args = parser.parse_args(argv)
    app = make_app(alerts=AlertLog(args.alerts), registry=Registry(args.registry))
    server = ServerThread(app, port=args.port).start()
    print(f"decoy MCP server on {server.url} (localhost only)")
    print(f"alerts -> {args.alerts}   honeytokens -> {args.registry}")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
