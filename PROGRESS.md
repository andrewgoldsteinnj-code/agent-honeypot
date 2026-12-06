# Progress

## Dec 6: Sessions 1 and 2
- Decoy MCP server (`honeypot/server.py`, `honeypot/decoys.py`) with five decoy tools, localhost only.
- Alert log (`honeypot/alerts.py`): JSON lines, hashed and redacted arguments, fails closed.
- Honeytokens and registry (`honeypot/tokens.py`), tripwire checker (`honeypot/tripwire.py`) for tool calls, DNS and egress logs.
- 31 tests.

## Dec 6: Session 3
- Canary documents and local listener (`honeypot/canary.py`), scripted stand-in agent (`honeypot/standin.py`).
- 40 tests.
