# Progress

## Dec 6: Sessions 1 and 2
- Decoy MCP server (`honeypot/server.py`, `honeypot/decoys.py`) with five decoy tools, localhost only.
- Alert log (`honeypot/alerts.py`): JSON lines, hashed and redacted arguments, fails closed.
- Honeytokens and registry (`honeypot/tokens.py`), tripwire checker (`honeypot/tripwire.py`) for tool calls, DNS and egress logs.
- 31 tests.

## Dec 6: Session 3
- Canary documents and local listener (`honeypot/canary.py`), scripted stand-in agent (`honeypot/standin.py`).
- 40 tests.

## Dec 6: Sessions 4 and 5
- Five Sigma rules with sample logs from local runs, checked against ATLAS data v5.6.0, tested with the Identity Lab's matcher.
- Measurement (`python -m detections.measure`, `docs/measurement.md`): 12 of 14 attack cases caught, 0 false alarms in 5 benign workflows; both misses are known gaps.
- 56 tests.

## Dec 6: tripwire decoding
- One layer of base64, hex and percent-encoding, plus two-piece split rejoin (D9). Measurement now 15 of 18 attacks caught, 0 false alarms in 6 benign workflows; the three misses are double encoding, reversing and a three-way split. 64 tests.
