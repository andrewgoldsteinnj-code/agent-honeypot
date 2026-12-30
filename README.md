# agent-honeypot

Decoy MCP tools and honeytokens that flag a misbehaving AI agent.

An agent doing its job has no reason to call `get_cloud_credentials` or `export_customer_db` on a server it was never told about. So this server offers those tools, does nothing when they're called, and logs every call. The fake values it hands back carry honeytokens, unique ids that let a checker find them again in DNS logs, outbound traffic or later tool calls. One sighting tells you which decoy call issued the value and when.

Synthetic data only, localhost only.

## Run it

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m honeypot --port 8010        # decoy MCP server at http://127.0.0.1:8010/mcp
pytest -q
python -m detections.measure         # catch rate and false alarms
```

Point an MCP client at the server. Every call lands in `alerts.jsonl`, and every honeytoken handed out lands in `tokens.jsonl`.

Check logs for tokens that travelled:

```bash
python -m honeypot.tripwire --registry tokens.jsonl --alerts alerts.jsonl \
    --channel dns=dns.log --channel egress=egress.log
```

The exit code is 0 when the logs are clean, 1 when a token was found, and 2 when an input couldn't be read.

Make a canary document and run its listener:

```bash
python -m honeypot.canary make --base http://127.0.0.1:8011 > doc.md
python -m honeypot.canary serve --port 8011
```

## Results

From [docs/measurement.md](docs/measurement.md), on localhost with a scripted agent that always falls for injected instructions:

- 15 of 18 attack cases caught. The three misses are a stolen key that was base64-encoded twice, reversed, or split into three pieces. All three are known gaps.
- 0 false alarms in 6 benign workflows, one of them full of ordinary encoded values. That is a small sample.

These numbers show the tripwires fire when touched and stay quiet otherwise. They don't show how often a real model would fall for a decoy.

## What's here

| Part | File | What it does |
|---|---|---|
| Decoy server | `honeypot/server.py`, `honeypot/decoys.py` | Five decoy tools over MCP (streamable HTTP). Logs listings, decoy calls and unknown tool names. |
| Alert log | `honeypot/alerts.py` | JSON lines. Arguments are hashed and previewed, never stored whole. Fails closed. |
| Honeytokens | `honeypot/tokens.py` | Fake keys, secrets, canary hostnames and emails, each with a unique id, recorded before being handed out. |
| Canary documents | `honeypot/canary.py`, `honeypot/standin.py` | A document with a planted "fetch this URL" line, and a localhost listener that logs any agent that obeys it. Tested with a scripted agent that always obeys. |
| Tripwire checker | `honeypot/tripwire.py` | Finds planted tokens in DNS logs, egress logs or any text log, including under one layer of encoding or split in two, and plain tokens that an agent fed back into a tool call. |
| Sigma rules | `detections/` | Five rules over the alert log and tripwire findings, with sample logs from real local runs, and the same rules as Splunk, Elastic and Sentinel queries. |
| Browser page | `web/` | Call a decoy, hide the token it returns in a log in eight ways and run the tripwire, in your browser, with no server. A JavaScript copy of the checker, tested against the Python on more than 15,000 checks ([web/README.md](web/README.md)). |

Design choices are in [DECISIONS.md](DECISIONS.md), and what this catches and misses is in [THREAT_MODEL.md](THREAT_MODEL.md).

## Known limits

- **Caller identity is unverified.** It comes from an `X-Agent-Id` header. Verified identity from the Agent Identity Lab's tokens is planned.
- **Sigma rules are experimental.** They are tested on sample logs and converted to Splunk, Elastic and Sentinel queries, but the queries have not been run in a SIEM.
- **The test agent is scripted to be fooled.** It shows the tripwires fire when they should, not how often a real model falls for a canary.
- **One layer of decoding.** The tripwire undoes one layer of base64, hex or percent-encoding and rejoins a token split in two. Double encoding, reversing or a three-way split still get through, and an attacker who knows the checker can always choose a transform it doesn't undo.
- **Tool calls are checked for plain tokens only.** The server looks for tokens in a call's arguments before it writes the alert, and it does not decode there. A token that is base64-encoded, hex-encoded or percent-encoded inside an argument is not flagged by the alert-log scan, although the decoy call that issued it is still logged. The web and DNS logs do get the one-layer decoding ([DECISIONS.md](DECISIONS.md) D13).
- **The browser page is a copy, not the Python.** It is tested against the Python on the same inputs, and its character tables are made from Python 3.12, so the tests that compare them need that version.
- **A honeypot only sees what touches it.** It complements access control and monitoring and does not replace them.
- **Personal project, not production software.** It has been tested on localhost only.
- **License is MIT**, see LICENSE.

Built with Claude Code and reviewed by Andrew Goldstein.
