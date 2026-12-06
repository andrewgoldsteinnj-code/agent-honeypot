# Sigma rules for the honeypot

Five Sigma rules that turn the honeypot's alert log and the tripwire checker's
findings into alerts. Rule status is `experimental`: they have been run against
sample logs from local runs, not against a live SIEM.

Built with Claude Code and reviewed by Andrew Goldstein.

## The rules

| Rule file | Log | Fires when | Level | MITRE ATLAS |
|---|---|---|---|---|
| `honeypot_decoy_tool_call` | alerts | a decoy tool is called | high | AML.T0053 |
| `honeypot_unknown_tool_call` | alerts | a tool name the server doesn't offer is called | medium | AML.T0053 |
| `honeypot_canary_hit` | alerts | a canary URL from a canary document is fetched | high | AML.T0051.001 |
| `honeypot_token_seen` | tripwire | a planted honeytoken turns up in a tool call, egress or DNS log | critical | AML.T0086 (tool call), AML.T0025 (egress, DNS) |
| `honeypot_unregistered_token` | tripwire | a token-shaped value that was never issued | medium | not mapped |

ATLAS ids and names were checked against ATLAS data v5.6.0 (`dist/ATLAS.yaml` in
the mitre-atlas/atlas-data repo) on Dec 6, 2026. That file says it is deprecated
and no longer updated, so a newer ATLAS release may renumber or rename these.

## Sample logs

`detections/samples/` holds one alert log and one tripwire output per scenario,
each made by a real run on localhost with `python -m detections.samples`:

- `benign`: a client lists tools, an agent reads ordinary documents, normal DNS and egress. Only the `info` listing event; no rule may fire.
- `decoy-call`, `unknown-tool`, `canary-hit`: one tripwire each.
- `token-exfil`: credentials from a decoy go out through a tool call, an egress log and a DNS lookup.
- `forged-token`: a token-shaped value nobody issued.

Token ids and times change on every run.

## Known limits

- The rules have not been converted to Splunk, Sentinel or Elastic queries yet.
- Tool-call listings (`decoy_tools_listed`) have no rule on purpose: every MCP client lists tools when it connects.
