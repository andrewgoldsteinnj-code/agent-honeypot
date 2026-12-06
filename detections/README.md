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

## SIEM queries

`scripts/convert_sigma.sh` runs `sigma check` and converts the rules for Splunk (SPL),
Elastic (ES|QL and Lucene) and Microsoft Sentinel (KQL). The output is committed in
`detections/converted/`, so the queries can be read without installing anything. A test
checks that every rule has a query in every file and that each query kept its selection.

sigma-cli is not a dependency of this repo. It ran from two scratch venvs, the same
versions the Agent Identity Lab used, because the Kusto backend does not yet work with
pySigma 2.x:

| Target | Packages |
|---|---|
| Splunk, Elastic | sigma-cli 4.1.2, pySigma 2.4.0, pysigma-backend-splunk 3.1.0, pySigma-backend-elasticsearch 2.2.0 |
| Sentinel (Kusto) | sigma-cli 3.1.0, pySigma 1.5.1, pySigma-backend-kusto 1.0.1 |

The pipelines in `detections/pipelines/` scope each query to the right log:
`sourcetype="agent_honeypot:alerts"` or `agent_honeypot:tripwire` in Splunk, and
`event.dataset:agent_honeypot.alerts` or `agent_honeypot.tripwire` in Elastic. In Elastic the
alert log's `event` field is renamed to `honeypot.event`, because a top-level `event` string
would clash with the ECS `event` object that holds `event.dataset`. Rename it the same way at ingest. The Kusto
output has no table name. Put the table in front, for example a custom
`HoneypotAlerts_CL` for the alert rules and `HoneypotTripwire_CL` for the tripwire rules.

## Known limits

- The converted queries have not been run in a SIEM. They were checked by `sigma check`
  and by the test above, not against data loaded into Splunk, Elastic or Sentinel.
- The Kusto queries use `=~` (case-insensitive equals), which is how that backend
  converts plain Sigma strings.
- Tool-call listings (`decoy_tools_listed`) have no rule on purpose: every MCP client lists tools when it connects.
