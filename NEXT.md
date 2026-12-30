# Next

Planned (v0):
- v0 is done.

Later:
- Load the samples into Splunk Free or Elastic and run the converted queries there.
- More benign workflows, so the false alarm number means more than 0 of 6.
- Verified caller identity: accept the Identity Lab's tokens and log `sub` and scopes instead of an unverified header.
- Decoy agent for Identity Lab v2.
- Lockfile and OSV dependency scan, as in the Identity Lab.
- Optional real-model run (costs API money; needs Andrew's OK).
- Compare with existing decoy MCP projects (HoneyMCP, agent-canary) after v0 is done.
- Decode a tool call's arguments the way the tripwire decodes a log line (one layer of base64, hex or percent-encoding, and a split across two calls), so an encoded token in an argument shows up in `honeytokens_in_args`. Then change `test_a_token_hidden_in_a_tool_call_is_flagged_only_when_plain` and the known limit in the README, and add an encoded tool-call case to `detections/measure.py`.
