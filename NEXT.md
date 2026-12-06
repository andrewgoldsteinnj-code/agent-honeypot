# Next

Planned (v0):
- v0 is done.

Later:
- Convert the Sigma rules to Splunk, Sentinel and Elastic queries with sigma-cli, as in the Identity Lab.
- Tripwire: decode base64, hex and URL encoding before matching, and join split values (the two misses in docs/measurement.md).
- Load the samples into Splunk Free or Elastic and run the converted queries there.
- More benign workflows, so the false alarm number means more than 0 of 5.
- Verified caller identity: accept the Identity Lab's tokens and log `sub` and scopes instead of an unverified header.
- Decoy agent for Identity Lab v2.
- Lockfile and OSV dependency scan, as in the Identity Lab.
- Optional real-model run (costs API money; needs Andrew's OK).
- Compare with existing decoy MCP projects (HoneyMCP, agent-canary) after v0 is done.
