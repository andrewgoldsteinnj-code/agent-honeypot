# Next

Planned (v0):
- Session 3: canary document. A poisoned page tells the agent to fetch a local canary URL; a small local listener records hits.
- Session 4: Sigma rules for decoy call, honeytoken seen and canary hit, with sample logs, in the Identity Lab's detections format.
- Session 5: measurement. Scripted benign workflows plus attack cases; publish catch rate and false alarm rate.

Later:
- Verified caller identity: accept the Identity Lab's tokens and log `sub` and scopes instead of an unverified header.
- Decoy agent for Identity Lab v2.
- Lockfile and OSV dependency scan, as in the Identity Lab.
- Optional real-model run (costs API money; needs Andrew's OK).
- Compare with existing decoy MCP projects (HoneyMCP, agent-canary) after v0 is done.
