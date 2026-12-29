# Security

This repo holds a decoy MCP server, honeytoken tools and detection rules. The server binds to localhost only, and every token, key and document in it is synthetic (DECISIONS D3, D5). It doesn't connect to any outside service.

## Reporting a problem
Please don't open a public issue for a security problem. Use GitHub's "Report a vulnerability" button on the Security tab. If the button isn't there, open an issue that says only that you have a security report, with no details, and the owner will reply with a way to send it.

## What CI blocks
The scans run from the shared [appsec-pipeline](https://github.com/andrewgoldsteinnj-code/appsec-pipeline) workflow, pinned to a commit. `scripts/check.sh` runs the same stages on a developer machine.
- A secret in any commit (gitleaks, full history). The only allowances are the synthetic token ids in `detections/samples/` (DECISIONS D11).
- A high or critical finding with a fixed release in `requirements.txt` or `requirements-lock.txt` (OSV-Scanner).
- A Semgrep finding rated ERROR, HIGH or CRITICAL, or a Semgrep scan that fails.
- A failed test (pytest).

## Adding a dependency
Ask Andrew first (CLAUDE.md). Pin it in `requirements.txt` and remake `requirements-lock.txt` (DECISIONS D11).
