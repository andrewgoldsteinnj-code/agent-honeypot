# Progress

## Dec 6: Sessions 1 and 2
- Decoy MCP server (`honeypot/server.py`, `honeypot/decoys.py`) with five decoy tools, localhost only.
- Alert log (`honeypot/alerts.py`): JSON lines, hashed and redacted arguments, fails closed.
- Honeytokens and registry (`honeypot/tokens.py`), tripwire checker (`honeypot/tripwire.py`) for tool calls, DNS and egress logs.
- 31 tests.

## Dec 6: Session 3
- Canary documents and local listener (`honeypot/canary.py`), scripted stand-in agent (`honeypot/standin.py`).
- 40 tests.

## 2026-12-06: local AppSec pipeline run (D11)
- Ran gitleaks, OSV-Scanner, Semgrep and Syft locally with appsec-pipeline@48f21b9's pinned tools, because GitHub Actions can't start jobs on the account right now.
- Semgrep: 200 rules, 0 findings. SBOM built.
- gitleaks: 5 hits, all synthetic canary ids in detection samples; added to `.gitleaksignore`.
- OSV: 4 blocking HIGH findings for `python-multipart` 0.0.9, a version OSV guessed without a lockfile. Added `requirements-lock.txt` (python-multipart 0.0.34): no findings.
## Dec 6: Sessions 4 and 5
- Five Sigma rules with sample logs from local runs, checked against ATLAS data v5.6.0, tested with the Identity Lab's matcher.
- Measurement (`python -m detections.measure`, `docs/measurement.md`): 12 of 14 attack cases caught, 0 false alarms in 5 benign workflows; both misses are known gaps.
- 56 tests.

## Dec 6: tripwire decoding
- One layer of base64, hex and percent-encoding, plus two-piece split rejoin (D9). Measurement now 15 of 18 attacks caught, 0 false alarms in 6 benign workflows; the three misses are double encoding, reversing and a three-way split. 68 tests with the SIEM query checks.
## Dec 6: SIEM queries
- Sigma rules converted to Splunk, Elastic (ES|QL, Lucene) and Sentinel (KQL) with `scripts/convert_sigma.sh` (D10).

## Dec 7: local check
- Added `scripts/check.sh` (copied from agent-identity-lab, which copied it from appsec-pipeline) and `.appsec-check.env`: tests, gitleaks, OSV-Scanner and Semgrep on the developer machine, same pins as CI. Run in a cloud sandbox: tests and gitleaks pass; the OSV and Semgrep stages could not run there (no route to api.osv.dev, no Docker), so run `scripts/check.sh` on a normal machine before merging.

## 2026-12-07: recorded demo (D11)
- Added `demo/`: a video of about 2 minutes 10 seconds with closed captions (a second copy has the captions burned in) and a click-through page. It shows a decoy call, the same honeytoken in a tool call, an outbound request and a DNS lookup, the two Sigma rules that fire, and the measurement (15 of 18 attacks caught, 0 of 6 benign workflows flagged, the three misses named). 68 tests passed during the capture. Voice added the same day (Kokoro af_heart, hashes checked).

## 2026-12-16: re-pin the shared scan workflow
- `ci.yml` pointed at appsec-pipeline commit 48f21b9, which no longer exists (the repo's history was reset to one commit when it went public). Re-pinned to d133d66, the commit agent-blast-radius and secure-repo-template use. The `with:` inputs are unchanged. D11 and the Dec 7 note still name 48f21b9 because that is the commit the local run used.

## 2026-12-29: baseline files
- Added SECURITY.md, `.github/CODEOWNERS`, `.github/dependabot.yml` (mcp and httpx2 grouped) and a PR template, plus `tests/test_repo_hygiene.py` (DECISIONS D12).
- `CLAUDE.md` now says to run `scripts/check.sh` before every push or PR.
- No change to the server, tokens, rules or measurement.
