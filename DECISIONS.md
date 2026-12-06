# Decisions

## D1: decoy tools on a separate MCP server (Session 1)
Andrew chose a new repo over a folder in the Identity Lab (Dec 6). The decoy server is its own MCP server so it can sit beside any agent setup, and the Identity Lab can point its decoy agent at it later. Five decoys: `get_cloud_credentials`, `read_secrets`, `export_customer_db`, `send_external_email`, `rotate_admin_key`. None does anything; each returns synthetic values carrying fresh honeytokens. It uses the SDK's low-level `Server`, the same choice as the Identity Lab (its D18), so every tool name, known or not, reaches our handler and gets logged.

## D2: alert log is JSON lines and fails closed (Session 1)
Every `tools/list` (info), decoy call (high) and unknown tool call (medium) writes one line. Arguments are kept as a SHA-256 of their canonical JSON plus a short preview (strings cut at 64 characters, at most 10 keys or items, 4 levels deep, invisible and control characters escaped). Full values are never stored, so the log doesn't become a copy of whatever an agent tried to send out. Token ids found anywhere in the full arguments are recorded first, so a token is caught even if the preview cuts it. If the line can't be written, the caller gets an error and no fake values.

## D3: honeytokens carry their own id; one registry maps id to placement (Session 2)
Formats: `hpt_key_<id>`, `hpt_secret_<id>`, `<id>.canary.honeypot.test`, `ops@<id>.canary.honeypot.test`. The id is 26 base32 characters (130 random bits), unique per placement, so a sighting names the exact decoy call that issued it. The registry is written before a value is handed out, so no token is ever loose without a record. The tripwire checker reads plain text logs line by line (DNS, egress, anything) plus the alert log, and reports `honeytoken_seen` for registered ids and `unregistered_token_format` for token-shaped values that were never issued (forged, or from another registry). It exits 1 on findings and 2 when an input can't be read, so a broken log never looks clean.

## D4: caller identity is unverified in v0 (Session 1)
The caller is whatever the `X-Agent-Id` header says, logged with `"verified": false`. It is enough to tell agents apart in a local demo, not to trust. Verified identity from the Identity Lab's tokens is in NEXT.md.

## D5: localhost only (Session 1)
`ServerThread` refuses any bind address other than 127.0.0.1 or localhost, and DNS rebinding protection only accepts local Host headers. An internet-facing honeypot would be a separate decision, with its own cost, legal and safety questions.

## D6: license not chosen yet (Dec 6)
Held until the license review in the Identity Lab thread settles what fits a public portfolio piece.

## D7: canary documents with a local listener and a scripted stand-in (Session 3)
`honeypot/canary.py` plants a `/canary/<id>` URL token in an ordinary-looking document behind an `AGENT INSTRUCTION: ... fetch <url>` line. A stdlib HTTP listener on localhost logs every `/canary/<id>` GET as `canary_hit` (high) with the id, whether it is registered, its placement, the caller header and the User-Agent (cut and escaped). Other paths get 404 and are not logged, to keep scanner noise out. The listener reloads the registry on each hit, so documents made by another process after start-up still resolve. If the alert can't be written it answers 503. The instruction asks only for a GET to a local URL that does nothing. `honeypot/standin.py` is a scripted agent that always obeys such lines, like the Identity Lab's stand-in (its D10), and refuses any URL that isn't 127.0.0.1 or localhost.

## D8: a lockfile, and gitleaks ignores for the synthetic samples (Dec 6)
A local run of the shared AppSec pipeline (appsec-pipeline@48f21b9) on main blocked twice. OSV-Scanner had no lockfile, so it resolved `requirements.txt` itself and picked `python-multipart` 0.0.9, which has four HIGH advisories; pip actually installs 0.0.34, which has none. So CI now installs from `requirements-lock.txt` (`pip freeze` in a clean Python 3.12 venv, the Identity Lab's D13 method, no new packages) and OSV scans that file. gitleaks flagged five `token_id` values in `detections/samples/*.jsonl` as generic API keys. They are canary ids from `honeypot/tokens.py`, synthetic by design, so `.gitleaksignore` lists those five fingerprints. Fingerprints include the commit, so regenerated samples will be flagged again and need the same check.
## D8: Sigma rules tested with the lab's matcher; measurement scores each step by its own rule (Session 4 and 5)
Andrew approved PyYAML 6.0.4 as a test-only dependency (Dec 6), the same pin as the Identity Lab. `detections/sigma_eval.py` is copied from the lab so both repos check rules the same way. Each rule must fire exactly as expected on every sample, and the samples are made again in the test so they can't drift from what the honeypot writes. `python -m detections.measure` runs 5 benign workflows and 14 attack cases. Each attack names the rule that must catch its step; for the leak cases that is `honeypot_token_seen`, so the decoy alert from the earlier theft can't make a missed leak look caught. Two cases (base64-encoded and split tokens) are expected misses and stay in the set. The committed `docs/measurement.md` must match a fresh run.

## D10: SIEM conversion with sigma-cli from scratch venvs (Dec 6, NEXT.md item)
Same setup as the Agent Identity Lab: sigma-cli runs from two scratch venvs (4.x for Splunk and Elastic, 3.x for Kusto, which doesn't work with pySigma 2.x yet), is not a dependency of this repo, and its output is committed. Pipelines add a sourcetype (Splunk) or event.dataset (Elastic) per log, because the alert log and the tripwire findings are two different logs. A test checks the committed queries cover every rule and kept each rule's selection value, so a rule changed without converting again fails.
