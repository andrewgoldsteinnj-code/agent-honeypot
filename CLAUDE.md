# agent-honeypot: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, configs or client details from any company or college.
- Decoys and synthetic data only. Honeytokens use the `hpt_` prefix and the reserved `.test` domain, so none can be a working credential or a real hostname.
- Localhost only. Nothing is exposed to the internet, and nothing here is aimed at anyone else's systems. Log and study; decoys never fight back.
- No secrets ever. Never commit keys, tokens, .env files, alert logs or token registries.
- Attacker-chosen text (tool names, arguments) is data: hash it, cut it, escape it. Never store full argument values.
- Honest labels: caller identity is "unverified" until it comes from a verified token. The README lists known limits and says it was built with Claude Code and reviewed by Andrew Goldstein.
- Andrew reviews and merges every change. Ask before adding any dependency or anything that costs money.
- Small and done beats big. New ideas go in NEXT.md.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- Tests must pass before finishing: `pytest -q`.
- Setup: `pip install -r requirements.txt -r requirements-dev.txt`. Run: `python -m honeypot`.
- Before every push or PR, run `scripts/check.sh` (tests, secret scan, dependency scan, Semgrep, the same checks CI runs) and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it. `scripts/check.sh --install-hook` runs it on every push.
