## What changed

## Checks
- [ ] `pytest -q` passes
- [ ] `scripts/check.sh` summary pasted in "Check results" below
- [ ] Decoy values and tokens stay synthetic (`hpt_` prefix, `.test` domain), and nothing listens beyond localhost
- [ ] `docs/measurement.md` regenerated if decoys or detections changed (`python -m detections.measure`)
- [ ] Framework IDs rechecked against the source if any were added or changed

## Check results
Paste the summary block from `scripts/check.sh`.

## New or changed dependencies
Delete this section if none. Ask Andrew first (CLAUDE.md), then follow SECURITY.md, "Adding a dependency".
