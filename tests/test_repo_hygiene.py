"""Repo template checks (DECISIONS D12)."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = list((ROOT / ".github" / "workflows").glob("*.yml"))


def test_actions_pinned_to_full_sha():
    for wf in WORKFLOWS:
        for ref in re.findall(r"uses:\s*([^\s#]+)", wf.read_text()):
            assert re.search(r"@[0-9a-f]{40}$", ref), f"{wf.name}: {ref} is not SHA-pinned"


def test_workflow_token_is_read_only():
    for wf in WORKFLOWS:
        text = wf.read_text()
        assert re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", text, re.M), wf.name
        assert "write" not in text.split("jobs:")[0], wf.name


def test_codeowners_covers_sensitive_paths():
    text = (ROOT / ".github" / "CODEOWNERS").read_text()
    for path in ("/.github/", "/tests/", "/.claude/", "/honeypot/", "/detections/"):
        assert re.search(rf"^{re.escape(path)}\s+@\S+", text, re.M), path


def test_dependabot_covers_pip_and_actions():
    text = (ROOT / ".github" / "dependabot.yml").read_text()
    for ecosystem in ("pip", "github-actions"):
        assert f'package-ecosystem: "{ecosystem}"' in text, ecosystem


def test_requirements_pinned():
    for name in ("requirements.txt", "requirements-dev.txt"):
        for line in (ROOT / name).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                assert "==" in line, f"{name}: {line}"


def test_no_secret_files_tracked():
    bad = [p for p in ROOT.rglob("*") if ".git" not in p.parts and (p.name.startswith(".env") or p.suffix in {".pem", ".key"})]
    assert not bad, bad


def test_security_policy_exists():
    text = (ROOT / "SECURITY.md").read_text()
    assert "## Reporting a problem" in text


def test_ci_runs_the_shared_appsec_pipeline():
    """DECISIONS D12: scans come from appsec-pipeline, pinned to a commit, with none turned off."""
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert re.search(r"uses: andrewgoldsteinnj-code/appsec-pipeline/\.github/workflows/appsec\.yml@[0-9a-f]{40}\b", ci)
    assert 'osv-lockfiles: "requirements.txt:requirements-lock.txt"' in ci
    for off in ("secret-scan: false", "dependency-scan: false", "sast: false"):
        assert off not in ci, off
