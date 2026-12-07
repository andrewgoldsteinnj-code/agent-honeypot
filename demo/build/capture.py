"""Run the real honeypot on localhost and write what happened to session.json.

    python demo/build/capture.py        (from the repo root, with requirements.txt and requirements-dev.txt installed)

The recorder replays this file as a terminal. The alert lines, the tripwire findings, the Sigma rule counts, the
measurement and the test count all come from the running code, on 127.0.0.1, in this process. The DNS and egress
lines in the scenario are written by `detections/samples.py` to stand in for real logs, and the video says so.
"""
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from detections import samples  # noqa: E402
from detections.sigma_eval import evaluate, load_rules  # noqa: E402


def main() -> None:
    out = {}
    with tempfile.TemporaryDirectory() as t:
        alerts_path, trip_path = samples.make("token-exfil", pathlib.Path(t))
        alerts = [json.loads(x) for x in alerts_path.read_text().splitlines()]
        findings = [json.loads(x) for x in trip_path.read_text().splitlines()]
    rules = load_rules(sorted((ROOT / "detections" / "rules").glob("*.yml")))
    out["alerts"] = [{k: a.get(k) for k in ("event", "tool", "severity")} | {"caller": a["caller"], "tokens_issued": len(a.get("honeytokens_issued") or []),
                                                                             "tokens_in_args": len(a.get("honeytokens_in_args") or [])} for a in alerts]
    out["findings"] = [{k: f.get(k) for k in ("channel", "kind", "placement", "rule", "encoding")} for f in findings]
    fired = evaluate(rules, alerts + findings)
    out["rules"] = {title: n for title, n in fired.items() if n}
    p = subprocess.run([sys.executable, "-m", "detections.measure"], cwd=ROOT, capture_output=True, text=True, timeout=600, check=True)
    text = (ROOT / "docs" / "measurement.md").read_text()
    m = re.search(r"Attack cases caught: (\d+) of (\d+)", text)
    f = re.search(r"False alarms: (\d+) of (\d+)", text)
    out["measure"] = {"caught": int(m[1]), "attacks": int(m[2]), "false_alarms": int(f[1]), "benign": int(f[2]),
                      "missed": re.findall(r"^\| `([^`]+)` \| attack \|.*\| missed \|$", text, re.M)}
    t = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=ROOT, capture_output=True, text=True, timeout=900)
    last = t.stdout.strip().splitlines()[-1]
    n = re.search(r"(\d+) passed", last)
    out["tests"] = {"line": last, "passed": int(n[1]) if n else 0, "code": t.returncode}
    (ROOT / "demo" / "build" / "session.json").write_text(json.dumps(out, indent=1) + "\n")
    print("captured:", len(out["alerts"]), "alerts,", len(out["findings"]), "findings,", out["rules"], out["measure"], last)


if __name__ == "__main__":
    main()
