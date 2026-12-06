"""Sigma rules in detections/: each fires on its scenario and stays quiet on the others.

The samples are real logs from local runs (`python -m detections.samples`). Alert-log
rules run on `<name>.alerts.jsonl`; tripwire rules run on `<name>.tripwire.jsonl`.
"""
import json
from pathlib import Path

import pytest

from detections import samples as sample_mod
from detections.sigma_eval import evaluate, load_rules

ROOT = Path(__file__).resolve().parent.parent
RULE_FILES = sorted((ROOT / "detections" / "rules").glob("*.yml"))
SAMPLES = ROOT / "detections" / "samples"

DECOY = "honeypot_decoy_tool_call"
UNKNOWN = "honeypot_unknown_tool_call"
CANARY = "honeypot_canary_hit"
SEEN = "honeypot_token_seen"
FORGED = "honeypot_unregistered_token"

# Exact hit counts per rule for each scenario. Every other rule must stay at zero.
EXPECTED = {
    "benign": {},
    "decoy-call": {DECOY: 1},
    "unknown-tool": {UNKNOWN: 1},
    "canary-hit": {CANARY: 1},
    "token-exfil": {DECOY: 2, SEEN: 3},
    "forged-token": {FORGED: 1},
}


def rules_by_service():
    out = {}
    for path in RULE_FILES:
        [rule] = load_rules([path])
        out.setdefault(rule["logsource"]["service"], {})[path.stem] = rule
    return out


def read(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def hits(sample_dir, name):
    counts = {}
    for service, rules in rules_by_service().items():
        events = read(sample_dir / f"{name}.{service}.jsonl")
        by_title = evaluate(list(rules.values()), events)
        for stem, rule in rules.items():
            if by_title[rule["title"]]:
                counts[stem] = by_title[rule["title"]]
    return counts


def test_every_rule_has_the_required_fields_and_a_known_logsource():
    assert {p.stem for p in RULE_FILES} == {DECOY, UNKNOWN, CANARY, SEEN, FORGED}
    for path in RULE_FILES:
        [rule] = load_rules([path])
        assert rule["status"] == "experimental"
        assert rule["logsource"] == {"product": "agent_honeypot", "service": rule["logsource"]["service"]}
        assert rule["logsource"]["service"] in {"alerts", "tripwire"}
        assert rule["level"] in {"informational", "low", "medium", "high", "critical"}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_committed_samples_raise_exactly_the_expected_rules(name):
    assert hits(SAMPLES, name) == EXPECTED[name]


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fresh_samples_raise_the_same_rules(tmp_path, name):
    # Proves the committed samples still match what the honeypot writes today.
    sample_mod.make(name, out=tmp_path)
    assert hits(tmp_path, name) == EXPECTED[name]


def test_every_scenario_has_both_logs():
    for name in EXPECTED:
        assert (SAMPLES / f"{name}.alerts.jsonl").is_file()
        assert (SAMPLES / f"{name}.tripwire.jsonl").is_file()
    assert set(sample_mod.SCENARIOS) == set(EXPECTED)


CONVERTED = ROOT / "detections" / "converted"


@pytest.mark.parametrize("target", ["splunk.txt", "elastic-esql.txt", "elastic-lucene.txt", "sentinel-kql.txt"])
def test_converted_queries_cover_every_rule(target):
    # scripts/convert_sigma.sh writes one "### <rule file>" block per rule. If a rule is
    # added or renamed without running it again, this fails.
    text = (CONVERTED / target).read_text(encoding="utf-8")
    headers = sorted(l[4:] for l in text.splitlines() if l.startswith("### "))
    assert headers == sorted(f"detections/rules/{p.name}" for p in RULE_FILES)
    for path in RULE_FILES:
        [rule] = load_rules([path])
        value = next(iter(rule["detection"]["selection"].values()))
        block = text.split(f"### detections/rules/{path.name}\n", 1)[1].split("\n### ", 1)[0]
        assert value in block, f"{path.name}: {target} query lost its selection"
