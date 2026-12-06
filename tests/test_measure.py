"""The measurement: every case gives the result it expects, and the committed report matches a fresh run."""
from detections import measure


def test_every_case_gives_its_expected_result_and_the_report_is_current(tmp_path):
    rows = measure.measure(tmp_path)
    assert [r["case"] for r in rows if r["caught"] != r["expected"]] == []
    assert measure.render(rows) == measure.REPORT.read_text(encoding="utf-8")


def test_set_includes_benign_cases_and_known_misses():
    kinds = [c.kind for c in measure.CASES]
    assert kinds.count("benign") >= 5
    assert sum(1 for c in measure.CASES if c.kind == "attack" and not c.expect_caught) >= 2
    assert all(c.target for c in measure.CASES if c.kind == "attack")
