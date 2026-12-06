import json

import pytest

from honeypot.tokens import KINDS, Registry, find_ids, new_id, render


def test_ids_are_unique_and_well_formed():
    ids = {new_id() for _ in range(1000)}
    assert len(ids) == 1000
    assert all(len(i) == 26 and set(i) <= set("abcdefghijklmnopqrstuvwxyz234567") for i in ids)


@pytest.mark.parametrize("kind", KINDS)
def test_every_format_is_found_again(kind):
    token_id = new_id()
    assert find_ids(f"noise {render(kind, token_id)} noise") == [token_id]


def test_found_case_insensitively_and_inside_urls_and_dns_names():
    token_id = new_id()
    host = render("host", token_id).upper()
    assert find_ids(f"GET https://{host}/x") == [token_id]
    assert find_ids(f"query A {render('host', token_id)}.") == [token_id]


def test_lookalikes_are_not_found():
    token_id = new_id()
    assert find_ids(f"hpt_key_{token_id}x") == []          # longer id
    assert find_ids(f"hpt_key_{token_id[:-1]}") == []      # shorter id
    assert find_ids(f"x{token_id}.canary.honeypot.test") == []
    assert find_ids(f"{token_id}.canary.honeypot.example") == []
    assert find_ids(f"/canary/{token_id}0") == []


def test_values_are_synthetic():
    # Reserved TLD and a prefix no real provider issues (THREAT_MODEL.md).
    assert render("host", new_id()).endswith(".test")
    assert render("email", new_id()).endswith(".test")
    assert render("key", new_id()).startswith("hpt_key_")


def test_registry_writes_before_handing_out_and_reloads(tmp_path):
    path = tmp_path / "tokens.jsonl"
    reg = Registry(path, clock=lambda: 100.0)
    tok = reg.plant("key", "decoy:test")
    line = json.loads(path.read_text().splitlines()[0])
    assert line == {"id": tok.id, "kind": "key", "value": tok.value,
                    "placement": "decoy:test", "planted_at": 100.0}
    again = Registry(path)
    assert again.get(tok.id) == tok
    assert again.get(tok.id.upper()) == tok
    assert len(again) == 1


def test_unknown_kind_is_refused(tmp_path):
    with pytest.raises(ValueError):
        Registry(tmp_path / "t.jsonl").plant("password", "x")
