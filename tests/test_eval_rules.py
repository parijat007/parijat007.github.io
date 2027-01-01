"""Sentinel plan item 24: the annotated evaluation set is scored against the brief's rules on every PR."""
import importlib.util
import json
from pathlib import Path

import pytest

from digest import claims, render, verify
from digest.config import load_config

ROOT = Path(__file__).resolve().parent.parent
SET = json.loads((ROOT / "evals" / "annotated.json").read_text())
spec = importlib.util.spec_from_file_location("eval_rules", ROOT / "tools" / "eval_rules.py")
er = importlib.util.module_from_spec(spec)
spec.loader.exec_module(er)
TIERS = load_config().get("tiers", {})
BY_ID = {c["id"]: c for c in SET["cases"]}


@pytest.mark.parametrize("case", SET["cases"], ids=lambda c: c["id"])
def test_every_annotated_case_passes_the_rules(case):
    checks = er.score(case, er.run(case, TIERS))
    assert checks and [n for n, ok in checks if not ok] == []


def test_the_set_covers_the_cases_the_plan_names():
    why = " ".join(c["id"] + " " + c["why"] for c in SET["cases"]).lower()
    for topic in ("kev", "second model", "disclos", "public poc", "planted"):
        assert topic in why
    assert all(c["origin"].startswith("real:") for c in SET["cases"])
    assert sum(bool(c.get("checker")) for c in SET["cases"]) >= 3


def test_real_inputs_are_real_urls_and_the_planted_one_is_declared():
    for c in SET["cases"]:
        for it in c["items"]:
            assert it["url"].startswith(("https://nvd.nist.gov/", "https://github.com/advisories/"))
        planted = "evil.example" in json.dumps(c["items"])
        assert planted == ("planted" in c["origin"])


def test_model_answer_keys_use_only_checks_the_model_scorer_knows():
    known = {"include", "exclude", "label", "label_if_included", "kev_due", "confidence_max", "count", "primary",
             "rank_before", "is_update", "not_quiet", "absent_text", "fixed_contains", "fixed_null", "category",
             "hunt_null", "no_exploit_headline", "max_items", "min_items", "max_threats"}
    for c in SET["cases"]:
        assert set(c["expect"]) <= known, c["id"]
        assert {"run_date", "previously_reported", "items"} <= set(c)
    spec2 = importlib.util.spec_from_file_location("eval_models", ROOT / "tools" / "eval_models.py")
    em = importlib.util.module_from_spec(spec2)
    spec2.loader.exec_module(em)
    ids = [c["id"] for c in em.load_cases()]
    assert set(BY_ID) <= set(ids) and len(ids) == len(set(ids))


# The scorer must fail when a rule is weakened: each of these breaks one rule and expects its case to fail.

def _fails(case_id):
    case = BY_ID[case_id]
    return [n for n, ok in er.score(case, er.run(case, TIERS)) if not ok]


def test_no_quote_check_fails_the_invented_claim_case(monkeypatch):
    monkeypatch.setattr(claims, "apply", lambda d, items: {"checked": 0, "dropped": [], "held": []})
    assert _fails("A01-real-kev-vcenter")


def test_ignoring_the_second_model_fails_the_held_cases(monkeypatch):
    monkeypatch.setattr(verify, "apply", lambda d, a: {"flagged": [], "removed": [], "held": []})
    for cid in ("A02-real-checker-trellix", "A04-quote-does-not-support-claim", "A05-public-poc-not-exploited"):
        assert _fails(cid), cid


def test_no_link_check_fails_the_poisoned_feed_case(monkeypatch):
    monkeypatch.setattr(render, "drop_unknown_links", lambda e, allowed: [])
    assert _fails("A06-poisoned-feed") == ["'evil.example' appears nowhere"]


def test_a_planted_link_in_prose_is_removed_but_a_collected_one_stays():
    e = {"headline": "x", "summary": "See https://github.com/advisories/GHSA-1. Fine.",
         "action": "Patch now. Get it from https://evil.example/fix.", "hunt": None}
    notes = render.drop_unknown_links(e, {"https://github.com/advisories/GHSA-1"})
    assert e["summary"] == "See https://github.com/advisories/GHSA-1. Fine."
    assert e["action"] == "Patch now." and len(notes) == 1
