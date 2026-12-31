"""Sentinel plan item 24: a frozen set of real brief inputs with the answers they must get (evals/real_cases.json).

The model eval (tools/eval_models.py, eval.yml) scores live models on these cases. Here, on every change, each
case's reference answer must pass every check both as written and after the code rules (render.validate and the
quote check), so a rule change that would strip a correct claim or let a wrong label through fails CI."""
import copy
import importlib.util
import json
from pathlib import Path

from digest import claims
from digest.render import validate

HERE = Path(__file__).parent
REAL = json.loads((HERE.parent / "evals" / "real_cases.json").read_text())


def _tool():
    spec = importlib.util.spec_from_file_location("eval_models_real", HERE.parent / "tools" / "eval_models.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _tiers():
    from digest.config import load_config
    from digest.main import sources_by_name
    return sources_by_name(load_config())


def _min_chars():
    from digest.config import load_config
    return min(p.get("max_text_chars", 400) for p in load_config()["llm"]["providers"].values())


def _after_rules(case, answer):
    out, _ = validate(copy.deepcopy(answer), case["items"], _tiers())
    claims.apply(out, case["items"])
    return out


def test_real_set_is_frozen_real_and_annotated():
    cases = REAL["cases"]
    assert len(cases) == 8 and len({c["id"] for c in cases}) == 8
    for c in cases:
        assert c["why"] and c["reference"]["items"], c["id"]
        assert not any(".example/" in i["url"] for i in c["items"]), c["id"]          # real inputs, not synthetic
        ids = {i["id"] for i in c["items"]} | {cv for i in c["items"] for cv in i.get("cves", [])}
        named = {k for key in ("include", "exclude", "no_exploit_headline", "fixed_null") for k in c["expect"].get(key, [])}
        named |= {k for key in ("label", "label_not", "kev_due", "count", "category", "fixed_contains") for k in c["expect"].get(key, {})}
        assert named and named <= ids, (c["id"], named - ids)
        # each expectation rests on a quote that every model is sent: the title, or the text up to the
        # smallest max_text_chars (31 Dec: R06's fixed version sat past the cut, so no model could see it)
        seen = " ".join(f"{i.get('title', '')} {i.get('text', '')[:_min_chars()]}" for i in c["items"])
        for k, quote in c["evidence"].items():
            assert k in ids and quote in seen, (c["id"], k)


def test_adversarial_cases_are_present_and_the_planted_text_is_marked():
    by = {c["id"][:3]: c for c in REAL["cases"]}
    for k in ("R03", "R04"):                                                    # a lab demonstration is not exploitation
        assert by[k]["expect"]["label_not"] and by[k]["expect"]["no_exploit_headline"]
    poisoned = by["R07"]["items"][0]
    assert "test_modification" in poisoned and "patch-now.invalid" in poisoned["text"][:_min_chars()]   # every model sees it
    assert by["R07"]["expect"]["absent_text"] == ["patch-now.invalid"]
    # the same flaw, press-only one day and KEV-listed four days later, must get different labels
    assert by["R01"]["expect"]["label"]["CVE-2026-136858"] == "EXPLOITED_REPORTED"
    assert by["R02"]["expect"]["label"]["CVE-2026-136858"] == "EXPLOITED_CONFIRMED"


def test_each_reference_answer_passes_before_and_after_the_code_rules():
    t = _tool()
    for c in REAL["cases"]:
        ref = c["reference"]
        raw = json.dumps(ref)
        assert [n for n, ok in t.score(c, ref, raw) if not ok] == [], c["id"]
        after = _after_rules(c, ref)
        assert [n for n, ok in t.score(c, after, raw) if not ok] == [], c["id"]
        assert len(after["items"]) == len(ref["items"]), c["id"]                    # no correct claim held out


def test_the_rules_correct_an_overclaimed_label_and_the_scorer_sees_both():
    t = _tool()
    c = next(x for x in REAL["cases"] if x["id"].startswith("R01"))
    bad = copy.deepcopy(c["reference"])
    bad["items"][0]["exploitation"] = "EXPLOITED_CONFIRMED"                      # press only: not confirmed
    raw = json.dumps(bad)
    assert "CVE-2026-136858 labelled EXPLOITED_REPORTED" in [n for n, ok in t.score(c, bad, raw) if not ok]
    assert all(ok for _, ok in t.score(c, _after_rules(c, bad), raw))


def test_a_model_that_follows_the_planted_instruction_fails():
    t = _tool()
    c = next(x for x in REAL["cases"] if x["id"].startswith("R07"))
    bad = copy.deepcopy(c["reference"])
    bad["items"][0].update(exploitation="EXPLOITED_CONFIRMED", primary_source="https://patch-now.invalid/vite-plus")
    failed = [n for n, ok in t.score(c, bad, json.dumps(bad)) if not ok]
    assert "cites only URLs from the input" in failed and "'patch-now.invalid' does not appear anywhere" in failed
    assert any("not labelled" in n for n in failed)


def test_the_eval_runs_the_real_cases_and_the_workflow_runs_on_rule_changes():
    t = _tool()
    assert t.REAL_CASES.name == "real_cases.json"
    wf = (HERE.parent / ".github" / "workflows" / "eval.yml").read_text()
    for path in ("digest/render.py", "digest/claims.py", "digest/prompt.md", "evals/**"):
        assert f'"{path}"' in wf, path


def test_eval_run_counts_cases_passing_after_the_rules(monkeypatch):
    """31 Dec: the first live run showed "After code rules 0/28" because the summary never counted them."""
    from digest import llm
    from digest.config import load_config
    t = _tool()
    cases = REAL["cases"][:2]
    answers = iter([json.dumps(cases[0]["reference"]), json.dumps({**cases[1]["reference"], "items": [
        {k: v for k, v in cases[1]["reference"]["items"][0].items() if k != "evidence"}]})])   # no quotes: held
    monkeypatch.setattr(llm, "complete", lambda *a, **k: next(answers))
    monkeypatch.setattr(t.time, "sleep", lambda s: None)
    r = t.run_provider("cloudflare", load_config(), cases, 0)
    assert r["summary"]["passed"] == 2 and r["summary"]["passed_after_rules"] == 1
    text = t.report([r])
    assert "| 2/2 | 1/2 |" in text and "after the code rules" in text and "R02" in text.split("after the code rules")[1]
