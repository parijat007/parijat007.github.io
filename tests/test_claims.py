"""Sentinel plan item 23: each brief summary sentence needs an exact quote from a source the item cites."""
import importlib.util
import json
from pathlib import Path

import pytest

from digest import claims

HERE = Path(__file__).parent
SRC = [{"id": "a", "url": "https://vendor.test/adv", "source_name": "Vendor", "title": "Gateway advisory",
        "text": "An authentication bypass in the management interface of Edge Gateway 7.2 lets a remote attacker "
                "run commands. Version 7.2.9 fixes the issue. The vendor is aware of exploitation in the wild."},
       {"id": "b", "url": "https://press.test/story", "source_name": "Press", "title": "Story",
        "text": "Researchers counted 4,000 exposed gateways on the internet."}]


def _item(summary, evidence, rank=1, cites=("https://vendor.test/adv",)):
    return {"rank": rank, "headline": f"Item {rank}", "summary": summary, "evidence": evidence,
            "primary_source": cites[0], "corroborating_sources": list(cites[1:])}


def test_a_sentence_stays_only_when_its_quote_is_in_a_cited_source():
    s1 = "An auth bypass in Edge Gateway 7.2 lets attackers run commands."
    s2 = "About 4,000 gateways are exposed."          # true of source b, but b is not cited
    s3 = "Attackers chain it with a second flaw."    # no quote at all
    d = {"items": [_item(f"{s1} {s2} {s3}", [
        {"claim": s1, "quote": "authentication bypass in the management interface"},
        {"claim": s2, "quote": "counted 4,000 exposed gateways"}])]}
    out = claims.apply(d, SRC)
    e = d["items"][0]
    assert e["summary"] == s1
    assert e["evidence"] == [{"claim": s1, "quote": "authentication bypass in the management interface",
                              "source": "https://vendor.test/adv"}]
    assert [(x["claim"], x["why"]) for x in out["dropped"]] == [(s2, "quote not in its sources"), (s3, "no quote")]
    assert out["held"] == [] and out["checked"] == 1


def test_quotes_are_matched_across_case_dashes_and_curly_quotes_but_need_four_words():
    s1 = "Version 7.2.9 fixes it."
    s2 = "It is exploited."
    d = {"items": [_item(f"{s1} {s2}", [{"claim": s1, "quote": "VERSION 7.2.9 FIXES THE\u00a0issue"},
                                         {"claim": s2.replace("I", "I"), "quote": "exploitation in"}])]}
    out = claims.apply(d, SRC)
    assert d["items"][0]["summary"] == s1
    assert out["dropped"][0]["claim"] == s2       # a two-word quote is not evidence


def test_an_item_with_no_quoted_sentence_is_held_and_the_rest_reranked():
    ok = "Version 7.2.9 fixes the issue."
    d = {"items": [_item("Made up claim here.", [{"claim": "Made up claim here.", "quote": "words not in any source text"}]),
                   _item(ok, [{"claim": ok, "quote": "Version 7.2.9 fixes the issue"}], rank=2),
                   _item("A bare claim.", [], rank=3)]}
    out = claims.apply(d, SRC)
    assert [(e["rank"], e["headline"]) for e in d["items"]] == [(1, "Item 2")]
    assert [h["headline"] for h in out["held"]] == ["Item 1", "Item 3"]


def test_a_corroborating_source_counts_and_e_g_is_not_a_sentence_break():
    s = "Scanners found many targets, e.g. 4,000 exposed gateways."
    d = {"items": [_item(s, [{"claim": s, "quote": "Researchers counted 4,000 exposed gateways"}],
                         cites=("https://vendor.test/adv", "https://press.test/story"))]}
    claims.apply(d, SRC)
    assert d["items"][0]["summary"] == s


def test_require_rejects_a_brief_whose_writer_gave_no_quotes():
    with pytest.raises(ValueError):
        claims.require({"items": [{"summary": "x"}, {"summary": "y", "evidence": []}]})
    claims.require({"items": []})                                   # a quiet day needs none
    claims.require({"items": [{"summary": "x"}, {"summary": "y", "evidence": [{"claim": "y", "quote": "q"}]}]})


def test_prune_drops_quotes_for_sentences_the_second_check_removed():
    d = {"items": [{"summary": "Kept one.", "evidence": [{"claim": "Kept one.", "quote": "q"},
                                                         {"claim": "Removed later.", "quote": "q"}]}]}
    claims.prune(d)
    assert d["items"][0]["evidence"] == [{"claim": "Kept one.", "quote": "q"}]


def test_writer_without_quotes_moves_to_the_next_try(monkeypatch):
    from digest import llm, main
    good = {"items": [_item("Version 7.2.9 fixes the issue.", [{"claim": "Version 7.2.9 fixes the issue.",
                                                                 "quote": "Version 7.2.9 fixes the issue"}])]}
    answers = iter([json.dumps({"items": [{"rank": 1, "headline": "H", "summary": "S"}]}), json.dumps(good)])
    monkeypatch.setattr(llm, "chain", lambda c: ["p"])
    monkeypatch.setattr(llm, "complete", lambda *a, **k: next(answers))
    monkeypatch.setattr(main, "must_report", lambda items: set())
    cfg = {"llm": {"providers": {"p": {"label": "P"}}}}
    text, name = main.call_llm(cfg, SRC, {})
    assert name == "p" and json.loads(text) == good
    assert [a["ok"] for a in main.PERF[-2:]] == [False, True]


def test_prompt_asks_for_a_quote_per_sentence_and_its_version_moved():
    from digest import main
    p = (HERE.parent / "digest" / "prompt.md").read_text()
    assert '"evidence": [{"claim"' in p and "word for word" in p
    assert main.PROMPT_VERSION == "v2.3"


def test_brief_page_says_what_the_quote_check_removed(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("site_build_claims", HERE.parent / "site" / "build.py")
    sb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sb)
    data = tmp_path / "data" / "briefs"
    data.mkdir(parents=True)
    b = json.loads((HERE / "sample_llm.json").read_text())
    b["meta"] = {"mode": "analyst", "model": "m", "prompt_version": "v2.3", "window_start": "a", "window_end": "b",
                 "items_screened": 9, "evidence": {"checked": 3, "dropped": [
                     {"rank": 1, "headline": "H1", "claim": "<i>APT99</i> did it", "why": "no quote"}],
                     "held": [{"rank": 2, "headline": "Worm", "reason": "no summary sentence has a quote from its sources"}]}}
    (data / "2026-11-21.json").write_text(json.dumps(b))
    monkeypatch.setattr(sb, "DATA", tmp_path / "data")
    sb.build(tmp_path / "_site")
    page = (tmp_path / "_site" / "brief" / "2026-11-21" / "index.html").read_text()
    assert "1 sentence without one removed." in page and "1 item held out for having none." in page
    assert "Removed from H1 (no quote): &#34;&lt;i&gt;APT99&lt;/i&gt; did it&#34;" in page or \
           "Removed from H1 (no quote): \"&lt;i&gt;APT99&lt;/i&gt; did it\"" in page
    assert "Held out: Worm (no summary sentence has a quote from its sources)" in page


def test_brief_run_drops_unquoted_sentences_before_the_second_check_and_records_both(tmp_path, monkeypatch):
    import argparse
    from digest import main as m
    from digest import verify as V
    monkeypatch.setattr(m, "ROOT", tmp_path)
    (tmp_path / "data" / "briefs").mkdir(parents=True)
    ok, extra = "Auth bypass in the management interface.", "It is under mass exploitation."
    raw = {"run_date": "x", "items": [{"rank": 1, "headline": "Edge Gateway auth bypass", "category": "VULNERABILITY",
           "severity": "HIGH", "exploitation": "NO_KNOWN_EXPLOIT", "summary": f"{ok} {extra}", "action": "Patch.",
           "evidence": [{"claim": ok, "quote": "Auth bypass in management interface"}],
           "primary_source": "https://nvd.nist.gov/vuln/detail/CVE-2026-0001", "corroborating_sources": []}]}
    seen = {}

    def fake_verify(digest, items, cfg, writer):
        seen["summary"] = digest["items"][0]["summary"]
        return {"verifier": "V", "status": "checked", "items": 1, "flagged": [], "removed": [], "held": []}
    monkeypatch.setattr(m, "call_llm", lambda cfg, items, ctx: (json.dumps(raw), "groq"))
    monkeypatch.setattr(V, "verify", fake_verify)
    args = argparse.Namespace(skip_if_exists=False, fallback=False, dry_run=False, no_deliver=True,
                              items_fixture=str(HERE / "sample_items.json"), llm_fixture=None)
    assert m.run(args) == 0
    brief = json.loads(next((tmp_path / "data" / "briefs").glob("*.json")).read_text())
    assert seen["summary"] == ok                                    # the checker never sees the unquoted sentence
    assert brief["items"][0]["summary"] == ok
    assert brief["items"][0]["evidence"][0]["quote"] == "Auth bypass in management interface"
    assert brief["meta"]["evidence"]["dropped"][0]["claim"] == extra
    assert brief["meta"]["prompt_version"] == "v2.3"


def test_model_eval_counts_quoted_sentences_and_holds():
    spec = importlib.util.spec_from_file_location("eval_models_claims", HERE.parent / "tools" / "eval_models.py")
    t = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(t)
    ok = "Version 7.2.9 fixes the issue."
    d = {"items": [_item(f"{ok} Unquoted.", [{"claim": ok, "quote": "Version 7.2.9 fixes the issue"}]),
                   _item("Nothing here.", [], rank=2)]}
    assert t.quote_stats(d, SRC) == {"quoted": 1, "sentences": 3, "held": 1}
    r = [{"label": "M", "provider": "m", "cases": [], "summary": {"cases": 1, "answered": 1, "passed": 1, "checks": 2,
          "checks_passed": 2, "interventions": 0, "quoted": 1, "sentences": 3, "held": 1, "median_seconds": 3,
          "passed_after_rules": 1}}]
    assert "| M | 1/1 | 1/1 | 2/2 | 0 | 1/3 | 1 | 3 s |" in t.report(r)
