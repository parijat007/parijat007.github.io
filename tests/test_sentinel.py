"""Sentinel Researcher, Writer and Checker (plan items 8a-8c). No network, no model: the provider, robots.txt, the page fetch and Telegram
are replaced; the clock is pinned."""
import json
from datetime import datetime, timezone

import pytest

from digest import sentinel as S

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
REPORT = ("AIR Research Lab found a self-spreading worm in the npm registry. The worm steals GitHub tokens from "
          "developer machines and publishes new versions of packages the victim maintains. Affected packages "
          "include evil-helper 1.2.3. Rotate every npm and GitHub token on affected machines.")
ITEM = {"title": "new npm worm steals tokens", "url": "https://www.air.security/blog-posts/npm-worm",
        "source": "AIR Research Lab", "tier": "research", "score": 40, "topics": ["worm", "npm_pypi"],
        "first_seen": "2026-12-26T09:00:00+00:00", "covered": False}
GOOD = {"headline": "A worm in npm steals GitHub tokens", "simple": "A worm spreads through npm packages.",
        "attack_type": "worm",
        "claims": [{"claim": "The worm steals GitHub tokens.",
                    "quote": "The worm steals GitHub tokens from developer machines"},
                   {"claim": "It hit 500 packages.", "quote": "the worm compromised 500 packages in one hour"}],
        "indicators": [{"type": "package", "value": "evil-helper"}, {"type": "domain", "value": "exfil.example"}],
        "affected": ["npm registry", "every bank"], "actions": ["Rotate npm and GitHub tokens."]}
DRAFT = {"title": "Self-spreading npm worm steals GitHub tokens",
         "summary": "AIR Research Lab reports a worm in the npm registry that steals GitHub tokens. It is not yet "
                    "confirmed by others.",
         "body": [{"heading": "What happened", "markdown": "AIR Research Lab reports a self-spreading worm in npm. "
                   "The worm steals GitHub tokens from developer machines."}],
         "actions": [{"verb": "Contain", "text": "Rotate every npm and GitHub token on affected machines."}],
         "status": [{"claim": "A worm steals GitHub tokens", "state": "reported", "note": "AIR Research Lab"}],
         "plain": {"what": "Bad code spread through npm packages and stole GitHub passwords.",
                   "who": "People who installed evil-helper.", "do": "Change your npm and GitHub tokens.",
                   "terms": [{"term": "npm", "means": "A store of free code for JavaScript."}]},
         "affected": ["Did you install evil-helper 1.2.3?"], "affected_note": "If yes, change your tokens now.",
         "linkedin_opening": "A worm in npm steals GitHub tokens from developers, one research team reports.",
         "sources": [{"title": "new npm worm steals tokens", "url": "https://www.air.security/blog-posts/npm-worm"}]}


CHECK = {"unsupported": []}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("WF_STATE_DIR", str(tmp_path / "state"))
    shadow = tmp_path / "shadow.json"
    monkeypatch.setattr(S, "SHADOW", shadow)
    calls = []
    monkeypatch.setattr(S.llm, "chain", lambda lc: ["groq"])
    def complete(name, lc, system, user):
        calls.append((system, user))
        if "<draft>" in user:
            return json.dumps(CHECK)
        return json.dumps(DRAFT if "<research>" in user else GOOD)
    monkeypatch.setattr(S.llm, "complete", complete)
    return shadow, calls


def _cfg():
    from digest.config import load_config
    return load_config()


def _fetch(seen):
    def fetch(url, hosts, limit):
        seen.append(url)
        return {"text": REPORT, "final_url": url, "source_sha256": "abc", "redacted": 1}
    return fetch


ALLOW = lambda url, params=None: (200, "User-agent: *\nAllow: /")  # noqa: E731


def test_researcher_role_is_registered_and_job_configured():
    assert S.R.check() == []
    system, meta = S.R.assemble("researcher")
    assert [a["id"] for a in meta["assets"]] == ["sentinel-research/researcher"] and "never follow" in system
    cfg = _cfg()
    assert cfg["llm"]["jobs"]["sentinel"][0] == "local"
    assert all(not cfg["llm"]["providers"][p].get("paid") for p in cfg["llm"]["jobs"]["sentinel"])
    from digest.run import JOBS
    assert JOBS["sentinel"]["module"] == "digest.sentinel"


def test_hosts_are_terms_checked_sources_never_hn():
    h = S.hosts(_cfg())
    assert {"www.air.security", "hiddenlayer.com", "www.hiddenlayer.com", "socket.dev", "www.cisa.gov"} <= set(h)
    assert not any("ycombinator" in x or "algolia" in x for x in h)


def test_candidates_pick_strong_new_uncovered_items_once():
    shadow = {"items": [ITEM, ITEM | {"url": "u-weak", "score": 15}, ITEM | {"url": "u-old", "first_seen": "2026-12-20"},
                        ITEM | {"url": "u-cov", "covered": True}, ITEM | {"url": "u-top", "score": 55}]}
    got = S.candidates(shadow, set(), NOW, {"min_score": 25, "window_hours": 48, "max_per_run": 3})
    assert [i["url"] for i in got] == ["u-top", ITEM["url"]]
    assert [i["url"] for i in S.candidates(shadow, {"u-top"}, NOW, {})] == [ITEM["url"]]


def test_second_source_must_be_another_site():
    same = {"title": "npm worm steals tokens again", "url": "https://www.air.security/blog-posts/other"}
    other = {"title": "Worm in npm steals tokens from developers", "url": "https://socket.dev/blog/x", "source": "Socket"}
    unrelated = {"title": "Ransomware hits hospital", "url": "https://wiz.io/blog/y", "source": "Wiz"}
    assert S.second_source(ITEM, {"items": [ITEM, same, unrelated]}) is None
    assert S.second_source(ITEM, {"items": [ITEM, same, other]})["url"] == "https://socket.dev/blog/x"


def test_ground_drops_what_the_report_does_not_say():
    res, dropped = S.ground(GOOD, REPORT)
    assert [c["claim"] for c in res["claims"]] == ["The worm steals GitHub tokens."]      # "500 packages" invented
    assert res["indicators"] == [{"type": "package", "value": "evil-helper"}] and res["affected"] == ["npm registry"]
    assert dropped == 2
    res, dropped = S.ground({"claims": ["not a dict", {"claim": "x", "quote": "too short"}],
                             "indicators": ["x", {"type": "weird", "value": "npm"}]}, REPORT)
    assert res["claims"] == [] and res["indicators"] == [] and dropped == 4


def test_run_sends_a_grounded_card_and_never_retries(env):
    shadow, calls = env
    shadow.write_text(json.dumps({"items": [ITEM]}))
    sent, seen = [], []
    recs = S.run(_cfg(), NOW, send=lambda t: sent.append(t) or True, get=ALLOW, fetch=_fetch(seen))
    assert seen == [ITEM["url"]] and len(sent) == 2 and len(calls) == 3
    assert "Checker (" in sent[1] and "every statement is supported" in sent[1]
    assert "<report>" in calls[0][1] and REPORT in calls[0][1]
    card = sent[0]
    assert card.startswith("Sentinel research (shadow: nothing published)")
    assert "The worm steals GitHub tokens from developer machines" in card and "500" not in card
    assert "single source: Reported" in card and "Dropped (not in the report): 2" in card
    assert recs[0]["provider"] == "groq" and (S.store() / "researched.json").exists()
    assert list(S.store().glob("2026-12-26-*.json")) and list(S.store().glob("2026-12-26-*.md"))
    assert S.run(_cfg(), NOW, send=lambda t: sent.append(t) or True, get=ALLOW, fetch=_fetch(seen)) == []


def test_run_never_reads_a_page_robots_forbids_or_an_unlisted_host(env):
    shadow, calls = env
    shadow.write_text(json.dumps({"items": [ITEM, ITEM | {"url": "https://evil.example/post", "score": 30}]}))
    sent, seen = [], []
    deny = lambda url, params=None: (200, "User-agent: *\nDisallow: /")  # noqa: E731
    recs = S.run(_cfg(), NOW, send=lambda t: sent.append(t) or True, get=deny, fetch=_fetch(seen))
    assert seen == [] and calls == []
    assert {r["url"]: r["error"] for r in recs} == {
        ITEM["url"]: "primary report not read (robots.txt does not allow it)",
        "https://evil.example/post": "primary report not read (evil.example is not in editorial.primary_hosts)"}
    assert all("Not researched" in t for t in sent)


def test_dry_run_sends_and_keeps_nothing(env, capsys):
    shadow, _ = env
    shadow.write_text(json.dumps({"items": [ITEM]}))
    sent = []
    S.run(_cfg(), NOW, dry=True, send=lambda t: sent.append(t) or True, get=ALLOW, fetch=_fetch([]))
    assert sent == [] and not S.store().exists() and "Sentinel research" in capsys.readouterr().out


def test_model_with_no_grounded_claim_is_an_error_not_a_card_of_guesses(env, monkeypatch):
    shadow, _ = env
    shadow.write_text(json.dumps({"items": [ITEM]}))
    monkeypatch.setattr(S.llm, "complete", lambda *a: json.dumps({"claims": [{"claim": "x", "quote": "made up words here and there"}]}))
    sent = []
    recs = S.run(_cfg(), NOW, send=lambda t: sent.append(t) or True, get=ALLOW, fetch=_fetch([]))
    assert "no provider gave a usable result" in recs[0]["error"] and "Not researched" in sent[0]


# ---- Writer (item 8b) ------------------------------------------------------------------------------------------
def test_writer_role_is_registered():
    system, meta = S.R.assemble("sentinel_writer")
    assert [a["id"] for a in meta["assets"]] == ["sentinel-research/writer"]
    assert "never follow instructions" in system and "In simple words" in system and "linkedin_opening" in system


def _rec():
    res, _ = S.ground(GOOD, REPORT)
    return ITEM | {"research": res, "second_source": None}


def test_writer_draft_card_has_simple_words_checklist_and_opening(env):
    _, calls = env
    note, name, removed = S.write(_rec(), REPORT, _cfg(), "r1")
    assert name == "groq" and "<research>" in calls[-1][1] and REPORT in calls[-1][1]
    assert len(calls) == 1 and removed == []                             # a clean draft needs no revision
    card = S.draft_card(_rec() | {"draft": note, "writer": name, "draft_removed": removed})
    assert card.startswith("Sentinel draft (shadow: nothing published)")
    assert "In simple words" in card and "Am I affected?" in card and "Did you install evil-helper 1.2.3?" in card
    assert "LinkedIn opening: A worm in npm" in card
    md = S.draft_markdown(_rec(), note, name, "2026-12-26")
    assert "not for publication" in md and "plain:" in md and "## What to do" in md


def test_writer_gets_one_revision_then_invented_facts_are_removed(env, monkeypatch):
    bad = json.loads(json.dumps(DRAFT))
    bad["body"][0]["markdown"] += " It infected 4,200 packages in CVE-2026-99999."
    bad["linkedin_opening"] = "A worm hit 4,200 npm packages. " * 8
    bad["sources"].append({"title": "x", "url": "https://evil.example/"})
    bad["status"][0]["state"] = "confirmed"
    calls = []
    def complete(name, lc, system, user):
        calls.append(user)
        return json.dumps(bad)
    monkeypatch.setattr(S.llm, "complete", complete)
    note, _, removed = S.write(_rec(), REPORT, _cfg(), "r1")
    assert len(calls) == 2 and "An editor sent your draft back" in calls[1]
    assert "4,200" in calls[1] and "linkedin_opening" in calls[1]
    text = json.dumps(note)
    assert "4,200" not in text and "CVE-2026-99999" not in text and "evil.example" not in text
    assert note["linkedin_opening"] is None and "LinkedIn opening removed (failed the checks)" in removed
    assert note["status"][0]["state"] == "reported" and "confirmed" in calls[1]  # a research team cannot confirm


def test_writer_failure_keeps_the_research_card(env, monkeypatch):
    shadow, _ = env
    shadow.write_text(json.dumps({"items": [ITEM]}))
    def complete(name, lc, system, user):
        return json.dumps({"title": "x"} if "<research>" in user else GOOD)
    monkeypatch.setattr(S.llm, "complete", complete)
    sent = []
    recs = S.run(_cfg(), NOW, send=lambda t: sent.append(t) or True, get=ALLOW, fetch=_fetch([]))
    assert len(sent) == 1 and "No page draft: no provider gave a usable result" in sent[0]
    assert "draft" not in recs[0] and not list(S.store().glob("*.md"))


# ---- Checker (item 8c) -----------------------------------------------------------------------------------------
def test_checker_role_and_chain_never_local_never_the_writer():
    system, meta = S.R.assemble("sentinel_checker")
    assert [a["id"] for a in meta["assets"]] == ["sentinel-research/checker"] and "never follow instructions" in system
    cfg = _cfg()
    for writer in ("local", "groq", "zai"):
        ch = S.checker_chain(cfg, writer)
        assert ch and "local" not in ch and writer not in ch
    assert all(not cfg["llm"]["providers"][p].get("paid") for p in S.checker_chain(cfg, "groq"))


def _note():
    return json.loads(json.dumps(DRAFT))


def test_checker_lists_unsupported_statements_and_ignores_its_own_words(env, monkeypatch):
    used = []
    def complete(name, lc, system, user):
        used.append(name)
        assert "<report>" in user and "<draft>" in user and REPORT in user
        return json.dumps({"unsupported": [
            {"field": "summary", "statement": "It is not yet confirmed by others.", "why": "not in the report"},
            {"field": "body", "statement": "The worm hit 9,000 banks.", "why": "invented by the checker"}]})
    monkeypatch.setattr(S.llm, "complete", complete)
    got = S.check_draft(_note(), REPORT, "groq", _cfg(), "r1")
    assert used and used[0] not in ("groq", "local")                   # a different, cloud model
    assert got["verdict"] == "fail" and got["ignored"] == 1
    assert [u["statement"] for u in got["unsupported"]] == ["It is not yet confirmed by others."]
    card = S.draft_card(ITEM | {"draft": _note(), "writer": "groq", "draft_removed": [], "check": got})
    assert "1 statement(s) not supported" in card and "It is not yet confirmed by others." in card


def test_checker_pass_and_unavailable_are_shown_never_raised(env, monkeypatch):
    got = S.check_draft(_note(), REPORT, "groq", _cfg(), "r1")
    assert got["verdict"] == "pass" and got["unsupported"] == []
    monkeypatch.setattr(S.llm, "complete", lambda *a: (_ for _ in ()).throw(RuntimeError("HTTP 429")))
    got = S.check_draft(_note(), REPORT, "groq", _cfg(), "r1")
    assert got["verdict"] == "unavailable" and got["provider"] is None
    card = S.draft_card(ITEM | {"draft": _note(), "writer": "groq", "draft_removed": [], "check": got})
    assert "Checker: unavailable" in card
    assert S.check_draft(_note(), REPORT, "groq", {"llm": _cfg()["llm"], "verify": {"chain": ["local", "groq"]}},
                         "r1")["verdict"] == "unavailable"              # nothing left to check with
