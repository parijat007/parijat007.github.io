"""Sentinel Researcher (plan item 8a). No network, no model: the provider, robots.txt, the page fetch and Telegram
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


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("WF_STATE_DIR", str(tmp_path / "state"))
    shadow = tmp_path / "shadow.json"
    monkeypatch.setattr(S, "SHADOW", shadow)
    calls = []
    monkeypatch.setattr(S.llm, "chain", lambda lc: ["groq"])
    def complete(name, lc, system, user):
        calls.append((system, user))
        return json.dumps(GOOD)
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
    assert seen == [ITEM["url"]] and len(sent) == 1 and len(calls) == 1
    assert "<report>" in calls[0][1] and REPORT in calls[0][1]
    card = sent[0]
    assert card.startswith("Sentinel research (shadow: nothing published)")
    assert "The worm steals GitHub tokens from developer machines" in card and "500" not in card
    assert "single source: Reported" in card and "Dropped (not in the report): 2" in card
    assert recs[0]["provider"] == "groq" and (S.store() / "researched.json").exists()
    assert list(S.store().glob("2026-12-26-*.json"))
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
    assert "no provider gave a grounded result" in recs[0]["error"] and "Not researched" in sent[0]
