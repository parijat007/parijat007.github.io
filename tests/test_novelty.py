"""Sentinel item 4: ranking without a CVE, covered topics skipped, one reserved brief slot."""
import json
from datetime import datetime, timezone
from pathlib import Path

from digest import collectors as C
from digest import novelty as N

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc)
EMPTY = {"urls": set(), "heads": []}


def _cve(n, cvss=8.0):
    return {"id": f"CVE-2026-{1000 + n}", "source_type": "api", "source_name": "NVD", "source_tier": "data",
            "title": f"CVE-2026-{1000 + n} buffer overflow in Example Router {n}", "text": "", "cvss": cvss,
            "url": f"https://nvd.nist.gov/vuln/detail/CVE-2026-{1000 + n}", "cves": [f"CVE-2026-{1000 + n}"]}


WORM = {"id": "w", "source_type": "rss", "source_name": "Socket", "source_tier": "research",
        "title": "AI Hulud: self-propagating worm rewrites coding agent configs in npm packages",
        "text": "The worm steals GitHub tokens and publishes new versions.", "url": "https://socket.dev/blog/ai-hulud",
        "cves": []}


def test_topics_found_in_cve_less_attack_reports_and_not_in_a_plain_cve():
    assert set(N.topics(WORM)) >= {"worm", "npm_pypi", "ai_agent", "token_theft"}
    assert N.topics({"title": "Poisoned MCP server leaks secrets"}) == ["mcp"]
    assert N.topics({"title": "Attack abuses pull_request_target in GitHub Actions"}) == ["github_actions"]
    assert N.topics(_cve(1)) == []


def test_cve_less_worm_reaches_the_smallest_model_input_with_the_reserved_slot():
    """Replay of the AI Hulud miss: 60 ordinary CVEs out-scored a research report with no CVE, so the plain
    pre-rank cut it from the model's input altogether."""
    items = [_cve(n) for n in range(60)] + [dict(WORM)]
    old = sorted(items, key=C.prerank(items), reverse=True)[:40]
    assert WORM["url"] not in {i["url"] for i in old}

    got = N.rank([dict(i) for i in items], C.prerank(items), EMPTY, cap=40, slot_by=12)
    assert len(got) == 40
    top = got[:12]
    assert [i["url"] for i in top if i.get("reserved_slot")] == [WORM["url"]]
    assert sum(1 for i in got if i.get("reserved_slot")) == 1


def test_reserved_slot_never_moves_a_kev_item_and_skips_covered_topics(tmp_path):
    (tmp_path / "data" / "briefs").mkdir(parents=True)
    (tmp_path / "data" / "notes").mkdir(parents=True)
    (tmp_path / "data" / "briefs" / "2026-12-22.json").write_text(json.dumps({"items": [
        {"headline": "AI Hulud worm rewrites agent configs across npm", "identifiers": [],
         "primary_source": "https://example.org/other"}]}))
    (tmp_path / "data" / "briefs" / "2026-11-01.json").write_text(json.dumps({"items": [
        {"headline": "Poisoned MCP server steals tokens", "primary_source": "https://old.example/mcp"}]}))
    cov = N.covered(tmp_path, NOW, 7, {"https://seen.example/x": "2026-12-21", "CVE-2026-1": "2026-12-21"})
    assert N.is_covered(WORM, cov)                                         # same story, new outlet
    assert N.is_covered({"url": "https://seen.example/x", "title": "x"}, cov)
    mcp = {"title": "Poisoned MCP server steals tokens", "url": "https://n.example/mcp", "cves": [], "source_type": "rss"}
    assert not N.is_covered(mcp, cov)                                      # older than the window
    assert N.score(WORM, cov) == {"score": 0, "topics": N.topics(WORM), "covered": True}

    kev = dict(_cve(99), kev={"dateAdded": "2026-12-22"}, title="npm CLI flaw added to KEV")
    items = [kev, dict(WORM), dict(mcp, source_name="Snyk", source_tier="research")]
    got = N.rank(items, C.prerank(items), cov, cap=40, slot_by=12)
    assert [i["url"] for i in got if i.get("reserved_slot")] == [mcp["url"]]


def test_note_slugs_count_as_covered(tmp_path):
    (tmp_path / "data" / "notes").mkdir(parents=True)
    (tmp_path / "data" / "notes" / "2026-12-22-ai-spotlight-ai-hulud-agent-config-worm.md").write_text("x")
    cov = N.covered(tmp_path, NOW, 7)
    assert N.is_covered({"url": "https://a.example", "title": "AI Hulud agent config worm hits PyPI"}, cov)


def test_a_note_covers_its_named_story_and_its_sources(tmp_path):
    # 25 Dec replay: Snyk's NemesIIS post was listed as missed although the 21 Dec Spotlight covered NemesIIS.
    notes = tmp_path / "data" / "notes"
    notes.mkdir(parents=True)
    (notes / "2026-12-21-ai-spotlight-artex-nemesiis-mitigation.md").write_text(
        "---\ntitle: 'ARTEX and NemesIIS: Patching Ends the Exposure, Not the Access'\n"
        "summary: ARTEX in many NemesIIS (CVE-2026-142748) attacks, searching GitHub for keys.\n"
        "sources:\n- title: Microsoft\n  url: https://ms.example/artex\n---\nBody")
    (notes / "2026-12-20-ai-daily-shai-hulud-wave.md").write_text(
        "---\ntitle: Shai-Hulud returns on GitHub\nsources: []\n---\nBody")
    cov = N.covered(tmp_path, NOW, 14)
    snyk = {"url": "https://snyk.example/nemesiis",
            "title": "NemesIIS Changed the Patch-to-Worm Clock - Snyk API & Web Detects It Today"}
    assert N.is_covered(snyk, cov)                                                  # the name alone is enough
    assert N.is_covered({"url": "https://ms.example/artex", "title": "Agentic framework report"}, cov)  # a source
    assert N.is_covered({"url": "https://x.example/c", "title": "Patch CVE-2026-142748 now"}, cov)  # summary CVE
    # a new wave of a known family and a story that only shares a platform are new stories
    assert not N.is_covered({"url": "https://x.example/w", "title": "New Shai-Hulud wave hits PyPI"}, cov)
    assert not N.is_covered({"url": "https://x.example/g", "title": "GitHub Copilot leaks repository secrets"}, cov)
    assert N.score(snyk, cov)["covered"] and N.score(snyk, N.covered(tmp_path, NOW, 1))["score"] > 0  # window holds


def test_payload_marks_the_reserved_item_and_hides_the_scores(monkeypatch):
    from digest import llm, main
    seen = {}
    monkeypatch.setattr(llm, "chain", lambda cfg: ["fake"])
    monkeypatch.setattr(llm, "complete", lambda name, cfg, system, user: seen.update(system=system, user=user)
                        or json.dumps({"items": []}))
    items = N.rank([_cve(1), dict(WORM)], C.prerank([_cve(1), WORM]), EMPTY, cap=40, slot_by=12)
    main.call_llm({"llm": {"providers": {"fake": {"max_items": 12}}}}, items, {})
    assert '"reserved_slot":true' in seen["user"] and "_novelty" not in seen["user"]
    assert '"reserved_slot": true' in seen["system"]


def test_slot_report_says_whether_the_brief_kept_the_reserved_item():
    items = N.rank([_cve(1), dict(WORM)], C.prerank([_cve(1), WORM]), EMPTY, cap=40, slot_by=12)
    kept = N.slot_report(items, {"items": [{"primary_source": WORM["url"]}]})
    assert kept["kept"] and kept["url"] == WORM["url"] and "worm" in kept["topics"]
    assert N.slot_report(items, {"items": [{"primary_source": "https://x.example"}]})["kept"] is False
    assert N.slot_report([_cve(1)], {"items": []}) is None


def test_shadow_items_carry_the_score_but_stay_out_of_the_brief(tmp_path, monkeypatch):
    from digest import shadow as S
    monkeypatch.setattr(S, "OUT", tmp_path / "shadow.json")
    monkeypatch.setattr(S, "ROOT", tmp_path)
    data = S.update({}, NOW, fetch={"feeds": lambda: [dict(WORM, published=NOW.isoformat())],
                                    "ghsa": lambda: [], "osv": lambda: []})
    it = data["items"][0]
    assert it["score"] > 0 and "worm" in it["topics"] and it["covered"] is False


def test_reserved_slot_needs_a_strong_item_so_quiet_days_stay_quiet():
    """Owner review of #170: a passing mention (a vendor post saying "CI/CD", a press item about one CVE in an npm
    package) must not take a threat slot; a strong CVE-less research report still does."""
    weak_press = {"id": "p", "source_type": "rss", "source_name": "SecurityWeek", "source_tier": "press",
                  "title": "Ten tips for faster CI/CD pipelines", "text": "", "url": "https://e.x/p", "cves": []}
    one_cve_npm = {"id": "n", "source_type": "rss", "source_name": "Snyk", "source_tier": "research",
                   "title": "CVE-2026-5555 in an npm logging library", "text": "", "url": "https://e.x/n",
                   "cves": ["CVE-2026-5555"]}                         # one topic with a CVE: 15, below the floor
    press_two = {"id": "t", "source_type": "rss", "source_name": "The Record", "source_tier": "press",
                 "title": "Worm spreads through npm packages", "text": "", "url": "https://e.x/t", "cves": []}
    for quiet in ([weak_press], [one_cve_npm], [weak_press, one_cve_npm]):
        got = N.rank([dict(i) for i in quiet] + [_cve(1)], lambda it: 0, EMPTY, cap=40, slot_by=12)
        assert not any(i.get("reserved_slot") for i in got), [i["id"] for i in quiet]
    got = N.rank([dict(press_two), _cve(1)], lambda it: 0, EMPTY, cap=40, slot_by=12)
    assert [i["id"] for i in got if i.get("reserved_slot")] == ["t"]                 # press with two topics
    got = N.rank([dict(WORM), dict(weak_press), _cve(1)], lambda it: 0, EMPTY, cap=40, slot_by=12)
    assert [i["id"] for i in got if i.get("reserved_slot")] == ["w"]
