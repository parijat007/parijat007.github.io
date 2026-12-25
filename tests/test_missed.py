"""Sentinel item 6: weekly missed-topics check, sent to Telegram once a week."""
import json
from datetime import datetime, timezone
from pathlib import Path

from digest import missed as M

ROOT = Path(__file__).resolve().parent.parent
MON = datetime(2026, 12, 28, 13, 15, tzinfo=timezone.utc)      # Monday, first watch after 13:00 UTC


def _item(title, url, seen="2026-12-24T10:00:00+00:00", source="StepSecurity"):
    return {"id": url, "title": title, "url": url, "source": source, "first_seen": seen}


SHADOW = {"items": [
    _item("AdalFlow PyPI package compromised, steals developer credentials", "https://r.test/adalflow"),
    _item("Poisoned MCP server leaks secrets", "https://r.test/mcp", source="Socket"),
    _item("AI Hulud worm plants coding agent configs", "https://r.test/hulud"),                      # covered by a note
    _item("Quarterly product update", "https://r.test/product"),                                     # no attack topic
    _item("Old npm worm wave", "https://r.test/old", seen="2026-12-10T10:00:00+00:00"),              # outside 7 days
]}


def _repo(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "ROOT", tmp_path)
    monkeypatch.setattr(M, "OUT", tmp_path / "data" / "missed.json")
    (tmp_path / "data" / "briefs").mkdir(parents=True)
    (tmp_path / "data" / "notes").mkdir()
    (tmp_path / "data" / "notes" / "2026-12-22-ai-spotlight-ai-hulud-worm-agent-configs.md").write_text("x")
    (tmp_path / "data" / "shadow.json").write_text(json.dumps(SHADOW))


def test_lists_only_uncovered_attack_topics_from_the_last_week(tmp_path, monkeypatch):
    _repo(tmp_path, monkeypatch)
    sent = []
    text = M.run(MON, send=lambda t: sent.append(t) or True)
    assert sent == [text] and "2026-W53" in text and "2 shadow item(s)" in text
    assert "https://r.test/adalflow" in text and "https://r.test/mcp" in text
    for gone in ("hulud", "product", "old"):
        assert f"https://r.test/{gone}" not in text
    rec = json.loads((tmp_path / "data" / "missed.json").read_text())
    assert [i["url"] for i in rec["weeks"]["2026-W53"]["items"]] == ["https://r.test/adalflow", "https://r.test/mcp"]


def test_sends_once_a_week_from_monday_13_utc_and_retries_a_failed_send(tmp_path, monkeypatch):
    _repo(tmp_path, monkeypatch)
    sent = []
    ok = lambda t: sent.append(t) or True  # noqa: E731
    # a week whose Monday passed with no send is caught up at once (also the first run after this ships)
    assert M.run(datetime(2026, 12, 27, 23, 15, tzinfo=timezone.utc), send=ok)          # Sunday of W52
    sent.clear()
    assert M.run(datetime(2026, 12, 27, 23, 15, tzinfo=timezone.utc), send=ok) is None   # W52 sent
    assert M.run(datetime(2026, 12, 28, 12, 15, tzinfo=timezone.utc), send=ok) is None   # Monday, too early
    assert M.run(MON, send=lambda t: False) is None
    assert "2026-W53" not in json.loads((tmp_path / "data" / "missed.json").read_text())["weeks"]
    assert M.run(datetime(2026, 12, 28, 14, 15, tzinfo=timezone.utc), send=ok)           # the retry an hour later
    assert M.run(datetime(2026, 12, 30, 9, 15, tzinfo=timezone.utc), send=ok) is None    # same week: silent
    assert M.run(datetime(2027, 1, 4, 13, 15, tzinfo=timezone.utc), send=ok)             # next Monday
    assert len(sent) == 2


def test_a_quiet_week_still_reports_that_it_ran(tmp_path, monkeypatch):
    _repo(tmp_path, monkeypatch)
    (tmp_path / "data" / "shadow.json").write_text(json.dumps({"items": []}))
    assert "no missed topics" in M.run(MON, send=lambda t: True)


def test_runs_in_the_hourly_watch_and_its_record_is_committed():
    wf = (ROOT / ".github/workflows/watch.yml").read_text()
    assert "python -m digest.missed" in wf and "git add data/missed.json" in wf
