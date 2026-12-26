"""25 Dec 2026 regression: with the Hacker News trigger configured, update() reused `since` for an epoch number, so
GitHub Malware Advisories failed with AttributeError and OSV with TypeError on every hourly watch."""
from datetime import datetime, timezone

from digest import shadow as S


def test_malware_sources_still_get_a_datetime_when_the_hn_trigger_runs(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "OUT", tmp_path / "shadow.json")
    got = {}
    monkeypatch.setattr(S, "ghsa_malware", lambda since: got.setdefault("ghsa", since) and [])
    monkeypatch.setattr(S, "osv_malware", lambda since: got.setdefault("osv", since) and [])
    cfg = {"watched": [{"name": "Hacker News", "kind": "trigger", "url": "https://hn.algolia.com/api/v1/search_by_date"}]}
    now = datetime(2026, 12, 25, 22, 20, tzinfo=timezone.utc)
    d = S.update(cfg, now, {"feeds": lambda: [], "http": lambda url, params=None: (200, '{"hits": []}')})
    assert isinstance(got["ghsa"], datetime) and isinstance(got["osv"], datetime)
    assert d["status"]["GitHub Malware Advisories"] == "ok (0)" and d["status"]["OSV Malicious Packages"] == "ok (0)"
    assert d["status"]["Hacker News"] == "ok (0)"
