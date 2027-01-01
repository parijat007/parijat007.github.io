"""Sentinel item 18: Monday report of skipped and timed-out model calls per job, from the private trace."""
import json
from datetime import datetime, timezone
from pathlib import Path

from digest import trace_report as T

ROOT = Path(__file__).resolve().parent.parent
MON = datetime(2026, 12, 28, 10, 45, tzinfo=timezone.utc)      # Monday, the Mac's 05:45 ET run


def _row(t, job, outcome, reason=None):
    r = {"t": t, "job": job, "role": "writer", "provider": "groq", "outcome": outcome}
    return r | ({"reason": reason} if reason else {})


ROWS = [
    _row("2026-12-27T09:00:00+00:00", "editorial", "ok"),
    _row("2026-12-27T09:01:00+00:00", "editorial", "skipped", "context"),
    _row("2026-12-27T09:02:00+00:00", "editorial", "skipped", "tpm"),
    _row("2026-12-26T09:03:00+00:00", "editorial", "error", "groq: ReadTimeout on llama-3.3-70b"),
    _row("2026-12-26T09:04:00+00:00", "editorial", "error", "groq: HTTP 429 rate limited"),
    _row("2026-12-24T09:00:00+00:00", "sentinel", "error", "timeout"),
    _row("2026-12-24T09:05:00+00:00", "sentinel", "skipped", "context"),
    _row("2026-12-20T09:00:00+00:00", "sentinel", "skipped", "context"),      # older than 7 days
]


def _trace(tmp_path, monkeypatch, rows=ROWS):
    monkeypatch.setenv("WF_STATE_DIR", str(tmp_path))
    (tmp_path / "prompt_trace.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")


def test_counts_skipped_and_timed_out_calls_per_job_in_the_last_week(tmp_path, monkeypatch):
    _trace(tmp_path, monkeypatch)
    sent = []
    text = T.run(MON, send=lambda t: sent.append(t) or True)
    assert sent == [text] and "2026-W53" in text
    assert "editorial: 5 calls, 2 skipped (context 1, tpm 1), 1 timed out" in text
    assert "sentinel: 2 calls, 1 skipped (context 1), 1 timed out" in text


def test_sends_nothing_but_counts(tmp_path, monkeypatch):
    _trace(tmp_path, monkeypatch)
    text = T.run(MON, send=lambda t: True)
    for private in ("ReadTimeout", "llama", "HTTP 429", "groq", "writer"):
        assert private not in text


def test_sends_once_a_week_and_retries_a_failed_send(tmp_path, monkeypatch):
    _trace(tmp_path, monkeypatch)
    assert T.run(MON, send=lambda t: False) is None                          # Telegram down: not recorded
    assert T.run(MON, send=lambda t: True)
    assert T.run(datetime(2026, 12, 30, 10, 45, tzinfo=timezone.utc), send=lambda t: True) is None   # same week
    assert T.run(datetime(2027, 1, 4, 10, 45, tzinfo=timezone.utc), send=lambda t: True)            # next Monday


def test_a_week_with_no_trace_still_reports(tmp_path, monkeypatch):
    monkeypatch.setenv("WF_STATE_DIR", str(tmp_path))
    assert "no traced calls" in T.run(MON, send=lambda t: True)


def test_sentinel_traces_a_timeout_as_timeout():
    assert '"timeout" if "Timeout" in str(e)' in (ROOT / "digest" / "sentinel.py").read_text()


def test_runs_from_the_mac_morning_brief():
    assert "digest.run trace-report" in (ROOT / "mac" / "run_brief.sh").read_text()
    assert '"trace-report"' in (ROOT / "digest" / "run.py").read_text()
