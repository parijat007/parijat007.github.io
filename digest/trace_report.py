"""Monday report of skipped and timed-out model calls (Sentinel plan item 18), run by the Mac's morning brief.

Once a week (the first run on or after Monday 00:00 UTC) it counts, per job, the last 7 days of rows in the private
prompt trace (~/.watchfloor/prompt_trace.jsonl, written by digest/registry.py): calls, calls skipped (by reason)
and calls that timed out. Counts only: no prompt text, output or error text is read out or sent. The week sent is
kept in ~/.watchfloor/trace_report.json so a second run that week sends nothing. Never fails the brief.

  python -m digest.run trace-report      # send this week's report if due
"""
from __future__ import annotations

import json
import logging
from collections import Counter
from datetime import datetime, timedelta, timezone

from .llm import _state_dir

WINDOW = 7                 # days of trace rows in one report
log = logging.getLogger("digest.trace_report")


def week_of(now: datetime) -> str:
    y, w, _ = now.isocalendar()
    return f"{y}-W{w:02d}"


def timed_out(row: dict) -> bool:
    why = str(row.get("reason") or "").lower()
    return row.get("outcome") == "error" and ("timeout" in why or "timed out" in why)


def counts(rows: list[dict], now: datetime) -> dict:
    """Per job: calls, skipped (by reason) and timed out, for rows in the last WINDOW days."""
    cut = now - timedelta(days=WINDOW)
    out: dict[str, dict] = {}
    for r in rows:
        try:
            t = datetime.fromisoformat(r["t"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (cut <= t <= now):
            continue
        c = out.setdefault(str(r.get("job") or "unknown"), {"calls": 0, "skipped": Counter(), "timed_out": 0})
        c["calls"] += 1
        if r.get("outcome") == "skipped":
            c["skipped"][str(r.get("reason") or "unknown")] += 1
        elif timed_out(r):
            c["timed_out"] += 1
    return dict(sorted(out.items()))


def message(week: str, per_job: dict) -> str:
    if not per_job:
        return f"Model calls ({week}): no traced calls in the last {WINDOW} days."
    lines = [f"Model calls ({week}), last {WINDOW} days, from the private trace (counts only):"]
    for job, c in per_job.items():
        skipped = sum(c["skipped"].values())
        why = ", ".join(f"{k} {n}" for k, n in sorted(c["skipped"].items()))
        lines.append(f"{job}: {c['calls']} calls, {skipped} skipped{f' ({why})' if why else ''}, "
                     f"{c['timed_out']} timed out")
    return "\n".join(lines)


def _rows() -> list[dict]:
    f = _state_dir() / "prompt_trace.jsonl"
    if not f.exists():
        return []
    rows = []
    for line in f.read_text().splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue
    return rows


def run(now: datetime | None = None, send=None) -> str | None:
    """Send this week's report if due; returns the text sent, else None. `send` replaces Telegram in tests."""
    now = now or datetime.now(timezone.utc)
    rec_f = _state_dir() / "trace_report.json"
    record = json.loads(rec_f.read_text()) if rec_f.exists() else {"weeks": []}
    week = week_of(now)
    if week in record.get("weeks", []):
        return None
    text = message(week, counts(_rows(), now))
    if send is None:
        from .ai_notes import telegram as send  # noqa: PLC0415
    if not send(text):                    # not recorded: the next morning run tries again
        log.warning("trace report: Telegram unavailable; retrying next run")
        return None
    record["weeks"] = sorted({*record.get("weeks", []), week}, reverse=True)[:26]
    rec_f.parent.mkdir(parents=True, exist_ok=True)
    rec_f.write_text(json.dumps(record))
    log.info("trace report sent for %s", week)
    return text


def main() -> None:
    try:
        run()
    except Exception as e:  # noqa: BLE001  the report must never fail the brief
        log.warning("trace report failed: %s", type(e).__name__)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    main()
