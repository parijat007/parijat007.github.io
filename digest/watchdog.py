"""Brief watchdog, run by every hourly watch: after DEADLINE US Eastern, if today's brief is not in the repository,
send one Telegram alert for the day. Independent of the Mac and of the brief workflows, so it catches a Mac that
never woke and a cloud fallback that also failed. Never fails the watch.
"""
from __future__ import annotations

import logging
import os
from datetime import date, datetime, time, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
DEADLINE = time(6, 40)                      # the plan's target: brief published by 06:40 US Eastern
ET = ZoneInfo("America/New_York")
log = logging.getLogger("digest.watchdog")


def _mark(day: str) -> Path:
    return Path(os.environ.get("WF_STATE_DIR", "~/.watchfloor")).expanduser() / f"watchdog-{day}"


def check(now: datetime | None = None) -> str | None:
    """The alert text when today's brief is late, else None (also None once already alerted today)."""
    now = now or datetime.now(timezone.utc)
    day = now.date().isoformat()                       # briefs are keyed by the UTC date
    # The brief for UTC day D is due at 06:40 US Eastern on D. From 00:00 UTC (7-8 PM Eastern the evening before),
    # the UTC date is already D while the Eastern clock reads past 06:40, so compare full instants, not clock times
    # (23 Dec 2026: false "no brief for 2026-12-24" alert at 10 PM Eastern on the 23rd).
    if now < datetime.combine(date.fromisoformat(day), DEADLINE, tzinfo=ET):
        return None
    if (ROOT / "data" / "briefs" / f"{day}.json").exists():
        return None
    if _mark(day).exists():
        return None
    return (f"Watchfloor: no brief for {day} by {DEADLINE:%H:%M} US Eastern. Both the Mac run and the cloud "
            "fallback missed it so far. Check the Mac log (~/Library/Logs/watchfloor.log) and the 'Daily brief' "
            "workflow on GitHub.")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        now = datetime.now(timezone.utc)
        text = check(now)
        if text:
            from .ai_notes import telegram  # noqa: PLC0415
            sent = telegram(text)
            if sent:                                    # once a day; a failed send is retried by the next watch
                _mark(now.date().isoformat()).parent.mkdir(parents=True, exist_ok=True)
                _mark(now.date().isoformat()).write_text(now.isoformat(timespec="seconds"))
            log.warning("brief late; alert %s", "sent" if sent else "NOT sent (Telegram unavailable)")
        else:
            log.info("brief watchdog: nothing to report")
    except Exception as e:  # noqa: BLE001 - the watchdog must never fail the watch
        log.warning("brief watchdog failed: %s", type(e).__name__)


if __name__ == "__main__":
    main()
