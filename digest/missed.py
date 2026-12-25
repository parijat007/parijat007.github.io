"""Weekly missed-topics check (Sentinel plan item 6), run by every hourly watch.

Once a week (the first watch on or after Monday 13:00 UTC) it lists the shadow items of the last 7 days that carry
an attack topic (digest/novelty.py) and that no brief or Expert Zone note covered, and sends the list to Telegram.
Each week's list is kept in data/missed.json: that file is the record for the Auditor (items 14 and 17) and stops a
second message the same week. Titles and links only, as the sources wrote them: nothing is sent to a model. Never
fails the watch.

  python -m digest.missed            # send this week's list if due
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import novelty

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "missed.json"
SEND_HOUR = 13             # Monday 13:00 UTC (8 AM US Eastern in winter)
WINDOW = 7                 # days of shadow items in one list
COVER_DAYS = 14            # a brief or note up to a week before the item still counts as covering it
SHOW = 10                  # items listed in the message; the record keeps all
log = logging.getLogger("digest.missed")


def week_of(now: datetime) -> str:
    y, w, _ = now.isocalendar()
    return f"{y}-W{w:02d}"


def due(now: datetime, record: dict) -> bool:
    monday = (now - timedelta(days=now.weekday())).replace(hour=SEND_HOUR, minute=0, second=0, microsecond=0)
    return now >= monday and week_of(now) not in record.get("weeks", {})


def missed(shadow: dict, cov: dict, now: datetime) -> list[dict]:
    """Shadow items first seen in the last WINDOW days with an attack topic that no brief or note covered,
    best first. Scored again now: a brief after the item was first seen may have covered it since."""
    cut = (now - timedelta(days=WINDOW)).isoformat()
    out = []
    for it in shadow.get("items", []):
        if (it.get("first_seen") or "") < cut:
            continue
        n = novelty.score({"title": it.get("title"), "url": it.get("url")}, cov)
        if n["score"] > 0:
            out.append({"title": it["title"], "url": it["url"], "source": it.get("source"),
                        "first_seen": it["first_seen"], "score": n["score"], "topics": n["topics"]})
    return sorted(out, key=lambda i: (-i["score"], i["first_seen"]))


def message(week: str, items: list[dict]) -> str:
    if not items:
        return f"Sentinel weekly check ({week}): no missed topics. Every shadow item with an attack topic was covered."
    lines = [f"Sentinel weekly check ({week}): {len(items)} shadow item(s) with an attack topic that Watchfloor "
             f"did not cover in the last {WINDOW} days."]
    for i in items[:SHOW]:
        lines.append(f"\n{i['source']}: {i['title']}\nTopics: {', '.join(i['topics'])}\n{i['url']}")
    if len(items) > SHOW:
        lines.append(f"\nAnd {len(items) - SHOW} more in data/missed.json.")
    return "\n".join(lines)


def run(now: datetime | None = None, send=None) -> str | None:
    """Send this week's list if due; returns the text sent, else None. `send` replaces Telegram in tests."""
    now = now or datetime.now(timezone.utc)
    record = json.loads(OUT.read_text()) if OUT.exists() else {"weeks": {}}
    if not due(now, record):
        return None
    shadow_f = ROOT / "data" / "shadow.json"
    shadow = json.loads(shadow_f.read_text()) if shadow_f.exists() else {}
    items = missed(shadow, novelty.covered(ROOT, now, COVER_DAYS), now)
    week = week_of(now)
    text = message(week, items)
    if send is None:
        from .ai_notes import telegram as send  # noqa: PLC0415
    if not send(text):                    # not recorded: the next watch tries again
        log.warning("missed topics: Telegram unavailable; retrying next hour")
        return None
    record.setdefault("weeks", {})[week] = {"sent": now.isoformat(timespec="seconds"), "items": items}
    record["weeks"] = dict(sorted(record["weeks"].items(), reverse=True)[:26])   # half a year is enough history
    OUT.write_text(json.dumps(record, indent=1, ensure_ascii=False))
    log.info("missed topics: %d item(s) sent for %s", len(items), week)
    return text


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        run()
    except Exception as e:  # noqa: BLE001  the check must never fail the watch
        log.warning("missed topics check failed: %s", type(e).__name__)


if __name__ == "__main__":
    main()
