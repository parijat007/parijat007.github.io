"""Public Telegram channel: one short post per day linking to the published brief.

Needs TELEGRAM_BOT_TOKEN (the existing bot) and the channel handle, set in config.yaml as
delivery.telegram_channel (e.g. "@watchfloor"; the bot must be an admin of the channel). Plain text, no Markdown, so nothing in a headline can break or inject formatting.
Posts each brief and note once (state/channel_posted.json), only after its page answers on the live site:
publish_pending runs after every deploy, from .github/workflows/channel.yml. Readers' details are never seen or stored; Telegram handles subscriptions.
"""
from __future__ import annotations

import json
import logging
import os
import time
from datetime import date, datetime, timezone
from pathlib import Path

import requests

from .render import EXPLOIT_LABEL, note_url

log = logging.getLogger(__name__)
MAX = 3500


def message(digest: dict, run_date: str, base: str) -> str:
    date = datetime.fromisoformat(run_date).strftime("%A %-d %B %Y")
    lines = [f"Watchfloor threat brief, {date}", "", (digest.get("executive_pulse") or "").strip()]
    items = digest.get("items") or []
    if items:
        lines.append("")
        for e in items[:6]:
            tag = EXPLOIT_LABEL.get(e.get("exploitation"), "")
            lines.append(f"• {e.get('headline', '').strip()}" + (f" ({tag})" if tag and e.get("exploitation") != "N/A" else ""))
    else:
        lines += ["", "Quiet day: nothing met the bar for exploitation or exposure."]
    lines += ["", f"Full brief and sources: {base}/brief/{run_date}/"]
    text = "\n".join(lines)
    return text if len(text) <= MAX else text[:MAX - 1] + "…"


def note_message(note: dict, base: str) -> str:
    kind = "AI Security Spotlight" if "AI Security Spotlight" in (note.get("tags") or []) else "Analyst note"
    title = str(note.get("title", "")).removeprefix("AI Security Spotlight: ").strip()
    text = f"{kind}: {title}\n\n{' '.join(str(note.get('summary', '')).split())}\n\nRead it: {note_url(base, note['slug'])}"
    return text if len(text) <= MAX else text[:MAX - 1] + "…"


def is_live(url: str, tries: int = 10, wait: float = 30) -> bool:
    """True once the public page answers 200 and is that page: its canonical link names this exact URL, so a
    404 page, a redirect elsewhere or another page never counts. A fresh query string skips the Pages CDN's cache."""
    want = f'<link rel="canonical" href="{url}">'
    for i in range(tries):
        try:
            r = requests.get(url, params={"fresh": int(time.time())}, timeout=30)
            if r.status_code == 200 and want in r.text:
                return True
        except requests.RequestException as e:
            log.info("channel: %s not reachable yet (%s)", url, type(e).__name__)
        if i < tries - 1:
            time.sleep(wait)
    return False


def pending(root: Path, base: str, today: date, note_days: int = 3) -> list[tuple[str, str, str]]:
    """(key, text, url) for each brief from today or yesterday and each note dated within `note_days`, not posted yet."""
    import yaml  # noqa: PLC0415
    marker = root / "state" / "channel_posted.json"
    done = json.loads(marker.read_text()) if marker.exists() else {}
    out = []
    briefs = root / "data" / "briefs"
    for f in sorted(briefs.glob("*.json")) if briefs.exists() else []:
        if f.stem not in done and 0 <= (today - date.fromisoformat(f.stem)).days <= 1:
            out.append((f.stem, message(json.loads(f.read_text()), f.stem, base), f"{base}/brief/{f.stem}/"))
    notes = root / "data" / "notes"
    for f in sorted(notes.glob("*.md")) if notes.exists() else []:
        raw = f.read_text()
        if f"note:{f.stem}" in done or not raw.startswith("---"):
            continue
        meta = yaml.safe_load(raw.split("---", 2)[1]) or {}
        when = date.fromisoformat(str(meta.get("date", f.stem[:10]))[:10])
        if 0 <= (today - when).days <= note_days:
            out.append((f"note:{f.stem}", note_message({**meta, "slug": f.stem}, base), note_url(base, f.stem)))
    return out


def publish_pending(root: Path, base: str, chan: str, token: str, today: date | None = None,
                    tries: int = 10, wait: float = 30, dry_run: bool = False) -> list[str]:
    """Post each pending brief and note to the channel as soon as its page is live, once each.
    Run after every deploy (.github/workflows/channel.yml), so a post never links to a page that is not up yet
    (29 Dec 2026: 23 of 24 posts went out before their page, one 32 hours early). The record is written after
    each post, so a run stopped halfway does not post the same item twice."""
    marker = root / "state" / "channel_posted.json"
    posted = []
    for key, text, url in pending(root, base, today or datetime.now(timezone.utc).date()):
        if not is_live(url, tries, wait):
            log.warning("channel: %s is not live yet; %s waits for the next deploy", url, key)
            continue
        if dry_run:                                   # checks the live page, sends and records nothing
            print(f"--- would post {key}\n{text}\n")
            posted.append(key)
            continue
        r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage", timeout=60,
                          json={"chat_id": chan, "text": text, "disable_web_page_preview": False})
        if r.status_code >= 300:
            log.warning("channel post failed for %s: HTTP %s", key, r.status_code)
            continue
        done = json.loads(marker.read_text()) if marker.exists() else {}
        done[key] = datetime.now().astimezone().isoformat(timespec="seconds")
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps(dict(sorted(done.items())[-180:]), indent=1))
        posted.append(key)
    return posted


WELCOME = """Watchfloor: a daily, source-checked cyber threat brief, plus an hourly watch for newly exploited vulnerabilities.

One post a day: the top items, whether each is confirmed exploited, and a link to the full brief with its sources.

Facts come from CISA KEV, vendor advisories and other public sources. Nothing is posted without a source, and corrections are logged publicly.

Site: https://theparijat.com"""


def can_post(chan: str, token: str) -> str:
    """'ok' when the bot is an admin of the channel allowed to post; otherwise what is wrong."""
    api = f"https://api.telegram.org/bot{token}"
    me = requests.get(f"{api}/getMe", timeout=30).json().get("result", {})
    r = requests.get(f"{api}/getChatMember", params={"chat_id": chan, "user_id": me.get("id")}, timeout=30).json()
    if not r.get("ok"):
        return f"cannot see the channel: {r.get('description', 'unknown error')}"
    m = r["result"]
    if m.get("status") != "administrator":
        return f"bot is '{m.get('status')}', not an admin"
    return "ok" if m.get("can_post_messages") else "bot is an admin but cannot post messages"


def main() -> int:
    import argparse  # noqa: PLC0415
    import sys  # noqa: PLC0415
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from digest.config import load_config  # noqa: PLC0415
    ap = argparse.ArgumentParser()
    ap.add_argument("--welcome", action="store_true", help="post the channel's welcome message")
    ap.add_argument("--pending", action="store_true", help="post every new brief and note whose page is live")
    ap.add_argument("--dry-run", action="store_true", help="with --pending: show what would be posted, send nothing")
    args = ap.parse_args()
    chan = os.environ.get("TELEGRAM_CHANNEL_ID") or load_config().get("delivery", {}).get("telegram_channel")
    token = os.environ.get("TELEGRAM_BOT_TOKEN") or ("" if not args.dry_run else "dry-run")
    if not (chan and token):
        print("channel or bot token not configured")
        return 1
    if args.pending:
        base = (load_config().get("site", {}).get("url") or "").rstrip("/")
        root = Path(__file__).resolve().parent.parent
        done = publish_pending(root, base, chan, token, dry_run=args.dry_run)
        print("would post:" if args.dry_run else "posted:", ", ".join(done) or "nothing new")
        return 0
    status = can_post(chan, token)
    print(f"{chan}: {status}")
    if status != "ok" or not args.welcome:
        return 0 if status == "ok" else 1
    r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage", timeout=60,
                      json={"chat_id": chan, "text": WELCOME, "disable_web_page_preview": True})
    print("welcome posted" if r.ok else f"welcome failed: HTTP {r.status_code} {r.text[:200]}")
    return 0 if r.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
