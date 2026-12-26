"""Publication receipts: one independent record per channel for every piece, and no duplicate posts (7 Dec).

Channels: website (the page answers and carries the piece), linkedin_personal (the owner's profile), linkedin_org
(an organization page the owner administers; off unless configured). Each receipt says what was checked, not just
what was attempted:

  accepted       the channel took the request (git push, LinkedIn 201 with a post URN)
  verified       read back independently: the page answers with the piece's title; the post is fetched by its URN
                 and its author and text match
  unverifiable   accepted, but the channel cannot be read back with the permissions we hold (LinkedIn's personal
                 read permission r_member_social is restricted)
  failed         the check ran and did not match
  reported_by_owner  the owner reposted it to the organization page by hand and tapped Done (not read back)
  skipped        the owner chose not to repost it to the organization page

A piece keyed by its slug is never posted twice to the same channel: guard() refuses when an accepted, verified or
unverifiable receipt exists. Receipts are append-only in ~/.watchfloor/receipts.jsonl; nothing is ever edited.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

CHANNELS = ("website", "linkedin_personal", "linkedin_org")
DONE = ("accepted", "verified", "unverifiable", "reported_by_owner")


def path() -> Path:
    return Path(os.environ.get("WF_RECEIPTS", Path.home() / ".watchfloor" / "receipts.jsonl"))


def key_of(link_or_slug: str) -> str:
    """The piece's slug, from a page URL or a slug (so a website page and its LinkedIn posts share one key)."""
    return str(link_or_slug).rstrip("/").rsplit("/", 1)[-1]


def record(channel: str, key: str, status: str, **fields) -> dict:
    if channel not in CHANNELS:
        raise ValueError(f"unknown channel {channel}")
    rec = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "channel": channel, "key": key_of(key),
           "status": status} | fields
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def all_for(key: str) -> list[dict]:
    try:
        rows = [json.loads(x) for x in path().read_text().splitlines() if x.strip()]
    except OSError:
        return []
    return [r for r in rows if r.get("key") == key_of(key)]


def latest(channel: str, key: str) -> dict | None:
    rows = [r for r in all_for(key) if r["channel"] == channel]
    return rows[-1] if rows else None


def guard(channel: str, key: str) -> None:
    """Refuse a second publication of the same piece to the same channel."""
    done = [r for r in all_for(key) if r["channel"] == channel and r["status"] in DONE]
    if done:
        r = done[-1]
        raise SystemExit(f"{key_of(key)} is already on {channel} ({r['status']} {r['at']}"
                         + (f", {r.get('url')}" if r.get("url") else "") + "): not posted again")


def text_sha(text: str) -> str:
    return hashlib.sha256(" ".join(str(text).split()).encode()).hexdigest()


def summary(key: str) -> str:
    out = [f"Receipts for {key_of(key)}:"]
    for ch in CHANNELS:
        r = latest(ch, key)
        out.append(f"  {ch:18} " + (f"{r['status']:12} {r['at']}" + (f"  {r.get('url')}" if r.get("url") else "")
                                    + (f"  ({r.get('note')})" if r.get("note") else "") if r else "none"))
    return "\n".join(out)


if __name__ == "__main__":
    import sys
    print(summary(sys.argv[1]) if len(sys.argv) > 1 else "usage: python -m digest.receipts SLUG")
