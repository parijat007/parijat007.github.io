"""Cloud desk: act on the owner's Publish or Drop tap with the Mac on or off.

The Telegram webhook Worker (desk/worker.mjs) checks the tap came from the owner's private chat, records it once in D1
and starts .github/workflows/desk.yml with the draft's 12-character handle and the content hash shown on the button.
This module then fetches the draft from the private drafts store and acts only if the text still has that hash, so
what is published is exactly what the owner saw. Press pieces stay with the Mac desk, where their review records
live. The owner is told the outcome in Telegram either way.

    ACTION=publish KEY=<12 hex> SHA=<16 hex> python -m digest.desk
"""
from __future__ import annotations

import logging
import os
import re

from . import ai_notes, drafts_store
from .config import load_config
from .render import note_url

log = logging.getLogger("digest.desk")
KEY, SHA = re.compile(r"[0-9a-f]{12}"), re.compile(r"[0-9a-f]{16}")


def _site() -> str:
    return (load_config().get("site", {}).get("url") or "").rstrip("/")


def act(action: str, key: str, sha: str) -> tuple[bool, str]:
    """(published, what to tell the owner)."""
    if action not in ("publish", "drop") or not KEY.fullmatch(key or "") or not SHA.fullmatch(sha or ""):
        return False, "That tap did not carry a valid draft handle, so nothing was done."
    notes = ai_notes.ROOT / "data" / "notes"
    live = next((f.stem for f in notes.glob("*.md") if ai_notes.key(f.stem) == key), None) if notes.exists() else None
    if live:                                   # a second tap, or the Mac got there first
        return False, f"Already published: {note_url(_site(), live)}"
    ai_notes.fetch_cloud_drafts()
    if not (slug := ai_notes.slug_for(key)):
        return False, "That note is no longer waiting (dropped, or not in the private drafts store)."
    if "-press-" in slug:
        return False, f"{slug} is a Press piece: it publishes from the Mac desk, where its review record is. Nothing was done."
    if ai_notes.content_sha((ai_notes.DRAFTS / f"{slug}.md").read_text()) != sha:
        return False, f"Note {slug} changed after the notice you tapped, so nothing was done. Tap the newest notice."
    if action == "drop":
        drafts_store.remove(slug, "dropped")
        from . import memory  # noqa: PLC0415
        memory.on_dropped(slug)
        return False, f"Dropped note {slug}. Nothing was published."
    url = ai_notes.publish(slug)
    return True, (f"Published from the cloud: {url}\nThe site deploys in about 2 minutes; the channel post follows "
                  f"as soon as the page is live.")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    action, key, sha = (os.environ.get(k, "") for k in ("ACTION", "KEY", "SHA"))
    ok = True
    try:
        published, msg = act(action, key, sha)
    except SystemExit as e:                    # ai_notes.publish refuses with a reason (push failed, not a draft id)
        published, msg, ok = False, f"The cloud desk could not publish that note: {e}", False
    log.info("desk: %s", "published" if published else "nothing published")
    ai_notes.telegram(msg)
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a") as f:
            f.write(f"published={'true' if published else 'false'}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
