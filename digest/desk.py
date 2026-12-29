"""Cloud desk: act on the owner's Publish or Drop taps with the Mac on or off (.github/workflows/desk.yml).

The Telegram webhook Worker (desk/worker.mjs) keeps each tap as a pending approval in D1, with the full SHA-256 of
the notice the owner tapped. Each run here claims and completes every pending approval, so a run GitHub drops loses
nothing: the next run, or the Worker's 2-minute cron, picks it up. A draft is acted on only if its text in the
private drafts store still has that exact SHA-256. A failure goes back to the queue (up to 3 attempts in all) and is
never deleted. Press pieces stay with the Mac desk, where their review records live. The owner hears every outcome.

    DESK_API_TOKEN=... python -m digest.desk         (the Worker's URL is desk.worker_url in config.yaml)
"""
from __future__ import annotations

import hashlib
import logging
import os
import re

import requests

from . import ai_notes, drafts_store
from .config import load_config
from .render import note_url

log = logging.getLogger("digest.desk")
KEY, SHA = re.compile(r"[0-9a-f]{12}"), re.compile(r"[0-9a-f]{64}")
MAX_PER_RUN = 20


def _site() -> str:
    return (load_config().get("site", {}).get("url") or "").rstrip("/")


def _api(path: str, payload: dict | None = None) -> dict:
    url = ((load_config().get("desk") or {}).get("worker_url") or "").rstrip("/")
    r = requests.post(f"{url}{path}", json=payload or {}, timeout=30,
                      headers={"Authorization": f"Bearer {os.environ.get('DESK_API_TOKEN', '')}"})
    r.raise_for_status()
    return r.json()


def act(action: str, key: str, sha: str) -> tuple[str, bool, str]:
    """(status for D1: done | refused, published, what to tell the owner). Raises when it may work on a retry."""
    if action not in ("publish", "drop") or not KEY.fullmatch(key or "") or not SHA.fullmatch(sha or ""):
        return "refused", False, "That tap did not carry a valid draft handle and hash, so nothing was done."
    notes = ai_notes.ROOT / "data" / "notes"
    live = next((f.stem for f in notes.glob("*.md") if ai_notes.key(f.stem) == key), None) if notes.exists() else None
    if live:                                   # published earlier, by an earlier attempt of this approval or the Mac
        if action == "publish":                # deploy anyway: an attempt that pushed and then failed did not deploy
            return "done", True, f"Already published: {note_url(_site(), live)}"
        return "refused", False, f"{live} is already published, so it cannot be dropped."
    ai_notes.fetch_cloud_drafts()
    if not (slug := ai_notes.slug_for(key)):
        return "refused", False, "That note is no longer waiting (dropped, or not in the private drafts store)."
    if "-press-" in slug:
        return "refused", False, f"{slug} is a Press piece: it publishes from the Mac desk, where its review record is."
    if hashlib.sha256((ai_notes.DRAFTS / f"{slug}.md").read_text().encode()).hexdigest() != sha:
        return "refused", False, f"Note {slug} changed after the notice you tapped, so nothing was done. Tap the newest notice."
    if action == "drop":
        drafts_store.remove(slug, "dropped")
        from . import memory  # noqa: PLC0415
        memory.on_dropped(slug)
        return "done", False, f"Dropped note {slug}. Nothing was published."
    url = ai_notes.publish(slug)
    return "done", True, (f"Published from the cloud: {url}\nThe site deploys in about 2 minutes; the channel post "
                          f"follows as soon as the page is live.")


def drain() -> bool:
    """Claim and complete every pending approval. True if anything was published (the workflow then deploys)."""
    published = False
    for _ in range(MAX_PER_RUN):
        a = _api("/claim").get("approval")
        if not a:
            break
        try:
            status, pub, msg = act(a["action"], a["key"], a["sha"])
        except (Exception, SystemExit) as e:  # noqa: BLE001  back to the queue; the Worker fails it after 3 attempts
            status, pub = "retry", False
            msg = f"The cloud desk could not {a['action']} that note this time ({str(e)[:200]}). It tries again, up to 3 attempts."
        _api("/result", {"id": a["id"], "status": status, "note": msg[:300]})
        log.info("desk: approval %d %s", a["id"], status)
        ai_notes.telegram(msg)
        published |= pub
    return published


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not os.environ.get("DESK_API_TOKEN") or not (load_config().get("desk") or {}).get("worker_url"):
        log.warning("desk: desk.worker_url or DESK_API_TOKEN is not set; nothing to do")
        return 0
    published = drain()
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a") as f:
            f.write(f"published={'true' if published else 'false'}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
