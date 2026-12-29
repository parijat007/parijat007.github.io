"""Cloud desk: act on the owner's Publish or Drop taps with the Mac on or off (.github/workflows/desk.yml).

The Telegram webhook Worker (desk/worker.mjs) keeps each tap as a pending approval in D1, with the full SHA-256 of
the notice the owner tapped. Each run here claims and completes every pending approval, so a run GitHub drops loses
nothing: the next run, or the Worker's 2-minute cron, picks it up. A draft is acted on only if its text in the
private drafts store still has that exact SHA-256. A failure goes back to the queue (up to 3 attempts in all) and is
never deleted. Press pieces stay with the Mac desk, where their review records live. The owner hears every outcome.

LinkedIn posts (plan PR3) run in their own workflow, .github/workflows/linkedin.yml, the only job that can read the
LinkedIn token: the M1 drafts and judges each post and stores the exact post (text, image, alt text, destination);
here it is posted only if its SHA-256 matches the one the owner tapped, its page is live, and no other draft of the
same piece is on LinkedIn (a marker the Mac and the cloud both create before posting). An unknown outcome is never
retried.

    DESK_API_TOKEN=... python -m digest.desk [--kind linkedin]   (the Worker's URL is desk.worker_url in config.yaml)
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile

import requests

from . import ai_notes, drafts_store
from .config import load_config
from .render import note_url

log = logging.getLogger("digest.desk")
KEY, SHA = re.compile(r"[0-9a-f]{12}"), re.compile(r"[0-9a-f]{64}")
POST_ID = re.compile(r"[0-9]{8}-[0-9]{4}-[0-9a-f]{6}")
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


def act_linkedin(action: str, did: str, sha: str) -> tuple[str, bool, str]:
    """A LinkedIn Post or Skip. (status for D1, False, what to tell the owner). Raises when a retry may work."""
    from . import drafts_store, linkedin as L, receipts  # noqa: PLC0415
    if action not in ("publish", "drop") or not POST_ID.fullmatch(did or "") or not SHA.fullmatch(sha or ""):
        return "refused", False, "That tap did not carry a valid LinkedIn draft id and hash, so nothing was done."
    raw = drafts_store.get_bytes(f"linkedin/{did}.json")
    if raw is None:
        return "refused", False, f"LinkedIn draft {did} is not waiting in the drafts store (posted, skipped, or Mac-only)."
    pkg = json.loads(raw)
    if action == "drop":
        for ext in ("json", "png"):
            drafts_store.remove_path(f"linkedin/{did}.{ext}", "skipped")
        return "done", False, f"Skipped LinkedIn draft {did}. Nothing was posted."
    img = drafts_store.get_bytes(f"linkedin/{did}.png") if pkg.get("image_sha256") else None
    if pkg.get("image_sha256") and (img is None or hashlib.sha256(img).hexdigest() != pkg["image_sha256"]):
        return "refused", False, f"LinkedIn draft {did}: its image is missing or changed, so nothing was posted."
    if L.post_sha(pkg) != sha or pkg.get("destination") != L.DESTINATION:
        return "refused", False, f"LinkedIn draft {did} changed after the notice you tapped, so nothing was posted."
    if pkg.get("judge") != "pass" or pkg.get("problems"):
        return "refused", False, f"LinkedIn draft {did} did not pass the M1's checks; tap Post when the Mac is on."
    cfg = load_config()
    if (problems := L.check(pkg["text"], {**pkg["source"], "urls": L.URL_RE.findall(pkg["text"]), "no_craft": True}, cfg)):
        return "refused", False, f"LinkedIn draft {did} fails the code checks ({'; '.join(problems)[:200]}); nothing was posted."
    token, author = L.secret("linkedin-access-token"), L.secret("linkedin-person-urn")
    if not (token and author):
        return "refused", False, "The cloud has no LinkedIn sign-in (the `linkedin` Environment secrets): nothing was posted."
    link = pkg["source"]["link"]
    if not L.page_live(link):
        raise RuntimeError(f"the page it links to is not live yet ({link})")
    got = L.claim_piece(link, did, "cloud")
    if got is None:
        raise RuntimeError("the drafts store did not answer, so it could not be ruled out that the Mac is posting it")
    if got is False:
        m = L.piece_marker(link) or {}
        if m.get("draft") == did and m.get("by") == "cloud" and m.get("status") == "posting":
            return "failed", False, (f"LinkedIn draft {did}: an earlier attempt stopped while posting, so LinkedIn may or "
                                     f"may not have it. It is not posted again by itself: check your profile.")
        return "refused", False, f"This piece is already {m.get('status', 'taken')} on LinkedIn (by the {m.get('by', 'other desk')}). Nothing was posted."
    version = cfg.get("linkedin", {}).get("api_version", "202608")
    try:
        image = None
        if img is not None:
            with tempfile.NamedTemporaryFile(suffix=".png") as fh:
                fh.write(img)
                fh.flush()
                image = L.upload_image(fh.name, token, author, version)
        urn = L.post(pkg["text"], token, author, version, image, pkg.get("alt", ""))
    except L.PostUnknown as e:
        L.finish_piece(link, did, "cloud", "unknown", reason=str(e))
        return "failed", False, (f"LinkedIn draft {did}: {e}. LinkedIn may or may not have posted it, so it is not posted "
                                 f"again by itself: check your profile.")
    except RuntimeError as e:
        L.finish_piece(link, did, "cloud", "released")
        return "refused", False, f"LinkedIn refused draft {did}, so nothing was posted: {str(e)[:200]}"
    url = f"https://www.linkedin.com/feed/update/{urn}/" if urn else None
    L.finish_piece(link, did, "cloud", "posted", url=url, urn=urn)
    for ext in ("json", "png"):
        drafts_store.remove_path(f"linkedin/{did}.{ext}", "posted")
    receipts.record("linkedin_personal", link, "accepted", url=url, post_urn=urn, draft=did, via="cloud desk",
                    text_sha256=receipts.text_sha(pkg["text"]))
    check = L.verify_post("linkedin_personal", link, urn, author, pkg["text"], token, version)
    L.page_reminder(cfg, {"id": did, "url": url, "source": pkg["source"]})
    return "done", False, (f"Posted to your LinkedIn profile from the cloud: {url or urn}\nRead back: {check.get('status')} "
                           f"({check.get('note', '')}). The site page it links to was live before posting.")


def drain(kind: str = "note") -> bool:
    """Claim and complete every pending approval of one kind. True if a note was published (the workflow deploys)."""
    published = False
    for _ in range(MAX_PER_RUN):
        a = _api("/claim", {"kind": kind}).get("approval")
        if not a:
            break
        try:
            if a["key"].startswith("li:"):
                status, pub, msg = act_linkedin(a["action"], a["key"][3:], a["sha"])
            else:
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
    import argparse  # noqa: PLC0415
    ap = argparse.ArgumentParser()
    ap.add_argument("--kind", choices=["note", "linkedin"], default="note")
    published = drain(ap.parse_args().kind)
    if out := os.environ.get("GITHUB_OUTPUT"):
        with open(out, "a") as f:
            f.write(f"published={'true' if published else 'false'}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
