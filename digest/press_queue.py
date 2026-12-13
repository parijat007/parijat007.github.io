"""Priority adoption inbox. Private store compare-and-swap owns each issue and channel."""
from __future__ import annotations

import json
import re
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from . import adopt, drafts_store, duty, press_desk as desk

LEASE = 3600
LISTENER = "ops/press-listener.json"


def listener_claim() -> str | None:
    """Only one scheduled Telegram reader. Renew on the next ten-minute launch."""
    current = drafts_store.get_file(LISTENER)
    old = json.loads(current[0]) if current else {}
    host = duty.this_host()
    if old and old["host"] != host and old["until"] > time.time():
        return None
    lease = json.dumps(dict(host=host, until=int(time.time()) + 900, run=uuid.uuid4().hex))
    if drafts_store.put_file(LISTENER, lease, current[1] if current else None):
        return lease
    return None


def owns_listener(lease: str) -> bool:
    """After sleeping or a long model call, never consume updates on an expired lease."""
    if time.time() + 65 >= json.loads(lease)["until"]:
        return False
    current = drafts_store.get_file(LISTENER)
    return bool(current and current[0] == lease)



def unpack(path: Path) -> tuple[int, bytes]:
    """Read a bounded, fixed member set. No archive name is ever extracted."""
    if path.is_symlink() or path.stat().st_size > 8 * desk.MAX_BYTES:
        raise ValueError("invalid file or size")
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            members = z.infolist()
            allowed = {"adoption.md", "manuscript.md", "release-notes.md", "source-verification.json", "SHA256SUMS"}
            if (len(members) > len(allowed) or len(set(z.namelist())) != len(members)
                    or any(m.file_size > desk.MAX_BYTES or m.filename not in
                           {"priority-press/" + n for n in allowed} for m in members)):
                raise ValueError("unexpected ZIP members")
            raw = z.read("priority-press/adoption.md")
            source = z.read("priority-press/manuscript.md")
            if "priority-press/SHA256SUMS" in z.namelist():
                sums = z.read("priority-press/SHA256SUMS").decode().splitlines()
                expected = [adopt.sha(z.read(n)) + "  " + n for n in z.namelist() if not n.endswith("/SHA256SUMS")]
                if sorted(sums) != sorted(expected):
                    raise ValueError("archive checksums differ")
    else:
        raw = path.read_bytes()
        src = path.with_suffix(".source")
        if src.is_symlink() or src.stat().st_size > desk.MAX_BYTES:
            raise ValueError("invalid source")
        source = src.read_bytes()
    text = raw.decode()
    if len(raw) > desk.MAX_BYTES or desk.SECRET.search(text) or desk.UNSAFE.search(text):
        raise ValueError("unsafe input")
    unquoted = re.sub(r'"[^"\n]*"|“[^”\n]*”|`[^`\n]*`', "", text)
    if desk.INJECTION_RE.search(unquoted):
        raise ValueError("instruction-like text")
    fm, secs = adopt.parse(text)
    issue = fm.get("issue_no")
    if (type(issue) is not int or not 1 <= issue <= 999999 or fm.get("series") != "The Architect’s Perspective"
            or fm.get("author", "ChatGPT") != "ChatGPT" or not isinstance(fm.get("headline"), str)):
        raise ValueError("invalid issue or series")
    if fm.get("source_document_sha256") != adopt.sha(source):
        raise ValueError("source fingerprint mismatch")
    if source.decode().strip() != "# " + fm["headline"] + "\n\n" + text.split("\n---\n", 1)[1].strip():
        raise ValueError("source and adoption text differ")
    rows = adopt.ledger(secs.get("Source ledger", ""))
    if len(rows) > 20 or adopt.structure_problems(fm, secs, rows) or [r["id"] for r in rows] != [
            f"E{i+1}" for i in range(len(rows))] or len({r["url"] for r in rows}) != len(rows):
        raise ValueError("invalid adoption structure or ledger")
    return issue, raw


def process(path: Path) -> str:
    """Claim before review, fence the result before staging. Never replay a verdict."""
    issue, raw = unpack(path)
    key = f"ops/press-{issue}.json"
    current = drafts_store.get_file(key)
    old = json.loads(current[0]) if current else {}
    fingerprint = adopt.sha(raw)
    if old and old.get("sha256") != fingerprint:
        return "held: different text for this issue"
    if old.get("state") in ("held", "staged"):
        return old["state"]
    if old.get("until", 0) > time.time():
        return "busy"
    host = duty.this_host()
    if old.get("pinned") and old.get("host") != host:
        return "held: reconcile staging on the original Mac"
    job = dict(sha256=fingerprint, host=host, owner=uuid.uuid4().hex, pinned=bool(old.get("pinned")),
               day=old.get("day") or datetime.now(timezone.utc).date().isoformat())
    version = current[1] if current else None

    def transition(state):
        nonlocal version
        if state == "staging":
            job["pinned"] = True
        job.update(state=state, until=int(time.time()) + (LEASE if state in ("reviewing", "staging") else 600))
        data = json.dumps(job, sort_keys=True)
        if not drafts_store.put_file(key, data, version):
            raise RuntimeError("private claim unavailable or superseded")
        saved = drafts_store.get_file(key)
        if not saved or saved[0] != data:
            raise RuntimeError("private claim not confirmed")
        version = saved[1]

    transition("reviewing")
    with tempfile.TemporaryDirectory() as tmp:
        draft = Path(tmp) / "adoption.md"
        draft.write_bytes(raw)
        try:
            with desk._desk_env():
                adopt.stage(draft, day=job["day"], claim=transition)
        except adopt.E.ReviewUnavailable:
            transition("waiting")
        except SystemExit as exc:
            msg = str(exc)
            if msg.startswith("already staged"):
                transition("staged")
            elif msg.startswith(("PREFLIGHT FAILED", "HOLD: sources", "HOLD - REVIEW_UNAVAILABLE")):
                transition("waiting")
            elif job["state"] != "staging":
                transition("held")
            else:
                return "staging interrupted"
            return job["state"] + ": " + msg.splitlines()[0][:120]
        else:
            transition("staged")
    return job["state"]


def metadata(slug: str, channel: str) -> dict | None:
    """Priority pages carry a marker so the second Mac cannot fall back to a generic post."""
    import yaml
    from . import ai_notes as notes

    if "-press-" not in slug or not notes.SLUG_RE.fullmatch(slug):
        return None
    directory = notes.DRAFTS if channel == "website" else notes.ROOT / "data" / "notes"
    page = directory / f"{slug}.md"
    if not page.exists() or "\npriority_adoption: true\n" not in page.read_text():
        return None
    front = yaml.safe_load(page.read_text().split("---", 2)[1])
    review = notes.DRAFTS / f".{slug}.review.json"
    if not review.is_file():
        raise SystemExit("priority review record missing on this Mac")
    rec = json.loads(review.read_text())
    if not rec.get("priority") or rec.get("decision") != "pass" or rec.get("issue_no") != front["issue_no"]:
        raise SystemExit("priority review mismatch")
    return rec


def reserve(slug: str, channel: str, text: str) -> None:
    """Create once, immediately before a write. Ambiguous writes require reconciliation."""
    from . import receipts
    rec = metadata(slug, channel)
    if not rec:
        return
    field = "draft_sha256" if channel == "website" else "linkedin_sha256"
    if adopt.sha(text) != rec[field]:
        raise SystemExit("priority text differs from the reviewed version")
    if channel != "website" and (receipts.latest("website", slug) or {}).get("status") != "verified":
        raise SystemExit("priority post waits for a verified page")
    key = f"ops/press-{rec['issue_no']}-{channel}.json"
    data = json.dumps({"slug": slug, "sha256": rec[field], "host": duty.this_host()})
    if not drafts_store.put_file(key, data, None):
        raise SystemExit("private publication reservation unavailable or already taken; reconcile before retry")


def scan(cfg: dict, say) -> int:
    from . import handoff
    count = 0
    for folder in handoff.folders(cfg):
        for path in sorted([*folder.glob("Watchfloor-AP*.zip"), *folder.glob("*.adoption.md")]):
            try:
                result = process(path)
            except (SystemExit, Exception) as exc:
                result = "held: private claim unavailable or superseded" if type(exc) is RuntimeError else (
                    "held: " + type(exc).__name__)
            if result not in ("busy", "held", "staged"):
                say("Priority Press " + result)
            count += 1
    return count


def enabled() -> bool:
    return (desk.root() / "resume-approved").is_file()


def marker(channel: str, slug: str, did: str, text: str) -> Path:
    # Telegram supplies the identifier. Persist only a digest bound to the local draft.
    digest = adopt.sha(json.dumps([channel, slug, did, text]))
    return desk.root() / "approved" / digest


def remember(channel: str, slug: str, did: str, text: str) -> None:
    """Only called by the authenticated owner-command path, never from an inbox."""
    if not enabled() or not metadata(slug, channel):
        return
    approval = marker(channel, slug, did, text)
    approval.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    approval.touch(mode=0o600)


def resume(cfg: dict, say) -> None:
    """Reconstruct approval hashes from local pending drafts. Never replay an uncertain write."""
    from . import ai_notes as notes, linkedin, receipts
    if not enabled():
        return
    for channel, folder, pattern in (("website", notes.DRAFTS, "*-press-*.md"),
                                     ("linkedin_personal", linkedin.STORE, "*.json")):
        for f in folder.glob(pattern):
            try:
                if channel == "website":
                    slug, text = f.stem, f.read_text()
                else:
                    post = json.loads(f.read_text())
                    if post.get("status") != "draft" or post.get("source", {}).get("kind") != "press":
                        continue
                    slug, text = receipts.key_of(post["source"]["link"]), post["text"]
                approval = marker(channel, slug, f.stem, text)
                if not approval.is_file():
                    continue
                rec = metadata(slug, channel)
                if not rec or drafts_store.get_file(f"ops/press-{rec['issue_no']}-{channel}.json"):
                    continue
                if channel == "website":
                    url = notes.publish(slug)
                    linkedin.watch_live(url)
                    say(f"Pushed approved page: {url}")
                elif post["source"]["link"] == rec["canonical_url"]:
                    linkedin.publish(cfg, f.stem, yes=True)
                    say(f"Posted approved companion: {f.stem}")
            except (Exception, SystemExit) as exc:
                say(f"Approved Press retry held ({type(exc).__name__}).")


if __name__ == "__main__":
    from .config import load_config
    print("Priority files inspected:", scan(load_config(), print))
