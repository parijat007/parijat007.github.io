"""Private editorial memory (v5.0 PR 2b): what the owner approved, rejected and corrected, kept across sessions,
models and machines, and retrieved before drafting and review.

Records live in the private drafts store (memory/records.jsonl, compare-and-swap writes) with a local copy in
~/.watchfloor/memory/records.jsonl, so the Mac and the cloud see the same memory and a store outage never loses a
write. Nothing here is in the public repository.

Rules (owner-approved, 5-6 Dec 2026):
- Approvals and rejections are captured automatically (publish, drop, import outcomes). Rejections and revision
  requests start topic-scoped with status "proposed".
- Only approved records are ever retrieved. The owner approves a proposed record with `memory approve ID`.
- Promotion to a permanent instruction is a pull request that edits a versioned skill (`memory promote ID` prints
  the proposed charter line); retrieved memory never acts as an instruction and never overrides a skill.
- A correction lesson may carry a deterministic check (a regex and a message) that imports must pass.

    python -m digest.memory list [--all]
    python -m digest.memory add TYPE "text" [--tags a,b] [--channel press] [--check REGEX]
    python -m digest.memory approve ID | retire ID | promote ID
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import drafts_store

log = logging.getLogger("digest.memory")
STORE_PATH = "memory/records.jsonl"
TYPES = ("approved_article", "approved_linkedin", "viewpoint", "preference", "rejection", "revision",
         "correction_lesson")
SCOPES = ("topic", "channel", "permanent")
EXAMPLE_TYPES = ("approved_article", "approved_linkedin")
GUIDANCE_TYPES = ("viewpoint", "preference", "correction_lesson", "rejection", "revision")


def _local() -> Path:
    from .llm import _state_dir  # noqa: PLC0415
    d = _state_dir() / "memory"
    d.mkdir(parents=True, exist_ok=True)
    return d / "records.jsonl"


def _parse(text: str) -> dict[str, dict]:
    out = {}
    for line in text.splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if isinstance(r, dict) and r.get("id"):
            prev = out.get(r["id"])
            if not prev or r.get("rev", 0) >= prev.get("rev", 0):   # later revision of the same record wins
                out[r["id"]] = r
    return out


def _dump(recs: dict[str, dict]) -> str:
    return "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n"
                   for r in sorted(recs.values(), key=lambda r: (r.get("created", ""), r["id"])))


def load(remote: bool = True) -> dict[str, dict]:
    """All records: the store's copy merged with the local one (a record's highest revision wins)."""
    f = _local()
    recs = _parse(f.read_text()) if f.exists() else {}
    if remote and (got := drafts_store.get_file(STORE_PATH)):
        for k, r in _parse(got[0]).items():
            if k not in recs or r.get("rev", 0) > recs[k].get("rev", 0):
                recs[k] = r
        f.write_text(_dump(recs))
    return recs


def _save(change: dict) -> dict:
    """Write one record locally, then merge it into the store with compare-and-swap (three tries)."""
    f = _local()
    recs = _parse(f.read_text()) if f.exists() else {}
    recs[change["id"]] = change
    f.write_text(_dump(recs))
    for _ in range(3):
        got = drafts_store.get_file(STORE_PATH)
        remote = _parse(got[0]) if got else {}
        for k, r in remote.items():
            if k not in recs or r.get("rev", 0) > recs[k].get("rev", 0):
                recs[k] = r
        recs[change["id"]] = max(change, recs.get(change["id"], change), key=lambda r: r.get("rev", 0))
        ok = drafts_store.put_file(STORE_PATH, _dump(recs), got[1] if got else None)
        if ok:
            break
        if ok is None:
            log.warning("memory: private store unreachable; kept locally and merged on the next write")
            break
    f.write_text(_dump(recs))
    return change


def _rid(kind: str, text: str, source: str = "") -> str:
    return "m-" + hashlib.sha256(f"{kind}|{source}|{text}".encode()).hexdigest()[:10]


def add(kind: str, text: str, *, status: str = "proposed", scope: str = "topic", channel: str = "",
        tags: list[str] | None = None, source: dict | None = None, check: str | None = None,
        confirmed_by: str | None = None) -> dict:
    if kind not in TYPES:
        raise SystemExit(f"memory type must be one of {', '.join(TYPES)}")
    if scope not in SCOPES:
        raise SystemExit(f"scope must be one of {', '.join(SCOPES)}")
    text = " ".join(str(text).split())[:4000]
    if check:
        try:
            re.compile(check)
        except re.error as e:
            raise SystemExit(f"--check is not a valid regex: {e}") from None
    rid = _rid(kind, text, json.dumps(source or {}, sort_keys=True))
    rec = {"id": rid, "type": kind, "scope": scope, "status": status, "channel": channel, "text": text,
           "tags": sorted({t.strip().lower() for t in tags or [] if t.strip()}), "source": source or {},
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "rev": 1,
           "confirmed_by": confirmed_by, **({"check": check} if check else {})}
    existing = load(remote=False).get(rid)
    return existing or _save(rec)


def set_status(rid: str, status: str) -> dict:
    recs = load()
    if rid not in recs:
        raise SystemExit(f"no memory record {rid}")
    r = dict(recs[rid], status=status, rev=recs[rid].get("rev", 1) + 1,
             confirmed_by="owner" if status == "approved" else recs[rid].get("confirmed_by"))
    return _save(r)


# ---- capture hooks (called from publish, drop and the Press desk) -------------------------------------------
def on_published(slug: str, text: str) -> None:
    """The owner approved a site piece by publishing it: an approved example for its channel."""
    try:
        channel = "press" if "-press-" in slug else "expert"
        title = re.search(r"^title:\s*['\"]?(.+?)['\"]?\s*$", text, re.M)
        thesis = re.search(r"^thesis:\s*['\"]?(.+?)['\"]?\s*$", text, re.M)
        add("approved_article", f"{title[1] if title else slug} | thesis: {thesis[1] if thesis else ''}",
            status="approved", scope="channel", channel=channel, tags=[channel], confirmed_by="owner",
            source={"slug": slug, "sha256": hashlib.sha256(text.encode()).hexdigest()})
    except Exception:  # noqa: BLE001  memory is best effort: never block a publish
        log.warning("memory: could not record the approval")


def on_dropped(slug: str, reason: str = "") -> None:
    try:
        add("rejection", reason or f"draft {slug} was dropped without a reason",
            channel="press" if "-press-" in slug else "expert", source={"slug": slug})
    except Exception:  # noqa: BLE001
        log.warning("memory: could not record the rejection")


# ---- retrieval -----------------------------------------------------------------------------------------------
def _fts(query: str) -> str:
    words = [w for w in re.findall(r"[a-z0-9]+", query.lower()) if len(w) > 2][:30]
    return " OR ".join(f'"{w}"' for w in words) or '""'


def relevant(topic: str, channel: str = "press", examples: int = 2, guidance: int = 6,
             recs: dict[str, dict] | None = None) -> dict[str, list[dict]]:
    """Approved records relevant to a topic: at most `examples` approved pieces and `guidance` lessons, viewpoints
    and preferences. Permanent and channel-wide guidance always applies; topic records by full-text match
    (SQLite FTS5, rebuilt in memory each call: no service, nothing to maintain)."""
    recs = load() if recs is None else recs
    ok = [r for r in recs.values() if r.get("status") == "approved" and (not r.get("channel")
                                                                          or r["channel"] in (channel, "all"))]
    db = sqlite3.connect(":memory:")
    db.execute("CREATE VIRTUAL TABLE m USING fts5(id UNINDEXED, body)")
    db.executemany("INSERT INTO m VALUES (?, ?)", [(r["id"], f"{r['text']} {' '.join(r['tags'])}") for r in ok])
    try:
        ranked = [row[0] for row in db.execute("SELECT id FROM m WHERE m MATCH ? ORDER BY rank", (_fts(topic),))]
    except sqlite3.OperationalError:
        ranked = []
    by = {r["id"]: r for r in ok}
    always = [r for r in ok if r["type"] in GUIDANCE_TYPES and r.get("scope") in ("permanent", "channel")]
    hits = [by[i] for i in ranked]
    guide = always + [r for r in hits if r["type"] in GUIDANCE_TYPES and r not in always]
    return {"examples": [r for r in hits if r["type"] in EXAMPLE_TYPES][:examples],
            "guidance": guide[:guidance]}


def lesson_problems(text: str, recs: dict[str, dict] | None = None) -> list[str]:
    """Approved correction lessons with a deterministic check: a draft that repeats the mistake fails."""
    recs = load() if recs is None else recs
    out = []
    for r in recs.values():
        if r.get("type") == "correction_lesson" and r.get("status") == "approved" and r.get("check"):
            try:
                if re.search(r["check"], text, re.I):
                    out.append(f"repeats a recorded mistake ({r['id']}): {r['text'][:160]}")
            except re.error:
                continue
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m digest.memory")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--all", action="store_true", help="include proposed and retired records")
    ad = sub.add_parser("add")
    ad.add_argument("type", choices=TYPES)
    ad.add_argument("text")
    ad.add_argument("--tags", default="")
    ad.add_argument("--channel", default="press")
    ad.add_argument("--scope", default="topic", choices=SCOPES)
    ad.add_argument("--check", help="regex a draft must not match (correction lessons)")
    for c in ("approve", "retire", "promote"):
        sub.add_parser(c).add_argument("id")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        for r in sorted(load().values(), key=lambda r: r.get("created", "")):
            if a.all or r.get("status") == "approved":
                print(f"{r['id']}  {r['status']:9} {r['type']:18} {r.get('scope', ''):9} {r['text'][:90]}")
    elif a.cmd == "add":
        r = add(a.type, a.text, tags=a.tags.split(","), channel=a.channel, scope=a.scope, check=a.check)
        print(f"{r['id']} {r['status']}: approve it with python -m digest.memory approve {r['id']}")
    elif a.cmd in ("approve", "retire"):
        r = set_status(a.id, "approved" if a.cmd == "approve" else "retired")
        print(f"{r['id']} {r['status']}")
    else:
        r = load().get(a.id)
        if not r or r.get("status") != "approved":
            raise SystemExit("only an approved record can be promoted")
        print("Proposed addition to skills/editorial-voice/prompts/charter.md (bump editorial-voice's version in "
              "SKILL.md and skills/manifest.yaml; merge only on the owner's 'merge N'):\n")
        print(f"- {r['text']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
