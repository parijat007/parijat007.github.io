"""Completed model answers, kept so that a failure after a good answer never wastes it (7 Dec preflight standard).

An answer is stored only after its caller has validated it (a review that passed the usable check, an executive
review that parsed), keyed by everything that determines it: the role, the provider and the exact model list it
was pinned to, the SHA-256 of the system prompt (so of every skill version) and of the full request. A later run
with byte-identical inputs reuses it instead of calling the provider again; any change to the draft, the evidence,
the instructions, the reviewer or its models gives a new key and a new call. Answers older than
llm.reuse_days (default 7) are not reused. Stored privately in ~/.watchfloor/responses/, never logged.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .llm import _state_dir


def _dir() -> Path:
    return _state_dir() / "responses"


def key(role: str, provider: str, models: list[str] | None, system: str, user: str) -> str:
    h = hashlib.sha256()
    for part in (role, provider, json.dumps(models or []), hashlib.sha256(system.encode()).hexdigest(),
                 hashlib.sha256(user.encode()).hexdigest()):
        h.update(part.encode() + b"\0")
    return h.hexdigest()


def get(k: str, max_age_days: float = 7) -> dict | None:
    f = _dir() / f"{k}.json"
    try:
        rec = json.loads(f.read_text())
    except (OSError, ValueError):
        return None
    if datetime.now(timezone.utc) - datetime.fromisoformat(rec["at"]) > timedelta(days=max_age_days):
        return None
    return rec


def put(k: str, text: str, **meta) -> dict:
    rec = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "text": text} | meta
    d = _dir()
    d.mkdir(parents=True, exist_ok=True)
    tmp = d / f".{k}.tmp"
    tmp.write_text(json.dumps(rec, ensure_ascii=False))
    tmp.replace(d / f"{k}.json")                  # atomic: a crash never leaves half an answer
    return rec
