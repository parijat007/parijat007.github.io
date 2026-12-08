"""Featured in: independent media coverage and interviews (data/featured.yaml).

Separate from Press. An entry carries the publisher's headline, date, publisher, author and URL, plus a short
summary in our own words. Publication is opt-in per entry (status: published); held entries are never rendered
on the public site. The checks keep employer names, professional titles and authorship claims out.
"""
from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from urllib.parse import urlparse

import yaml

STATUSES = {"held", "published"}
KINDS = {"feature": "Feature", "interview": "Interview", "quote": "Quoted"}
FIELDS = ("id", "status", "kind", "headline", "publisher", "author", "date", "url", "summary")
TITLE_WORDS = re.compile(r"\b(head of|chief|ciso|cto|cio|director|vice president|vp|svp|evp|lead|principal|"
                         r"manager|architect at|officer)\b", re.I)
SUMMARY_MAX_WORDS = 40
BANNED = re.compile(r"\b(landscape|delve|elevate|paradigm|testament|substrate|furthermore|moreover|in conclusion)\b", re.I)


def problems(entries: list, never_name: list[str], owner: str) -> list[str]:
    """Every rule an entry breaks; an empty list means the file may be built."""
    out, seen = [], set()
    for i, e in enumerate(entries or []):
        tag = e.get("id") or f"entry {i + 1}"
        missing = [f for f in FIELDS if not e.get(f)]
        if missing:
            out.append(f"{tag}: missing {', '.join(missing)}")
            continue
        if e["id"] in seen:
            out.append(f"{tag}: duplicate id")
        seen.add(e["id"])
        if e["status"] not in STATUSES:
            out.append(f"{tag}: status must be one of {sorted(STATUSES)}")
        if e["kind"] not in KINDS:
            out.append(f"{tag}: kind must be one of {sorted(KINDS)}")
        if not isinstance(e["date"], dt.date):
            out.append(f"{tag}: date must be YYYY-MM-DD")
        u = urlparse(str(e["url"]))
        if u.scheme != "https" or not u.netloc:
            out.append(f"{tag}: url must be https")
        if owner and owner.lower() in str(e["author"]).lower():
            out.append(f"{tag}: the author is the publisher's byline, never {owner} (this section is coverage, not his writing)")
        text = " ".join(str(e[f]) for f in ("headline", "publisher", "author", "summary"))
        for n in never_name or []:
            if n.lower() in text.lower():
                out.append(f"{tag}: names an employer ({n})")
        if TITLE_WORDS.search(str(e["summary"])):
            out.append(f"{tag}: the summary states a professional title")
        if len(str(e["summary"]).split()) > SUMMARY_MAX_WORDS:
            out.append(f"{tag}: the summary is over {SUMMARY_MAX_WORDS} words (a pointer, never the article)")
        if '"' in str(e["summary"]) or "“" in str(e["summary"]):
            out.append(f"{tag}: the summary quotes the article")
        if re.search(r"\d", str(e["summary"])):
            out.append(f"{tag}: the summary carries figures (internal operational detail stays out)")
        if m := BANNED.search(str(e["summary"])):
            out.append(f"{tag}: banned word '{m.group(0)}'")
    return out


def load(path: Path, cfg: dict, owner: str, preview: bool = False) -> list[dict]:
    """Entries to render, newest first: published only, or held too (marked) in a preview build.
    Raises SystemExit naming every problem, so a bad entry stops the build rather than going live."""
    if not path.exists():
        return []
    entries = (yaml.safe_load(path.read_text()) or {}).get("entries") or []
    never = (cfg.get("linkedin") or {}).get("never_name") or []
    if bad := problems(entries, never, owner):
        raise SystemExit("data/featured.yaml: " + "; ".join(bad))
    show = [dict(e, kind_label=KINDS[e["kind"]], held=e["status"] == "held")
            for e in entries if e["status"] == "published" or preview]
    return sorted(show, key=lambda e: e["date"], reverse=True)
