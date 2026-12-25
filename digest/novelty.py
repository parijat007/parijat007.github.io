"""Ranking without a CVE (Sentinel plan item 4).

The pre-rank (collectors.prerank) scores KEV, EPSS, CVSS and PoC data, so a report with no CVE (a worm in npm, a
poisoned MCP server, stolen CI tokens) scored only its source tier and could miss the model's input. This adds a
relevance score for those kinds of attack, skips topics a recent brief or Expert Zone note already covered, and
reserves one threat slot for the best remaining item. Fixed rules on the item's own words, never a model.

Shadow items (data/shadow.json) are scored the same way for the weekly missed-topics check, but never reach the
brief until their source moves to live.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import yaml

TOPICS = {
    "ai_agent": r"\b(?:ai|coding|llm)[- ]agents?\b|\bagentic\b|\bprompt injection\b",
    "mcp": r"\bmcp\b|\bmodel context protocol\b",
    "worm": r"\bworm(?:s|able)?\b|\bself-(?:propagat|replicat|spread)\w*|\bshai-hulud\b",
    "npm_pypi": r"\bnpm\b|\bpypi\b|\bmalicious packages?\b|\btyposquat\w*",
    "github_actions": r"\bgithub actions?\b|\bpull_request_target\b|\bci/cd\b",
    "token_theft": r"\btoken theft\b|\bstolen (?:tokens?|credentials|secrets)\b|"
                   r"\bsteal(?:s|ing)? (?:\w+ )?(?:tokens?|credentials|secrets)\b|\binfostealers?\b",
}
_TOPIC_RE = {k: re.compile(v, re.IGNORECASE) for k, v in TOPICS.items()}
PER_TOPIC = 15          # one topic lifts a press item (5) above a research item with no signal (15)
NO_CVE = 10             # a CVE item already scores on KEV, EPSS and CVSS
MAX_SCORE = 55
SLOT_MIN = 25           # the reserved slot needs a strong item: no CVE plus one topic, or two topics
SLOT_TIERS = ("authority", "vendor", "research")   # press only with two topics: a passing mention is not a story
WORD = re.compile(r"[a-z0-9][a-z0-9-]{3,}")
# Words too common in security headlines to tell two stories apart.
GENERIC = set("""that this with from were have been their which about into over after more what when your will
than they them also only says said used uses using attack attacks attacker attackers malware security
vulnerability vulnerabilities flaw flaws exploit exploited exploits update updates patch patched patches critical
high issue issues campaign hackers hacker threat threats data code remote execution users user""".split())


NAME = re.compile(r"\bCVE-\d{4}-\d{4,}\b|\b[A-Za-z][A-Za-z0-9-]{4,}\b")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
# Platforms named in many unrelated stories: never enough on their own.
PLATFORMS = set("github gitlab openai chatgpt javascript typescript powershell linkedin youtube wordpress "
                "microsoft devops macos iphone ipados".split())


def _names(text: str) -> set[str]:
    """Distinctive names that alone identify a story: CVE IDs, mixed-case names with two or more capitals
    (NemesIIS, HealthOmics) and all-caps words of five letters or more (ARTEX). Topic words (Shai-Hulud, MCP) are
    left out: a new wave of a known family is a new story."""
    out = set()
    for w in NAME.findall(text or ""):
        caps = sum(c.isupper() for c in w)
        if not (CVE.fullmatch(w) or caps >= 2):
            continue
        if w.lower() in GENERIC | PLATFORMS or any(rx.search(w) for rx in _TOPIC_RE.values()):
            continue
        out.add(w.lower())
    return out


def topics(it: dict) -> list[str]:
    text = f"{it.get('title') or ''} {it.get('text') or ''}"
    return [k for k, rx in _TOPIC_RE.items() if rx.search(text)]


def _words(text: str) -> set[str]:
    return {w for w in WORD.findall(text.lower()) if w not in GENERIC}


def covered(root: Path, today: datetime, days: int, seen: dict | None = None) -> dict:
    """What recent briefs and Expert Zone notes already covered: URLs and headline word sets."""
    cut = (today - timedelta(days=days)).date().isoformat()
    urls = {k for k, v in (seen or {}).items() if k.startswith("http") and v >= cut}
    heads: list[set[str]] = []
    names: set[str] = set()
    for f in sorted((root / "data" / "briefs").glob("*.json")):
        if f.stem < cut:
            continue
        try:
            d = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        for e in d.get("items") or []:
            urls |= {u for u in [e.get("primary_source"), *(e.get("corroborating_sources") or [])] if u}
            heads.append(_words(f"{e.get('headline') or ''} {' '.join(e.get('identifiers') or [])}"))
            names |= {c.lower() for c in e.get("identifiers") or [] if CVE.fullmatch(c)}
    for f in sorted((root / "data" / "notes").glob("*.md")):
        if f.name[:10] < cut:    # notes are named YYYY-MM-DD-kind-slug.md
            continue
        heads.append(_words(f.stem[11:].replace("-", " ")))
        try:                     # the note's own title, names and sources (25 Dec: NemesIIS listed as missed)
            fm = yaml.safe_load(f.read_text().split("---", 2)[1]) or {}
        except (OSError, IndexError, yaml.YAMLError):
            continue
        heads.append(_words(str(fm.get("title") or "")))
        names |= _names(str(fm.get("title") or "")) | {c.lower() for c in CVE.findall(str(fm.get("summary") or ""))}
        urls |= {s["url"] for s in fm.get("sources") or [] if isinstance(s, dict) and s.get("url")}
    return {"urls": urls, "heads": [h for h in heads if h], "names": names}


def is_covered(it: dict, cov: dict) -> bool:
    if it.get("url") in cov["urls"]:
        return True
    if _names(it.get("title") or "") & cov.get("names", set()):
        return True
    w = _words(it.get("title") or "")
    return any(len(w & h) >= 2 and len(w & h) >= 0.4 * min(len(w), len(h)) for h in cov["heads"] if w)


def score(it: dict, cov: dict) -> dict:
    """{"score", "topics", "covered"}. A covered topic scores 0: the brief already told the reader."""
    t = topics(it)
    if not t:
        return {"score": 0, "topics": [], "covered": False}
    if is_covered(it, cov):
        return {"score": 0, "topics": t, "covered": True}
    s = PER_TOPIC * len(t) + (0 if it.get("cves") else NO_CVE)
    return {"score": min(s, MAX_SCORE), "topics": t, "covered": False}


def slot_worthy(it: dict) -> bool:
    """Only a strong item takes the reserved slot; on a day with none, no slot is reserved (quiet days stay quiet)."""
    n = it.get("_novelty") or {}
    if it.get("kev") or n.get("covered") or n.get("score", 0) < SLOT_MIN:
        return False
    return it.get("source_tier") in SLOT_TIERS or len(n.get("topics") or []) >= 2


def rank(items: list[dict], base, cov: dict, cap: int, slot_by: int) -> list[dict]:
    """Sort by base pre-rank plus the novelty score, cut to `cap`, and reserve one slot: the best novel item sits
    within the first `slot_by` places (what the smallest model input sees) and is marked reserved_slot."""
    for it in items:
        it["_novelty"] = score(it, cov)
    items = sorted(items, key=lambda it: base(it) + it["_novelty"]["score"], reverse=True)[:cap]
    best = max((it for it in items if slot_worthy(it)),
               key=lambda it: base(it) + it["_novelty"]["score"], default=None)
    if best is not None:
        best["reserved_slot"] = True
        i = items.index(best)
        if i >= slot_by:
            items.insert(slot_by - 1, items.pop(i))
    return items


def slot_report(items: list[dict], digest: dict) -> dict | None:
    """For the brief's meta: which item held the reserved slot and whether the brief kept it."""
    r = next((it for it in items if it.get("reserved_slot")), None)
    if r is None:
        return None
    used = {u for e in digest.get("items") or [] for u in [e.get("primary_source"), *(e.get("corroborating_sources") or [])]}
    return {"url": r["url"], "topics": (r.get("_novelty") or {}).get("topics", []), "kept": r["url"] in used}
