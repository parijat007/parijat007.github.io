"""Evidence records and anchor selection for editorials (v5.0 PR 2a).

A column argues from one anchor source, supported by at most four related ones, instead of summarising a pile of
twelve items (the 5 Dec drafts read as news roundups for exactly that reason). Selection is deterministic code, so it
is testable and costs no tokens:

- the anchor is the strongest AI-security item: authority and vendor sources first, then CVE and KEV facts, then
  recency;
- supporting items share something concrete with the anchor (a CVE, a product or a vendor name), best overlap first;
  if too few do, the next strongest items fill in (AI security first), so the argument still has context.

Each record gets a stable ID (E1 is the anchor) that the outline, the draft and the reviews refer to.
"""
from __future__ import annotations

import re
from datetime import date

from . import ai_notes as A

TIER = {"authority": 4, "vendor": 3, "research": 2, "press": 1}
CAP = re.compile(r"\b[A-Z][A-Za-z0-9]+(?:[- ][A-Z][A-Za-z0-9]+)*\b")
COMMON = {"The", "A", "An", "This", "That", "In", "On", "For", "And", "But", "With", "AI", "CVE", "CISA", "KEV",
          "LLM", "MCP", "It", "We", "They", "As", "At", "By", "Of", "To", "New", "How", "Why", "What", "When"}
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def _text(it: dict) -> str:
    return f"{it.get('title', '')} {it.get('text', '')}"


def names(it: dict) -> set[str]:
    """Product, vendor and project names in an item's title and opening text (capitalised terms)."""
    return {n for n in CAP.findall(f"{it.get('title', '')} {str(it.get('text', ''))[:600]}") if n not in COMMON}


def cves(it: dict) -> set[str]:
    return {c.upper() for c in CVE.findall(_text(it))} | {str(c).upper() for c in it.get("cves") or []}


def strength(it: dict, today: date | None = None) -> float:
    s = TIER.get(it.get("source_tier"), 0) * 2.0
    s += 3 if A.AI.search(_text(it)) else 0
    f = it.get("facts") or {}
    s += 1.5 if f.get("kev") or it.get("kev") else 0
    s += 1 if cves(it) else 0
    if today and (p := str(it.get("published") or "")[:10]):
        try:
            s -= min(7, (today - date.fromisoformat(p)).days) * 0.2
        except ValueError:
            pass
    return s


def overlap(a: dict, b: dict) -> float:
    shared_cves = len(cves(a) & cves(b))
    na, nb = names(a), names(b)
    jac = len(na & nb) / len(na | nb) if na | nb else 0.0
    return shared_cves * 3 + jac * 5


def select(items: list[dict], today: date | None = None, support: int = 4) -> list[dict]:
    """[anchor, up to `support` supporting items], each with an evidence ID and its selection reason."""
    pool = [it for it in items if it.get("url")]
    if not pool:
        return []
    ranked = sorted(pool, key=lambda it: strength(it, today), reverse=True)
    anchor = ranked[0]
    rest = [it for it in ranked[1:] if it["url"] != anchor["url"]]
    related = sorted((it for it in rest if overlap(anchor, it) > 0), key=lambda it: overlap(anchor, it), reverse=True)
    chosen = related[:support]
    if len(chosen) < support:                    # context: the next strongest items, AI security first
        more = sorted((it for it in rest if it not in chosen), key=lambda it: not A.AI.search(_text(it)))
        chosen += more[: support - len(chosen)]
    out = [anchor | {"id": "E1", "role": "anchor"}]
    for i, it in enumerate(chosen, 2):
        out.append(it | {"id": f"E{i}", "role": "supporting" if it in related else "context"})
    return out
