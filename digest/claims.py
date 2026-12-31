"""Claim-level evidence in briefs (Sentinel plan item 23, after item 22).

The writer copies each summary sentence into "evidence" with an exact quote from a source it cites. Code keeps a
sentence only when its quote is found, word for word, in the collected text of that item's cited sources; any
other sentence is dropped, and an item with no sentence left is held out of the brief. The quotes stay in the
brief's record (each item's "evidence"), and every drop or hold goes into the brief's meta ("evidence").

A writer that returns no evidence for any item has not followed the prompt: call_llm treats that like bad JSON
and moves to its next try or provider, so a model that ignores the rule cannot empty the brief.
"""
from __future__ import annotations

import re

MIN_QUOTE_WORDS = 4      # "CVE-2026-1234" or "Ivanti" alone is not evidence for a sentence
SENT = re.compile(r"(?<=[.!?])(?<![ei]\.[ge]\.)(?<!\bvs\.)\s+(?=[A-Z0-9\"(])")   # not after e.g., i.e., vs.; "v1.2" never splits
FOLD = str.maketrans({"\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
                      "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u00a0": " "})


def norm(t) -> str:
    return " ".join(str(t or "").translate(FOLD).split()).lower().strip(" .\"'")


def sentences(text: str) -> list[str]:
    return [s for s in SENT.split(str(text or "").strip()) if s.strip()]


def require(parsed: dict) -> None:
    """Raise when a non-empty brief carries no evidence at all (the writer ignored the rule)."""
    items = parsed.get("items") or []
    if items and not any(isinstance(e, dict) and isinstance(e.get("evidence"), list) and e["evidence"] for e in items):
        raise ValueError("no evidence quotes in any item")


def _cited(e: dict, by_url: dict) -> list[tuple[str, str]]:
    """(url, normalized text) for each collected item the entry cites."""
    out = []
    for u in [e.get("primary_source"), *(e.get("corroborating_sources") or [])]:
        for it in by_url.get(u, []):
            out.append((u, norm(f"{it.get('title', '')} {it.get('text', '')} {it.get('required_action', '')}")))
    return out


def apply(digest: dict, items: list[dict]) -> dict:
    """Keep each summary sentence whose quote is in its cited sources; drop the rest; hold empty items.
    Returns {"checked", "dropped", "held"} for the brief's meta; surviving items are ranked 1..n again."""
    by_url: dict[str, list[dict]] = {}
    for it in items:
        for u in [it["url"], *it.get("refs", [])]:
            by_url.setdefault(u, []).append(it)
    dropped, held, keep = [], [], []
    for e in digest.get("items", []):
        head = str(e.get("headline", ""))[:90]
        srcs = _cited(e, by_url)
        quotes = {}                                   # normalized claim -> (quote, url) of the first good quote
        bad = set()                                   # claims whose quote was not found
        for ev in e.get("evidence") or []:
            if not isinstance(ev, dict):
                continue
            c, q = norm(ev.get("claim")), norm(ev.get("quote"))
            url = next((u for u, t in srcs if len(q.split()) >= MIN_QUOTE_WORDS and q in t), None)
            if url and c not in quotes:
                quotes[c] = (str(ev.get("quote")).strip(), url)
            elif not url:
                bad.add(c)
        kept, record = [], []
        for s in sentences(e.get("summary", "")):
            hit = quotes.get(norm(s))
            if hit:
                kept.append(s)
                record.append({"claim": s, "quote": hit[0], "source": hit[1]})
            else:
                why = "quote not in its sources" if norm(s) in bad else "no quote"
                dropped.append({"rank": e.get("rank"), "headline": head, "claim": s, "why": why})
        if not kept:
            held.append({"rank": e.get("rank"), "headline": head, "reason": "no summary sentence has a quote from its sources"})
            continue
        e["summary"], e["evidence"] = " ".join(kept), record
        keep.append(e)
    n = len(digest.get("items", []))
    for i, e in enumerate(keep, 1):
        e["rank"] = i
    digest["items"] = keep
    return {"checked": n, "dropped": dropped, "held": held}


def prune(digest: dict) -> None:
    """After the second-model check removes sentences, keep only the quotes for sentences still in the summary."""
    for e in digest.get("items", []):
        s = {norm(x) for x in sentences(e.get("summary", ""))}
        if isinstance(e.get("evidence"), list):
            e["evidence"] = [r for r in e["evidence"] if norm(r.get("claim")) in s]
