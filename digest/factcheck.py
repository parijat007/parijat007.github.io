"""Typed fact checks the token guard cannot see (v5.0 PR 2a; extended in PR 5).

The token guard only asks whether a version string appears in the sources. The HealthOmics note (3 Dec) passed it and
was still wrong: it told readers that "anything above 0.0.9" was fixed, while the source said versions from 0.0.9 up
to, but not including, 0.1.10 are affected. This module compares version claims as intervals.

Sources: affected ranges ("A up to, but not including, B", "A through B", "A to B", "before B", ">= A, < B") and fixed
versions ("fixed in B"). Draft: remedies ("upgrade to X", "X or later", "anything above X", "fixed in X"). A remedy is
wrong when the versions it calls safe overlap an affected range of the same product. Products are matched by a shared
capitalised name in the two sentences, so Langflow's range is never applied to HealthOmics.
"""
from __future__ import annotations

import re

V = r"v?(\d+(?:\.\d+){1,3})"
RANGES = [
    (re.compile(rf"{V}\s*(?:\(inclusive\)\s*)?up to,?\s*but not including,?\s*{V}", re.I), "lo_hi_excl"),
    (re.compile(rf">=\s*{V}\s*(?:,|and)\s*<\s*{V}", re.I), "lo_hi_excl"),
    (re.compile(rf"{V}\s+(?:through|to)\s+{V}", re.I), "lo_hi_incl"),
    (re.compile(rf"(?:before|prior to|earlier than|below|<)\s*{V}", re.I), "hi_excl"),
]
FIXED = re.compile(rf"(?:fixed|patched|resolved|addressed) in (?:version )?{V}", re.I)
CLAIMS = [
    (re.compile(rf"(?:anything|versions?|releases?)\s+(?:above|after|newer than|later than|greater than)\s+{V}", re.I),
     "above"),
    (re.compile(rf"(?:upgrade|update|move|patch)\s+(?:\w+\s+){{0,6}}?to\s+(?:version\s+)?{V}", re.I), "at_least"),
    (re.compile(rf"{V}\s+or\s+(?:later|newer|above)", re.I), "at_least"),
    (re.compile(rf"(?:fixed|patched|resolved) in (?:version )?{V}", re.I), "at_least"),
]
NAME = re.compile(r"\b[A-Z][A-Za-z0-9]{2,}(?:[A-Z][a-z0-9]+)*\b")
SKIP = {"The", "This", "That", "These", "Versions", "Version", "Upgrade", "Update", "Patch", "Anything", "Affected",
        "Fixed", "CVE", "AWS", "Amazon", "IBM", "Python", "OSS", "Server", "Until", "Then", "Also", "When", "And"}


def ver(s: str) -> tuple[int, ...]:
    t = tuple(int(x) for x in s.split("."))
    return t + (0,) * (4 - len(t))


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.;!?])\s+|\n+", text) if s.strip()]


def _names(sentence: str) -> set[str]:
    return {n for n in NAME.findall(sentence) if n not in SKIP}


def ranges(source_text: str) -> list[dict]:
    """Affected intervals in the sources: lo (inclusive, may be None), hi, hi_inclusive, and the sentence's names."""
    out = []
    for s in _sentences(source_text):
        for rx, kind in RANGES:
            for m in rx.finditer(s):
                if kind == "hi_excl":
                    lo, hi, inc = None, m[1], False
                else:
                    lo, hi, inc = m[1], m[2], kind == "lo_hi_incl"
                if lo and ver(lo) > ver(hi):
                    continue
                out.append({"lo": lo, "hi": hi, "hi_inclusive": inc, "names": _names(s), "text": s.strip()[:200]})
    return out


def claims(draft_text: str) -> list[dict]:
    out = []
    for s in _sentences(draft_text):
        for rx, kind in CLAIMS:
            for m in rx.finditer(s):
                out.append({"v": m[1], "kind": kind, "names": _names(s), "text": s.strip()[:200]})
    return out


def _inside(v: tuple, r: dict) -> bool:
    lo = ver(r["lo"]) if r["lo"] else (0, 0, 0, 0)
    hi = ver(r["hi"])
    return lo <= v and (v <= hi if r["hi_inclusive"] else v < hi)


def version_problems(draft_text: str, source_text: str) -> list[str]:
    """Remedies in the draft that call affected versions safe."""
    rs, out = ranges(source_text), []
    for c in claims(draft_text):
        for r in rs:
            if not (c["names"] & r["names"]):
                continue                          # a different product (or no product named): do not compare
            v = ver(c["v"])
            hi = ver(r["hi"])
            if c["kind"] == "above":              # (v, inf) safe: wrong if anything just above v is still affected
                lo = ver(r["lo"]) if r["lo"] else (0, 0, 0, 0)
                bad = lo <= v < hi or (r["hi_inclusive"] and lo <= v <= hi and v != hi)
            else:                                 # [v, inf) safe: wrong if v itself is affected
                bad = _inside(v, r)
            if bad:
                rng = f"{r['lo'] or 'any version'} {'through' if r['hi_inclusive'] else 'up to, but not including,'} {r['hi']}"
                out.append(f"version claim \"{c['text'][:120]}\" calls affected versions safe: the source says "
                           f"{rng} is affected")
                break
    return sorted(set(out))
