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
    (re.compile(rf"{V}\s+and\s+later,?\s*(?:but\s+)?(?:before|prior to|below|earlier than)\s+{V}", re.I),
     "lo_hi_excl"),
    (re.compile(rf">=\s*{V}\s*(?:,|and)\s*<\s*{V}", re.I), "lo_hi_excl"),
    (re.compile(rf"{V}\s+(?:through|to)\s+{V}", re.I), "lo_hi_incl"),
    (re.compile(rf"(?:before|prior to|earlier than|below|<)\s*{V}", re.I), "hi_excl"),
]
FIXED = re.compile(rf"(?:fixed|patched|resolved|addressed) in (?:version )?{V}", re.I)
CLAIMS = [
    (re.compile(rf"(?:anything|versions?|releases?)\s+(?:above|after|newer than|later than|greater than)\s+{V}", re.I),
     "above"),
    # an affected scope that stops at X ("0.0.9 and earlier") calls everything above X safe (7 Dec calibration)
    (re.compile(rf"{V}\s+(?:and|or)\s+(?:earlier|below|lower|older|prior)", re.I), "above"),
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


PKG = re.compile(r"\b[a-z0-9]+(?:[-.][a-z0-9]+){2,}\b")
GENERIC = {"aws", "awslabs", "mcp", "server", "oss", "lib", "sdk", "plugin", "cli", "com", "www", "org", "io"}


def _names(sentence: str) -> set[str]:
    """Product names, lower-cased: capitalised words, plus the parts of package IDs written in lower case
    ("awslabs.aws-healthomics-mcp-server" gives "healthomics"), so a claim and a source match either way."""
    out = {n.lower() for n in NAME.findall(sentence) if n not in SKIP}
    for p in PKG.findall(sentence):
        out |= {w for w in re.split(r"[-.]", p) if len(w) > 2 and not w.isdigit() and w not in GENERIC}
    return out


def ranges(source_text: str, context: set[str] | None = None) -> list[dict]:
    """Affected intervals in the sources: lo (inclusive, may be None), hi, hi_inclusive, and the sentence's names
    (or, for a sentence that names no product, `context`: the names of the item it comes from)."""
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
                out.append({"lo": lo, "hi": hi, "hi_inclusive": inc, "names": _names(s) or set(context or ()),
                            "text": s.strip()[:200]})
    return out


def claims(draft_text: str) -> list[dict]:
    """Version claims; a sentence that names no product takes the names of the sentence before it."""
    out, prev = [], set()
    for s in _sentences(draft_text):
        names = _names(s) or prev
        for rx, kind in CLAIMS:
            for m in rx.finditer(s):
                out.append({"v": m[1], "kind": kind, "names": names, "text": s.strip()[:200]})
        prev = _names(s) or prev
    return out


def _inside(v: tuple, r: dict) -> bool:
    lo = ver(r["lo"]) if r["lo"] else (0, 0, 0, 0)
    hi = ver(r["hi"])
    return lo <= v and (v <= hi if r["hi_inclusive"] else v < hi)


def version_problems(draft_text: str, source_text: str | list[str]) -> list[str]:
    """Remedies in the draft that call affected versions safe. `source_text` may be one text, or one text per
    evidence item (then each item's names give context to its unnamed range sentences)."""
    texts = [source_text] if isinstance(source_text, str) else source_text
    rs, out = [r for t in texts for r in ranges(t, _names(t))], []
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


# ---- attribution (7 Dec calibration): a statement put in a named source's mouth must be in that source -----------
ATTRIB_VERB = (r"(?:advises?|advised|recommends?|recommended|urges?|urged|requires?|required|warns?|warned|confirms?|"
               r"confirmed|says|said|states?|stated|reports?|reported|lists?|listed|excludes?|excluded|rates?|rated|"
               r"identif(?:y|ies|ied)|disclos(?:es|ed)|fix(?:es|ed))")
STOP = set("""that this with from were have been their there which would could should about into over under than then
them they these those such also only more most other some when where what while your will does each very much many
after before being both because between during against within without among across says said every""".split())
GENERIC_SOURCE = {"security", "bulletins", "bulletin", "advisories", "advisory", "alerts", "news", "blog", "msrc"}
ATTRIB_FLOOR = 0.5      # calibration: true attributions shared 0.67-1.0 of their words, false ones 0.0-0.33


def _words(t: str) -> set[str]:
    return {w for w in re.findall(r"[a-z][a-z0-9-]{3,}", t.lower()) if w not in STOP}


def attribution_problems(text: str, items: list[dict]) -> list[str]:
    """Sentences that say a named source advises, states, confirms (...) something, where under half of the
    sentence's content words appear in that source's evidence: a likely false attribution."""
    by: dict[str, list[str]] = {}
    for it in items:
        for n in re.findall(r"\b[A-Z][A-Za-z]+\b", str(it.get("source_name") or it.get("source") or "")):
            if n.lower() not in GENERIC_SOURCE:
                by.setdefault(n, []).append(f"{it.get('title', '')} {it.get('text', '')}")
    out = []
    for s in _sentences(text):
        for n, texts in by.items():
            m = re.search(rf"\b{re.escape(n)}(?:'s)?\b(?:\s+\S+){{0,4}}?\s+{ATTRIB_VERB}\b(.*)", s)
            if not m:
                continue
            claim = _words(m.group(1)) - {n.lower()}
            if len(claim) < 2:
                continue
            share = len(claim & _words(" ".join(texts))) / len(claim)
            if share < ATTRIB_FLOOR:
                out.append(f"attribution: \"{s.strip()[:140]}\" is not supported by {n}'s evidence "
                           f"({int(share * 100)}% of its key words are there)")
    return sorted(set(out))
