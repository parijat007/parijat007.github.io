"""Advisory readability findings (PR 2c): the useful part of the OpenGrammar evaluation, in our own code.

OpenGrammar was rejected (6 Dec): of 313 suggestions on Watchfloor texts about 16% were useful and 16 would have
introduced errors. The useful families were long sentences, passive voice and plain-word swaps. This module checks
those three, plus statements of certainty that may need a source or a signpost (fact and inference kept apart).

Every finding is ADVISORY: it is shown to the owner and the author, never blocks a draft, never changes text, and
never touches spelling or negation (the families that produced only false positives). No dependency.
"""
from __future__ import annotations

import re

LONG = 35                                       # words; OpenGrammar flagged 36-44-word sentences, all real
PASSIVE_SHARE = 0.25                            # advise when more than a quarter of sentences are passive
LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)]+)\)")
SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])")
BE = r"(?:is|are|was|were|be|been|being|gets|got)"
IRREG = ("built known shown given taken found made seen done sent written held kept run left brought chosen "
         "driven stolen broken hidden thrown spoken shut set put hit read").split()
PASSIVE = re.compile(rf"\b{BE}\s+(?:\w+ly\s+)?(?:\w+ed|{'|'.join(IRREG)})\b", re.I)
PLAIN = {"utilize": "use", "utilise": "use", "leverage": "use", "in order to": "to", "sufficient": "enough",
         "subsequent": "next", "commence": "start", "facilitate": "help", "approximately": "about",
         "prior to": "before", "with regard to": "about", "in the event that": "if", "a number of": "several",
         "at this point in time": "now", "due to the fact that": "because"}
CERTAIN = re.compile(r"\b(will always|will never|always|never|proves?|guarantees?|certainly|undoubtedly|clearly|"
                     r"inevitably|the only way|no one|everyone)\b", re.I)


def _plain_text(md: str) -> str:
    md = re.sub(r"^---\n.*?\n---\n", "", md, flags=re.S)
    md = LINK.sub(r"\1", md)
    md = re.sub(r"^\s*(#+|[-*]|\d+[.)]|\|).*$", "", md, flags=re.M)   # headings, list items, tables
    return re.sub(r"\s+", " ", md).strip()


def sentences(md: str) -> list[str]:
    return [s.strip() for s in SENT.split(_plain_text(md)) if len(s.split()) >= 3]


def findings(md: str) -> list[str]:
    """Advisory notes for one article (Markdown). Empty when nothing stands out."""
    sents = sentences(md)
    if not sents:
        return []
    out = []
    long = [s for s in sents if len(s.split()) > LONG]
    if long:
        out.append(f"{len(long)} sentence(s) over {LONG} words, e.g. \"{' '.join(long[0].split()[:12])}...\" "
                   f"({len(long[0].split())} words)")
    passive = [s for s in sents if PASSIVE.search(s)]
    if len(passive) / len(sents) > PASSIVE_SHARE:
        out.append(f"{len(passive)} of {len(sents)} sentences are passive; say who acts where it matters")
    text = " ".join(sents).lower()
    swaps = [f"{w} -> {r}" for w, r in PLAIN.items() if re.search(rf"\b{re.escape(w)}\b", text)]
    if swaps:
        out.append("plainer words: " + ", ".join(swaps[:6]))
    certain = sorted({m[0].lower() for s in sents for m in CERTAIN.finditer(s)})
    if certain:
        out.append("certainty to check (fact or opinion? sourced or signposted?): " + ", ".join(certain[:6]))
    words = sum(len(s.split()) for s in sents)
    avg = words / len(sents)
    if avg > 24:
        out.append(f"average sentence length {avg:.0f} words; aim for under 22")
    return out
