"""Press editorials (plan v4.8, building on v4.6-5a): an evidence-led opinion column with one thesis, argued as an
essay, challenged by a second model, and published only with the owner's yes to the exact text.

    python -m digest.run editorial draft --series "Challenge the Status Quo" [--query REGEX] [--days 7]
                                         [--position "the owner's one-line thesis"] [--kind press|expert] [--dry-run]
    python -m digest.run editorial verdict ID "your position" [--question "..."]   # replace the proposed verdict

What the author model returns (checked by code before anything is saved):
  headline, hook (standfirst), thesis (one sentence), assumption (the practice challenged), body (three to five
  argued sections with the model's own subheads), evidence (claims with their collected sources), limits (when
  the thesis does not hold), recommendations, verdict (position + discussion question), references, and a
  separate LinkedIn version.

Calls: two normally, three at most.
1. The author model writes the column from the collected items only.
2. A different model (the verifier chain, never the author) names the thesis, writes the strongest position that
   genuinely DISPUTES it and says when that position is right, tests the evidence, checks novelty against recent
   editorials, flags generic or repeated text and employer risk, and scores the 8-part rubric (100 points), the
   same rubric the executive reviewer uses.
3. One targeted revision by the author, only if the score is under 80, a hard gate failed, or the code checks
   or the reviewer found problems.
Press only (v4.9 Press PR decision, 5 Dec 2026): the code checks must be clean before the paid executive review
runs; if it fails, one executive-guided revision, then the exact final text is reviewed again. At most two
executive calls and $0.20 per run, inside the monthly cap. Anything else holds the draft with no Publish button,
and publish() itself refuses a Press draft whose executive pass does not match its current text.
Hard gates (no score overrides them): missing parts, no thesis, a counterargument that agrees with the thesis,
generic-only advice, a repeated thesis, figures or sources not in the items, banned words, unearned first person.
The score is advisory.

Voice: no first person, except in the verdict and the LinkedIn version when the owner supplied the position.
The verdict is the owner's: the model's is marked proposed; Publish approves the exact text shown in Telegram.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from . import ai_notes as A
from . import llm, responses
from . import evidence as EV
from . import factcheck as FC
from . import registry as R
from .config import load_config
from .post_judge import tokens
from .render import CAN_CONFIRM, ground_facts, parse_json

log = logging.getLogger("digest.editorial")
LOG = Path(os.environ.get("WF_EDITORIAL_LOG", Path.home() / ".watchfloor" / "editorial.jsonl"))
ROOT = Path(__file__).resolve().parent.parent

SERIES = ["Challenge the Status Quo", "Incident to Architecture", "The Architect's Debate",
          "Uncomfortable Security Questions", "Beyond Compliance", "Securing Autonomous AI"]   # v4.8
PREFIX = {"press": "press", "expert": "ez"}          # press: opinion -> /press/; expert: technical -> /expert-zone/
# One rubric for the local and the executive reviewer (v4.9 decision: the local 7-part version had drifted).
# Prompts, the charter and the rubric live in versioned skills (skills/manifest.yaml, v5.0 PR 1).
_RUB = R.rubric()                                    # editorial-qa/rubric.yaml; missing or malformed HOLDS the job
RUBRIC = _RUB["weights"]
WORDS_FLOOR = 600                                   # hard: under this the argument is too thin to publish
MINIMUMS = _RUB.get("minimums") or {}               # release gate: per-part floors (v5.0)
FORMATS = R.formats()                               # editorial-strategist/formats.yaml
ROUNDUP_SHARE = 0.5                                  # this share of attribution-chain paragraphs = a news roundup
REWRITE_BELOW = int(_RUB.get("rewrite_below", 80))
WORDS = (700, 1000)                                  # argument length asked for; outside 500-1,300 is noted
LINKEDIN_MAX = 1300
FIRST_PERSON = re.compile(r"\b(I|I'm|I've|I'd|me|my|mine)\b")


def sentence_at(text: str, pos: int, limit: int = 200) -> str:
    """The sentence around position `pos`, quoted, so a finding says where to fix it (W49: "first person ('my')"
    alone left the author searching the whole article)."""
    start = max(text.rfind(c, 0, pos) for c in (". ", "! ", "? ", "\n")) + 1
    ends = [i for c in (". ", "! ", "? ", "\n") if (i := text.find(c, pos)) != -1]
    end = min(ends) + 1 if ends else len(text)
    sent = " ".join(text[start:end].split())
    return '"' + (sent if len(sent) <= limit else sent[:limit - 1] + "\u2026") + '"'
URL = re.compile(r"https?://[^\s)\]>\"']+")
LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
HASHTAG = re.compile(r"(?<!\w)#\w+")

VOICE_IMPERSONAL = "No first person anywhere (I, me, my): the verdict is proposed for the author to approve."
VOICE_OWNER = ("The author's own position is given below. Argue for it and test it fairly. The verdict and the "
               "LinkedIn version may use first person (I); nothing else may.")



# ---- inputs -------------------------------------------------------------------------------------------------
PRESS_QUERY = A.AI.pattern          # Press defaults to AI security; --query overrides, --any-topic drops the filter
KEV_SCOPE = ("CISA's KEV due dates are binding on U.S. federal civilian executive branch agencies under BOD 22-01; "
             "for everyone else the catalog is a prioritisation input, not a deadline")


def _d(v) -> date | None:
    try:
        return date.fromisoformat(str(v)[:10])
    except ValueError:
        return None


def facts(it: dict, today: date) -> dict:
    """Source-bound structured facts for one item, with dates worked out in code (a model never does arithmetic
    on dates: the failed 5 Dec KEV draft did). Only fields the collectors actually gathered appear."""
    out: dict = {}
    if it.get("cves"):
        out["cves"] = [str(c).upper() for c in it["cves"]][:5]
    kev = it.get("kev") if isinstance(it.get("kev"), dict) else None
    if it.get("source_type") == "kev":
        kev = {"listed": True, "dateAdded": it.get("published"), "required_action": it.get("required_action")}
    if kev:
        k = {"listed": True, "date_added": str(kev.get("dateAdded") or "")[:10] or None,
             "due_date": str(kev.get("dueDate") or "")[:10] or None,
             "known_ransomware_use": kev.get("ransomware") or None,
             "required_action": kev.get("required_action") or None, "directive_scope": KEV_SCOPE}
        if (a := _d(k["date_added"])):
            k["days_since_added"] = (today - a).days
        if (a := _d(k["date_added"])) and (b := _d(k["due_date"])):
            k["days_allowed"] = (b - a).days
        if (b := _d(k["due_date"])):
            k["days_to_due"] = (b - today).days
        out["kev"] = {x: y for x, y in k.items() if y is not None}
    for f in ("cvss", "cvss_score", "severity", "epss", "affected_versions", "fixed_versions", "vendor", "product"):
        if it.get(f) not in (None, "", [], {}):
            out[f] = it[f]
    return out


def pick_items(days: int, query: str | None, today: date | None = None) -> list[dict]:
    """The brief's collected items from the last `days` days, matching `query` if given, best sources first. Each
    item carries its structured facts (`facts`), which the author, the checks and the executive reviewer share."""
    today = today or datetime.now(timezone.utc).date()
    items = A.load_items(days, today)
    if query:
        rx = re.compile(query, re.I)
        items = [it for it in items if rx.search(f"{it.get('title', '')} {str(it.get('text', ''))[:1500]}")]
    rank = {"authority": 0, "vendor": 1, "research": 2, "press": 3}
    items = [it for it in items if it.get("source_type") != "github_repo"]
    items = sorted(items, key=lambda it: rank.get(it.get("source_tier"), 4))[:12]
    for it in items:
        if (f := facts(it, today)):
            it["facts"] = f
    return items


def recent(limit: int = 8) -> list[dict]:
    """Headlines and theses of the latest editorials, published or waiting, for the novelty check."""
    out = []
    for folder in (ROOT / "data" / "notes", A.DRAFTS):
        for f in folder.glob("*-press-*.md") if folder.exists() else []:
            try:
                fm = yaml.safe_load(f.read_text().split("---", 2)[1]) or {}
            except (IndexError, yaml.YAMLError):
                continue
            out.append({"date": str(fm.get("date", f.stem[:10])), "headline": fm.get("title", ""),
                        "thesis": fm.get("thesis", "")})
    return sorted(out, key=lambda r: r["date"], reverse=True)[:limit]


def _known(items: list[dict]) -> set[str]:
    return tokens(json.dumps(items, ensure_ascii=False))


def _allowed(items: list[dict]) -> set[str]:
    return {it["url"] for it in items} | {r for it in items for r in it.get("refs") or []}


def _sections(pkg: dict) -> list[dict]:
    return [s for s in pkg.get("body") or [] if isinstance(s, dict) and str(s.get("markdown") or "").strip()]


def _words(pkg: dict) -> int:
    return sum(len(str(s.get("markdown", "")).split()) for s in _sections(pkg))


def _reader_text(pkg: dict, with_linkedin: bool = True, with_verdict: bool = True) -> str:
    """Every word a reader sees, links reduced to their words (urls are checked separately)."""
    v = pkg.get("verdict") or {}
    parts = [pkg.get("headline"), pkg.get("hook"), pkg.get("thesis"), pkg.get("assumption"), pkg.get("limits"),
             pkg.get("counterargument"), v.get("question"),
             *[f"{s.get('heading', '')}\n{s.get('markdown', '')}" for s in _sections(pkg)],
             *[e.get("claim") for e in pkg.get("evidence") or [] if isinstance(e, dict)],
             *[r for r in pkg.get("recommendations") or [] if isinstance(r, str)]]
    if with_verdict:
        parts.append(v.get("position"))
    if with_linkedin:
        parts.append(pkg.get("linkedin"))
    return LINK.sub(r"\1", "\n".join(str(p) for p in parts if p))


# ---- checks (code, no model) --------------------------------------------------------------------------------
def missing(pkg: dict, with_counter: bool = True) -> list[str]:
    """Mandatory parts that are absent or empty."""
    out = [f for f in ("headline", "hook", "thesis", "assumption", "limits", "linkedin")
           if not str(pkg.get(f) or "").strip()]
    if len(_sections(pkg)) < 3:
        out.append("body (three to five argued sections)")
    if with_counter and not str(pkg.get("counterargument") or "").strip():
        out.append("counterargument")
    if not [e for e in pkg.get("evidence") or [] if isinstance(e, dict) and e.get("claim") and e.get("url")]:
        out.append("evidence")
    if len([r for r in pkg.get("recommendations") or [] if isinstance(r, str) and r.strip()]) < 3:
        out.append("recommendations (at least three)")
    v = pkg.get("verdict") or {}
    if not (str(v.get("position") or "").strip() and str(v.get("question") or "").strip()):
        out.append("verdict (position and question)")
    if not [r for r in pkg.get("references") or [] if isinstance(r, dict) and r.get("url")]:
        out.append("references")
    return out


def check(pkg: dict, items: list[dict], owner_position: bool = False, with_counter: bool = True) -> list[str]:
    """Problems the code can see: missing parts, sources not collected, unbacked "confirmed", figures not in the
    items, banned words, unearned first person, LinkedIn length, links or hashtags."""
    allowed, by_url = _allowed(items), {it["url"]: it for it in items}
    problems = [f"missing: {m}" for m in missing(pkg, with_counter)]
    for r in pkg.get("references") or []:
        if isinstance(r, dict) and r.get("url") not in allowed:
            problems.append(f"reference not among the items, remove it: {r.get('url')}")
    for s in _sections(pkg):
        for _, u in LINK.findall(str(s.get("markdown", ""))):
            if u not in allowed:
                problems.append(f"inline link not among the items, remove it: {u}")
    for e in pkg.get("evidence") or []:
        if not isinstance(e, dict):
            continue
        if e.get("url") not in allowed:
            problems.append(f"evidence url not among the items: {e.get('url')}")
        elif e.get("state") == "confirmed":
            it = by_url.get(e["url"], {})
            if not (it.get("source_tier") in CAN_CONFIRM or it.get("kev")):
                problems.append(f"'{e.get('claim')}' is marked confirmed but its source is not an authority or vendor")
    text = _reader_text(pkg)
    for t in sorted(tokens(text) - _known(items)):
        problems.append(f"{t} is not in the items: remove it or the sentence carrying it")
    for d in sorted(dates(text) - dates(json.dumps(items, ensure_ascii=False))):
        problems.append(f"the date {d} (month-day) is not in the items; dates come only from the sources")
    seen: set[str] = set()
    for m in A.BANNED.finditer(text):
        if (w := m[0].lower()) not in seen:
            seen.add(w)
            problems.append(f"banned word: {w} in {sentence_at(text, m.start())}")
    problems += FC.version_problems(text, [f"{it.get('title', '')}. {it.get('text', '')}" for it in items])
    problems += FC.attribution_problems(text, items)
    # first person only in the owner's own words: the verdict and the LinkedIn version, when he gave the position
    rest = _reader_text(pkg, with_linkedin=not owner_position, with_verdict=not owner_position)
    if (hits := list(FIRST_PERSON.finditer(rest))):
        where = list(dict.fromkeys(sentence_at(rest, h.start()) for h in hits))
        problems.append(f"first person ('{hits[0][0]}') outside "
                        + ("the verdict and the LinkedIn version" if owner_position else "the owner's own words")
                        + ": " + "; ".join(where[:3]) + (f" (and {len(where) - 3} more)" if len(where) > 3 else ""))
    words = _words(pkg)
    if _sections(pkg) and words < WORDS_FLOOR:
        problems.append(f"the argument is {words} words; at least {WORDS_FLOOR} (aim for {WORDS[0]}-{WORDS[1]:,})")
    for s in _sections(pkg):
        for u in URL.findall(LINK.sub("", str(s.get("markdown", "")))):
            problems.append(f"bare URL in the text, cite it as [words](url) instead: {u}")
    li = str(pkg.get("linkedin") or "")
    problems += linkedin_problems(li, _reader_text(pkg, with_linkedin=False))
    if len(li) > LINKEDIN_MAX:
        problems.append(f"LinkedIn version is {len(li)} characters; keep it under {LINKEDIN_MAX}")
    if URL.search(li):
        problems.append("LinkedIn version: no links (the page link is added at approval)")
    if li and not 3 <= len(HASHTAG.findall(li)) <= 5:
        problems.append("LinkedIn version: three to five hashtags")
    return problems


MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov",
                                      "dec"), 1)}
ISO_DATE = re.compile(r"\b(?:19|20)\d\d-(\d\d)-(\d\d)\b")
MD_DATE = re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+(\d{1,2})(?!\d)", re.I)
DM_DATE = re.compile(r"\b(\d{1,2})\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\b", re.I)


def dates(text: str) -> set[str]:
    """Calendar dates in a text as MM-DD (ISO, "December 19", "19 Dec"): a due date is a fact like a version."""
    out = {f"{m}-{d}" for m, d in ISO_DATE.findall(text)}
    out |= {f"{MONTHS[m.lower()[:3]]:02d}-{int(d):02d}" for m, d in MD_DATE.findall(text) if 1 <= int(d) <= 31}
    out |= {f"{MONTHS[m.lower()[:3]]:02d}-{int(d):02d}" for d, m in DM_DATE.findall(text) if 1 <= int(d) <= 31}
    return out


NUMBERED = re.compile(r"^\s*(\d+)[.)]\s+\S")
INLINE_LIST = re.compile(r"(?:^|\s)1[.)]\s+\S.*\s2[.)]\s+\S")


TEMPLATE_LABEL = re.compile(r"^\s*(Thesis|Framework|Analysis|Background|Conclusion|Verdict|Hook)\s*:", re.M | re.I)


def linkedin_problems(li: str, article: str) -> list[str]:
    """LinkedIn-only checks: lists a feed renders cleanly, and no fact the article does not carry (the LinkedIn
    version is derived from the reviewed article, never a place for new claims)."""
    out = []
    for lab in sorted(set(TEMPLATE_LABEL.findall(li))):
        out.append(f"LinkedIn version: template label \"{lab}:\"; write it as a post, not a form")
    nums = [int(m[1]) for line in li.splitlines() if (m := NUMBERED.match(line))]
    if nums and nums != list(range(1, len(nums) + 1)):
        out.append(f"LinkedIn version: numbered list runs {nums}; number it 1 to {len(nums)} with one item per line")
    if any(INLINE_LIST.search(line) for line in li.splitlines()):
        out.append("LinkedIn version: list items run together on one line; put each on its own line")
    for t in sorted((tokens(li) - tokens(article)) | (dates(li) - dates(article))):
        out.append(f"LinkedIn version: {t} is not in the article; the LinkedIn version may only repeat the article")
    return out


def _shingles(text: str, n: int = 5) -> set[tuple[str, ...]]:
    w = re.findall(r"[a-z0-9']+", text.lower())
    return {tuple(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}


def overlap(a: str, b: str) -> float:
    """Share of a's five-word runs that also occur in b (0-1)."""
    sa = _shingles(a)
    return len(sa & _shingles(b)) / len(sa) if sa else 0.0


def drop_repeats(pkg: dict, limit: float = 0.4) -> list[str]:
    """Remove argument paragraphs that largely repeat the counterargument (5 Dec dry run: one was copied in)."""
    counter, notes = str(pkg.get("counterargument") or ""), []
    for s in _sections(pkg):
        paras = [p for p in re.split(r"\n\s*\n", str(s["markdown"])) if p.strip()]
        kept = [p for p in paras if overlap(p, counter) < limit]
        if len(kept) < len(paras):
            notes.append(f"removed {len(paras) - len(kept)} paragraph(s) repeating the counterargument")
            s["markdown"] = "\n\n".join(kept)
    pkg["body"] = _sections(pkg)
    return notes


def _ground(text: str, known: set[str]) -> tuple[str, list[str]]:
    e = {"summary": text or "", "headline": ""}
    notes = ground_facts(e, known)
    return e["summary"] or "", notes


BARE = re.compile(r"\[(https?://[^\]\s]+)\]|(?<![(\[])(https?://[^\s)\]>\"']+)")


def cite_links(md: str, by_url: dict) -> tuple[str, int]:
    """Turn bare or bracketed URLs ("[https://...]", 5 Dec local draft) into [source name](url) links. Formatting
    only: the label is the collected item's source name and nothing is added to the claim; an uncollected URL goes."""
    n = 0

    def fix(m):
        nonlocal n
        u = (m[1] or m[2]).rstrip(".,;:")
        tail = (m[1] or m[2])[len(u):]
        n += 1
        if u not in by_url:
            return tail
        it = by_url[u]
        return f"[{it.get('source_name') or 'source'}]({u}){tail}"
    parts = LINK.split(md)          # [text, label, url, text, ...]: leave existing links alone
    out = []
    for i in range(0, len(parts), 3):
        out.append(BARE.sub(fix, parts[i]))
        if i + 2 < len(parts):
            out.append(f"[{parts[i + 1]}]({parts[i + 2]})")
    return re.sub(r" +([.,;:])", r"\1", "".join(out)), n


def scrub(pkg: dict, items: list[dict]) -> list[str]:
    """Last line of defence: drop uncollected sources and links, downgrade unbacked "confirmed", and remove any
    sentence still carrying a figure that is not in the items."""
    known, allowed, by_url = _known(items), _allowed(items), {it["url"]: it for it in items}
    notes = []
    pkg["references"] = [r for r in pkg.get("references") or [] if isinstance(r, dict) and r.get("url") in allowed]
    ev = []
    for e in pkg.get("evidence") or []:
        if not (isinstance(e, dict) and e.get("url") in allowed):
            notes.append("evidence removed (source not among the inputs)")
            continue
        it = by_url.get(e["url"], {})
        if e.get("state") == "confirmed" and not (it.get("source_tier") in CAN_CONFIRM or it.get("kev")):
            e["state"] = "reported"
            notes.append(f"downgraded to reported: {e.get('claim')}")
        e["claim"], n = _ground(str(e.get("claim") or ""), known)
        notes += n
        if e["claim"]:
            e["state"] = e.get("state") if e.get("state") in ("confirmed", "reported") else "reported"
            ev.append(e)
    pkg["evidence"] = ev
    for s in _sections(pkg):
        md, c = cite_links(str(s["markdown"]), {u: it for it in items for u in [it["url"], *it.get("refs", [])]})
        if c:
            notes.append(f"turned {c} bare URL(s) into source links")
        md = LINK.sub(lambda m: m[0] if m[2] in allowed else m[1], md)   # unknown link -> words
        s["markdown"], n = _ground(md, known)
        notes += n
    pkg["body"] = _sections(pkg)
    for f in ("hook", "thesis", "assumption", "limits", "counterargument", "valid_when", "linkedin"):
        if pkg.get(f):
            pkg[f], n = _ground(str(pkg[f]), known)
            notes += n
    recs = []
    for r in pkg.get("recommendations") or []:
        r, n = _ground(str(r), known)
        notes += n
        if r:
            recs.append(r)
    pkg["recommendations"] = recs
    v = pkg.get("verdict") or {}
    v["position"], n = _ground(str(v.get("position") or ""), known)
    notes += n
    pkg["verdict"] = v
    e = {"headline": str(pkg.get("headline") or "")}
    notes += ground_facts(e, known)
    pkg["headline"] = e["headline"]
    return notes


def score(rubric: dict) -> int:
    """The rubric total, each part clamped to its maximum in code (a model's own total is not trusted)."""
    total = 0
    for k, top in RUBRIC.items():
        try:
            total += max(0, min(top, int(float((rubric or {}).get(k, 0)))))
        except (TypeError, ValueError):
            pass
    return total


def gates(pkg: dict, rev: dict) -> list[str]:
    """Hard gates from the review: a high score never overrides these."""
    out = []
    if not str(pkg.get("thesis") or "").strip() or not str(rev.get("thesis") or "").strip():
        out.append("no distinct thesis")
    if rev.get("contract") == "v2":                 # the reviewer's semantic judgement (counter_relation)
        if not rev.get("counter_disputes_thesis"):
            out.append("the counterargument does not dispute the thesis")
    elif not rev.get("counter_disputes_thesis") or overlap(rev.get("counterargument", ""), _reader_text(pkg)) >= 0.4:
        out.append("the counterargument does not dispute the thesis")      # v1: unchanged
    recs = [r for r in pkg.get("recommendations") or [] if isinstance(r, str)]
    generic = " ".join(rev.get("generic") or []).lower()
    if recs and all(r.strip().lower()[:40] in generic for r in recs):
        out.append("generic-only recommendations")
    if str(rev.get("repeats") or "").strip():
        out.append(f"repeats a recent editorial: {rev['repeats']}")
    if rev.get("evidence_issues"):                  # v2: defects only; v1: every listed issue (unchanged)
        out.append(f"{len(rev['evidence_issues'])} unsupported or overstated "
                   + ("factual statement(s)" if rev.get("contract") == "v2" else "statement(s)"))
    for k, floor in MINIMUMS.items():
        try:
            got = int(float((rev.get("rubric") or {}).get(k, 0)))
        except (TypeError, ValueError):
            got = 0
        if got < floor:
            out.append(f"{k} {got}/{RUBRIC.get(k)} is under the minimum of {floor}")
    return out + flat_problems(rev.get("flat") or {})


def flat_problems(fl: dict) -> list[str]:
    out = []
    if fl.get("paragraphs") and fl["attributed"] / fl["paragraphs"] >= ROUNDUP_SHARE:
        out.append(f"reads as a news roundup: {fl['attributed']} of {fl['paragraphs']} paragraphs report sources "
                   "one after another instead of arguing from them")
    if len(fl.get("copied") or []) >= 2:
        out.append(f"copies source sentences ({len(fl['copied'])}): rewrite them in your own words")
    return out


ATTRIB = re.compile(r"\baccording to\b|\b[A-Z][A-Za-z0-9.&-]*(?:\s+[A-Z0-9][A-Za-z0-9.&-]*)*\s+(?:also\s+|has\s+|have\s+|"
                    r"had\s+)*(?:reported|reports|observed|observes|said|says|announced|disclosed|published|warned|"
                    r"noted|revealed|urged|highlighted|identified|showed|found|addressed|confirmed)\b")
SENT = re.compile(r"(?<=[.!?])\s+")


def _shingle_set(text: str, n: int = 8) -> set[tuple]:
    w = re.findall(r"[a-z0-9]+", text.lower())
    return {tuple(w[i:i + n]) for i in range(len(w) - n + 1)}


def flat_signals(pkg: dict, items: list[dict]) -> dict:
    """How much of the body reports sources instead of arguing from them (Editorial Press Standard): paragraphs
    that are attribution chains (half their sentences attribute or link, or three or more sources in one paragraph),
    and sentences copied from the items (an 8-word run shared with a source)."""
    paras = [p for sec in _sections(pkg) for p in re.split(r"\n\s*\n", str(sec.get("markdown", "")))
             if len(p.split()) >= 25]
    attributed = 0
    for p in paras:
        sents = [x for x in SENT.split(p) if x.strip()]
        hits = sum(1 for x in sents if ATTRIB.search(x) or LINK.search(x))
        if (sents and hits / len(sents) >= 0.5) or len({u for _, u in LINK.findall(p)}) >= 3:
            attributed += 1
    src = set().union(*(_shingle_set(str(it.get("text", ""))) for it in items)) if items else set()
    copied = [x.strip()[:120] for p in paras for x in SENT.split(LINK.sub(r"\1", p))
              if _shingle_set(x) & src]
    return {"paragraphs": len(paras), "attributed": attributed, "copied": copied[:10]}


# ---- model calls --------------------------------------------------------------------------------------------
def user_items(items: list[dict], limit: int = 12, chars: int | None = None) -> str:
    """The items as the author sees them: the AI notes' format plus the structured facts."""
    rows = [{k: it.get(k) for k in ("id", "role", "title", "url", "source_name", "source_tier", "published", "facts")
             if it.get(k) is not None}
            | {"text": str(it.get("text", ""))[:chars or (9000 if it.get("source_type") == "reference"
                                                       or it.get("primary") or it.get("retrieval") == "primary"
                                                       else 2500)]}
            for it in items[:limit]]
    return "<items>\n" + json.dumps(rows, ensure_ascii=False, indent=1).replace("</", "<\\/") + "\n</items>"


def _limit(name: str, lc: dict) -> int:
    return ((lc["providers"].get(name) or {}).get("editorial") or {}).get("max_items", 12)


def _for_author(name: str, lc: dict, items: list[dict]) -> tuple[dict, str]:
    """Per-provider settings for the author call (providers.<name>.editorial in config): Groq's free tier allows
    about 8K tokens a minute, so it gets fewer, shorter items and a larger answer budget than its brief default."""
    o = (lc["providers"].get(name) or {}).get("editorial") or {}
    pcfg = lc
    if o.get("max_output_tokens"):
        pcfg = {**lc, "providers": {**lc["providers"], name: {**lc["providers"][name],
                                                               "max_output_tokens": o["max_output_tokens"]}}}
    return pcfg, user_items(items, o.get("max_items", 12), o.get("item_chars"))


def _short_of_headroom(name: str, lc: dict) -> str | None:
    """A writer must be able to finish the piece it starts: the draft and its revisions all come from the same
    model. If a provider's own daily token cap leaves less than providers.<name>.editorial.min_headroom_tokens,
    the next author in the chain writes the whole piece (5 Dec: Groq drafted, then hit the cap at the revision)."""
    pc = lc["providers"].get(name) or {}
    need, cap = (pc.get("editorial") or {}).get("min_headroom_tokens"), pc.get("daily_token_cap")
    if not (need and cap):
        return None
    left = cap - llm.used_today(name, pc)[1]
    return None if left >= need else f"{max(left, 0):,} tokens left today, a full piece needs about {need:,}"


RUN = {"id": "", "kind": "press"}                     # this process's run ID and channel, for the trace


def _call(role: str, name: str, lc: dict, system: str, meta: dict, user: str, **extra) -> str:
    """One model call with its private trace row (IDs, hashes, sizes, tokens, outcome; never text). The system
    prompt comes from the registry, so every route and fallback carries identical instructions."""
    pc = lc["providers"].get(name) or {}
    ok, need, limit = R.fits(pc, system, user)
    row = {"run": RUN["id"], "job": "editorial", "role": role, "kind": RUN["kind"], "provider": name,
           "assets": meta["assets"], "system_sha": meta["system_sha"], "system_chars": meta["system_chars"],
           "user_chars": len(user), "est_tokens": need, "context_limit": limit} | extra
    if not ok:
        R.trace(row | {"outcome": "skipped", "reason": "context"})
        raise RuntimeError(f"{name}: request of about {need:,} tokens does not fit its {limit:,}-token context")
    if pc.get("tpm") and need > int(pc["tpm"]):     # Groq counts prompt + requested answer against tokens/minute
        R.trace(row | {"outcome": "skipped", "reason": "tpm"})
        raise RuntimeError(f"{name}: request of about {need:,} tokens exceeds its {int(pc['tpm']):,} tokens a minute")
    try:
        out = llm.complete(name, lc, system, user)
    except Exception as e:
        R.trace(row | {"outcome": "error", "reason": str(e)[:120]})
        raise
    u = pc.get("_last_usage") or {}
    R.trace(row | {"model": pc.get("_used_model"), "outcome": "ok", "tokens_in": u.get("prompt_tokens"),
                   "tokens_out": u.get("completion_tokens")})
    return out


OPENAI_MODEL = re.compile(r"gpt|openai|\bo[1-9]\b", re.I)


def _models(lc: dict, name: str) -> list[str]:
    pc = lc["providers"].get(name) or {}
    return list(pc.get("models") or [pc.get("model", name)])


def family(lc: dict, name: str, model: str | None) -> str:
    """The model behind a provider's model ID: Groq's openai/gpt-oss-120b and Cloudflare's @cf/openai/gpt-oss-120b
    are the same weights (llm.families)."""
    for fam, by in (lc.get("families") or {}).items():
        if by.get(name) == model:
            return fam
    return str(model or name)


def _pin(lc: dict, name: str, models: list[str]) -> dict:
    return {**lc, "providers": {**lc["providers"], name: {**lc["providers"][name], "models": models,
                                                           "model": models[0]}}}


def _revision_routes(lc: dict, writer: str) -> list[tuple[str, dict]]:
    """A revision stays with the writer's model: first on the writer's provider, then on another provider that
    serves the same weights (5 Dec: Groq's 8K tokens a minute refused the revision and its next models, weaker
    ones, wrote it instead and dropped the recommendations)."""
    wp, wm = RUN.get("writer_model") or (writer, None)
    if wp != writer or not wm:
        return [(writer, lc)]
    routes = [(wp, _pin(lc, wp, [wm]))]
    fam = family(lc, wp, wm)
    for p, m in ((lc.get("families") or {}).get(fam) or {}).items():
        if p != wp and p in lc["providers"]:
            routes.append((p, _pin(lc, p, [m])))
    return routes


def outline_problems(o: dict, items: list[dict]) -> list[str]:
    """Code acceptance of the strategist's outline: nothing is drafted from an outline that fails these."""
    ids = {it.get("id") for it in items if it.get("id")}
    out = []
    for k in ("research_question", "thesis", "opening_tension", "objection", "limits", "architectural_choice"):
        if len(str(o.get(k) or "").split()) < 5:
            out.append(f"outline: {k} is missing or too thin")
    if len([c for c in o.get("competing_explanations") or [] if str(c).strip()]) < 2:
        out.append("outline: give at least two competing explanations")
    if o.get("format") not in FORMATS:
        out.append(f"outline: format must be one of {', '.join(FORMATS)}")
    beats = [b for b in o.get("beats") or [] if isinstance(b, dict)]
    if not 3 <= len(beats) <= 4:
        out.append(f"outline: {len(beats)} beats; the argument needs three or four")
    for i, b in enumerate(beats, 1):
        ev = [str(e) for e in b.get("evidence") or []]
        if not str(b.get("point") or "").strip():
            out.append(f"outline: beat {i} has no point")
        if not 1 <= len(ev) <= 2:
            out.append(f"outline: beat {i} must rest on one or two evidence IDs, not {len(ev)}")
        if (bad := [e for e in ev if e not in ids]):
            out.append(f"outline: beat {i} cites unknown evidence {', '.join(bad)}")
    if not str(o.get("question") or "").strip().endswith("?"):
        out.append("outline: end on one genuine question")
    return out


def strategist(series: str, items: list[dict], cfg: dict, arm: str = "A", kind: str | None = None,
               feedback: str = "") -> tuple[dict, str]:
    """The angle-first outline (v5.0 PR 2a). Arm A: the free chain. Arm B: GPT-5.5 (owner-approved experiment, C1),
    which then leaves room for only one executive review in the run."""
    lc = llm.any_json(cfg["llm"])
    system, meta = R.assemble("strategist", kind=kind or RUN["kind"], series=series,
                              formats="\n".join(f"   - {k}: {v}" for k, v in FORMATS.items()))
    user = ("<evidence>\n" + json.dumps([{k: it.get(k) for k in ("id", "role", "title", "url", "source_name",
                                                                  "source_tier", "published", "facts")}
                                         | {"text": str(it.get("text", ""))[:2500]} for it in items],
                                        ensure_ascii=False, indent=1).replace("</", "<\\/") + "\n</evidence>")
    if feedback:
        user += "\n\nYour last outline was rejected for these reasons; fix every one:\n" + feedback
    if arm == "B":
        pc = cfg["llm"]["providers"].get("openai") or {}
        if not pc or not os.environ.get("OPENAI_API_KEY") or llm.over_budget("openai", pc):
            raise SystemExit("HOLD: arm B needs the OpenAI strategist (key and budget); not switching arms silently")
        return parse_json(_call("strategist", "openai", lc, system, meta, user)), "openai"
    last = None
    for name in llm.chain(lc):
        if name == "local" and not llm.local_up(lc):
            continue
        try:
            return parse_json(_call("strategist", name, lc, system, meta, user)), name
        except Exception as e:  # noqa: BLE001  quota, timeout, malformed answer: next model
            log.warning("strategist %s failed: %s", name, str(e)[:160])
            last = e
    raise SystemExit(f"no model produced an outline ({str(last)[:160] if last else 'no model available'})")


def plan(series: str, items: list[dict], cfg: dict, arm: str = "A") -> tuple[dict, str]:
    """Outline, checked by code; one retry with the problems; otherwise the run stops (nothing is drafted)."""
    o, who = strategist(series, items, cfg, arm)
    if (bad := outline_problems(o, items)):
        o, who = strategist(series, items, cfg, arm, feedback="\n".join(f"- {b}" for b in bad))
        if (bad := outline_problems(o, items)):
            raise SystemExit("editorial rejected: outline not accepted (" + "; ".join(bad[:4]) + ")")
    return o, who


def author(series: str, items: list[dict], cfg: dict, position: str | None = None, feedback: str = "",
           writer: str | None = None, previous: dict | None = None, kind: str | None = None,
           outline: dict | None = None) -> tuple[dict, str]:
    """One author call (the first model in the job's chain that answers), or one revision by the same model. The
    system prompt is the registry's writer role: charter, channel profile, LinkedIn profile and writer method."""
    lc = llm.any_json(cfg["llm"])
    system, meta = R.assemble("writer", kind=kind or RUN["kind"], series=series, words=f"{WORDS[0]} to {WORDS[1]:,}",
                              floor=WORDS_FLOOR, linkedin=f"{LINKEDIN_MAX:,}",
                              voice=VOICE_OWNER if position else VOICE_IMPERSONAL,
                              position=f"\nThe author's position: {position.strip()}\n" if position else "")
    feedback_text = ""
    if feedback:
        feedback_text = ("\n\nAn editor sent your column back. Make each change below, keep what works, and answer the "
                 "opposing view IN YOUR OWN WORDS where the evidence allows: never copy it. Return the whole JSON "
                 f"again.\n{feedback}\n\n<previous>\n"
                 + json.dumps({k: v for k, v in (previous or {}).items() if k != "counterargument"}, ensure_ascii=False)
                 + "\n</previous>")
    last, _tried = None, []
    routes = _revision_routes(lc, writer) if writer else [(n, lc) for n in llm.chain(lc)]
    for name, rlc in routes:
        _tried.append(name)
        if name == "local" and not llm.local_up(lc):
            continue
        if not writer and (short := _short_of_headroom(name, lc)):
            log.info("author %s skipped: %s", name, short)
            last = RuntimeError(f"{name}: {short}")
            continue
        pcfg, user = _for_author(name, rlc, items)
        if outline:
            user += ("\n\n<outline>\n" + json.dumps(outline, ensure_ascii=False).replace("</", "<\\/")
                     + "\n</outline>")
        if feedback:
            user += feedback_text
        try:
            pkg = parse_json(_call("revision" if feedback else "writer", name, pcfg, system, meta, user,
                                   attempt=len(_tried) + 1, items=min(len(items), _limit(name, lc))))
            if not isinstance(pkg, dict) or not pkg.get("headline"):
                raise RuntimeError("no headline in the answer")
            if not writer:                       # remember the exact model: revisions and reviews depend on it
                RUN["writer_model"] = (name, pcfg["providers"][name].get("_used_model"))
            return pkg, name
        except Exception as e:  # noqa: BLE001
            last = e
            log.warning("author %s failed: %s", name, str(e)[:200])
    raise SystemExit(f"no model produced an editorial ({last})")


class ReviewUnavailable(SystemExit):
    """No eligible reviewer produced a usable review: an infrastructure outcome, never an editorial verdict."""

    def __init__(self, attempts: list[dict]):
        super().__init__("no second model for the review: an editorial needs one (" + "; ".join(
            f"{a['reviewer']}: {a['reason']}" for a in attempts)[:300] + ")")
        self.attempts = attempts


KINDS = ("supported_fact", "unsupported_fact", "overstated_fact", "justified_inference", "unjustified_inference",
         "opinion", "recommendation", "uncertainty")
DEFECTS = ("unsupported_fact", "overstated_fact", "unjustified_inference")
RELATIONS = ("disputes", "restates", "softens", "unrelated")
SUPPORTIVE = re.compile(r"no issues? found|accurately reflects|correctly reflects|is accurate\b|is supported\b|"
                        r"is appropriate|which is (good practice|appropriate)|clearly labell?ed|appropriately "
                        r"(labell?ed|presented|hedged)", re.IGNORECASE)
DISPUTE = re.compile(r"\bhowever\b|\bbut\b|does not (support|establish|state|quantify|prove|say)|overstat|"
                     r"not supported|unsupported|stronger than|generali[sz]|exaggerat|no evidence|not in the items|"
                     r"widens?|invent", re.IGNORECASE)


SOURCE_VERB = re.compile(r"\b(reports?|reported|observes|observed|observing|identif(y|ies|ied)|disclos(es|ed)|states?|"
                         r"stated|lists?|listed|excludes?|excluded|recommends?|recommended|requires?|required|"
                         r"confirms?|confirmed|warns?|warned|says|said|according to|fix(es|ed)?|affects?|affected)\b",
                         re.IGNORECASE)
SOURCE_NOUN = r"bulletin|advisory|alert|warning|catalog|vendor|disclosure|guidance"
FACT_KINDS = ("supported_fact", *DEFECTS)


def source_statements(pkg: dict, items: list[dict] | None = None) -> list[str]:
    """Sentences of the argument and recommendations that say what a source reports, states, lists or
    recommends: a source name (from the evidence) or a word like "bulletin", with a reporting verb. Each must be
    judged as a fact by the reviewer, whatever else the sentence does."""
    names = {w for it in items or [] for w in re.findall(r"[A-Z][A-Za-z]+", f"{it.get('source_name') or ''} "
                                                                           f"{it.get('source') or ''}")}
    noun = re.compile(r"\b(" + "|".join(sorted(re.escape(n) for n in names) + [SOURCE_NOUN]) + r")s?\b")
    text = "\n".join(LINK.sub(r"\1", str(s.get("markdown", ""))) for s in _sections(pkg))
    text += "\n" + "\n".join(str(r) for r in pkg.get("recommendations") or [])
    return [x.strip() for x in re.split(r"(?<=[.!?])\s+|\n", text)
            if x.strip() and noun.search(x) and SOURCE_VERB.search(x)]


def contract(cfg: dict) -> str:
    """editorial.reviewer_contract: "v1" (default, the existing editorial-qa reviewer and gates, unchanged) or "v2"
    (editorial-review-contract: verdict kinds, contradiction checks, semantic counterargument). v2 is activated only
    by the owner after the benchmark and calibration results (7 Dec)."""
    return "v2" if str((cfg.get("editorial") or {}).get("reviewer_contract", "v1")).lower() == "v2" else "v1"


def _usable_v1(ans) -> str | None:
    """The original check (contract v1): a review must score every rubric part."""
    if not isinstance(ans, dict):
        return "answer is not a JSON object"
    rub = ans.get("rubric")
    if not isinstance(rub, dict) or any(not isinstance(rub.get(k), (int, float)) for k in RUBRIC):
        return "answer lacks a numeric score for every rubric part"
    return None


def _usable(ans, pkg: dict | None = None, items: list[dict] | None = None) -> str | None:
    """Why a reviewer's answer cannot be used (None when it can). A review must score every rubric part, classify
    its findings with a known kind and judge its counterargument; a review that contradicts itself is invalid
    ("invalid review: ..."), never an editorial verdict (W49-b v1: three "unsupported" findings said "No issues
    found" or "appropriately labelled", and the count failed the draft)."""
    if not isinstance(ans, dict):
        return "answer is not a JSON object"
    rub = ans.get("rubric")
    if not isinstance(rub, dict) or any(not isinstance(rub.get(k), (int, float)) for k in RUBRIC):
        return "answer lacks a numeric score for every rubric part"
    fs = ans.get("findings")
    if not isinstance(fs, list) or any(not isinstance(f, dict) or f.get("kind") not in KINDS
                                       or not str(f.get("quote") or "").strip() for f in fs):
        return "answer lacks findings with a known kind and a quote"
    if ans.get("counter_relation") not in RELATIONS:
        return "answer lacks a counter_relation"
    bad = contradictions(ans, pkg or {}, items)
    return "invalid review: " + "; ".join(bad) if bad else None


def _covers(quote: str, sentence: str) -> bool:
    q, s = _norm_text(quote).rstrip(". "), _norm_text(sentence).rstrip(". ")
    return bool(q and s) and (q in s or s in q or overlap(q, s) >= 0.5)


def contradictions(ans: dict, pkg: dict, items: list[dict] | None = None) -> list[str]:
    """Deterministic checks that a review is internally consistent. Each one names what contradicts what."""
    out = []
    fs = [f for f in ans.get("findings") or [] if isinstance(f, dict)]
    # a label must not hide a source claim: every sentence saying what a source reports is judged as a fact
    uncovered = []
    for sent in source_statements(pkg, items) if pkg else []:
        cover = [f for f in fs if _covers(str(f.get("quote", "")), sent)]
        if not cover:
            uncovered.append(sent)
        elif not any(f.get("kind") in FACT_KINDS for f in cover):
            out.append(f"'{sent[:80]}' says what a source reports but is classified as "
                       + "/".join(sorted({str(f.get('kind')) for f in cover})))
    if uncovered:
        out.append(f"{len(uncovered)} source statement(s) not classified, e.g. '{uncovered[0][:80]}'")
    reader = _norm_text(_reader_text(pkg)) if pkg else ""
    argument = "\n".join(str(s.get("markdown", "")) for s in _sections(pkg))
    defects = [f for f in ans.get("findings") or [] if isinstance(f, dict) and f.get("kind") in DEFECTS]
    for f in defects:
        q, why = str(f.get("quote", "")), str(f.get("why", ""))
        if SUPPORTIVE.search(why) and not DISPUTE.search(why):
            out.append(f"'{q[:80]}' is called {f['kind']} but the reason says it is supported or appropriate")
        nq = _norm_text(q)
        if reader and nq and nq not in reader and overlap(nq, reader) < 0.5:
            out.append(f"'{q[:80]}' is not in the draft")
    counter = str(ans.get("counterargument") or "").strip()
    if ans.get("counter_relation") == "disputes" and not counter:
        out.append("counter_relation is 'disputes' but there is no counterargument")
    if ans.get("counter_relation") == "disputes" and argument and overlap(counter, argument) >= 0.4:
        out.append("the counterargument repeats the draft's own argument yet is said to dispute it")
    if defects and (ans.get("rubric") or {}).get("accuracy") == RUBRIC["accuracy"]:
        out.append(f"accuracy is {RUBRIC['accuracy']}/{RUBRIC['accuracy']} while {len(defects)} factual defect(s) "
                   "are reported")
    return out


def _norm_text(s: str) -> str:
    s = LINK.sub(r"\1", s).replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    return " ".join(re.sub(r"[^\w\s'.-]", " ", s.lower()).split())


TRUNCATED = re.compile(r"output truncated at max_tokens")


def _review_budget(lc: dict, name: str) -> dict:
    """providers.<name>.review_max_output_tokens: a review with claim checks is longer than a brief answer (W49 v2:
    the local model's review was cut off at its 4,000-token default and another reviewer decided instead)."""
    pc = lc["providers"][name]
    if not pc.get("review_max_output_tokens"):
        return lc
    return {**lc, "providers": {**lc["providers"], name: {**pc, "max_output_tokens": pc["review_max_output_tokens"]}}}


def review(pkg: dict, items: list[dict], cfg: dict, writer: str,
           routes: list[tuple[str, list[str] | None]] | None = None, fatal: re.Pattern | None = None) -> dict:
    """The reviewer call, on a model other than the author's: the first in the verify chain that answers (5 Dec: the
    first pick had reached its daily cap and the run crashed instead of trying the next). `routes` replaces the
    verify chain with an explicit, ordered list of (provider, models or None) - the Press desk's qualified final
    reviewers. Every attempt is recorded in RUN["review_attempts"]; when none answers usably, ReviewUnavailable. An
    error matching `fatal` stops at once (ReviewUnavailable) instead of handing the draft to the next reviewer."""
    from .verify import pick_verifier  # noqa: PLC0415
    draft = {k: v for k, v in pkg.items() if k != "linkedin"}
    user = (user_items(items) + "\n\n<draft>\n" + json.dumps(draft, ensure_ascii=False).replace("</", "<\\/")
            + "\n</draft>\n\n<recent>\n" + json.dumps(recent(), ensure_ascii=False) + "\n</recent>\n\nReview it.")
    ver = contract(cfg)
    system, meta = R.assemble("reviewer_v2" if ver == "v2" else "reviewer")
    lc = llm.any_json(cfg["llm"])
    wp, wm = RUN.get("writer_model") or (writer, None)
    wfam = family(lc, wp, wm) if wm else None
    if writer != "local" and llm.local_up(lc):
        os.environ["WF_LOCAL_OK"] = "1"         # the Mac's own model (a different model) may review this piece
    tried, ans, last = [writer], None, None
    attempts: list[dict] = []
    raws: list[dict] = []
    RUN["review_attempts"] = attempts
    RUN["review_raw"] = raws          # every answer in full, for the private review record (never logged)
    RUN["review_reused"] = None
    queue = list(routes) if routes is not None else None

    def nxt():
        if queue is None:
            n = pick_verifier(cfg, tried)
            return (n, None) if n else None
        return queue.pop(0) if queue else None
    while ans is None and (pick := nxt()):
        name, only = pick
        tried.append(name)
        label = f"{name}:{only[0]}" if only else name
        if name not in lc["providers"]:
            attempts.append({"reviewer": label, "reason": "not configured"})
            continue
        # independence: never the writer's model, even when another provider serves the same weights
        ok = [m for m in (only or _models(lc, name)) if not wfam or family(lc, name, m) != wfam]
        if RUN.get("writer_vendor") == "openai":    # a ChatGPT draft is never judged by an OpenAI model (option b)
            ok = [] if name == "openai" else [m for m in ok if not OPENAI_MODEL.search(m)]
        if not ok:
            log.info("reviewer %s skipped: it serves only the writer's model", name)
            attempts.append({"reviewer": label, "reason": "only the writer's model family"})
            continue
        try:
            text = None       # the except handler records the raw answer, if any
            k = responses.key("reviewer", name, ok, system, user)
            kept = responses.get(k, float(cfg["llm"].get("reuse_days", 7)))
            text = kept["text"] if kept else _call("reviewer", name, _review_budget(_pin(lc, name, ok), name),
                                                   system, meta, user, attempt=len(tried) - 1)
            got = parse_json(text)
            if (why := (_usable(got, pkg, items) if ver == "v2" else _usable_v1(got))):
                raise RuntimeError(why)
            ans = got
            if kept:          # the same reviewer, models, instructions and request: the stored answer, no new call
                attempts.append({"reviewer": label, "reason": f"answered (reused the stored review of {kept['at']})"})
                RUN["review_reused"] = kept["at"]
            else:
                responses.put(k, text, role="reviewer", provider=name, models=ok)
                attempts.append({"reviewer": label, "reason": "answered"})
            raws.append({"reviewer": label, "outcome": "reused" if kept else "answered", "raw": text})
        except Exception as e:  # noqa: BLE001  quota, timeout, malformed answer: try the next reviewer
            log.warning("reviewer %s failed: %s", name, str(e)[:160])
            attempts.append({"reviewer": label, "reason": str(e)[:600]})
            raws.append({"reviewer": label, "outcome": str(e)[:2000], "raw": text})
            last = e
            if fatal is not None and fatal.search(str(e)):
                raise ReviewUnavailable(attempts) from None
    if ans is None:
        if not attempts and last is None:
            attempts.append({"reviewer": "(none)", "reason": "no eligible reviewer is configured or has a key"})
        raise ReviewUnavailable(attempts)
    risk = ans.get("org_safety") or {}
    rubric = {k: (ans.get("rubric") or {}).get(k, 0) for k in RUBRIC}
    if ver == "v1":                                  # the original contract, unchanged except: nothing truncated
        return {"reviewer": cfg["llm"]["providers"].get(name, {}).get("label", name), "reviewer_provider": name,
                "reviewer_route": label, "contract": "v1",
                "thesis": str(ans.get("thesis") or "").strip(),
                "counterargument": str(ans.get("counterargument") or "").strip(),
                "counter_disputes_thesis": ans.get("counter_disputes_thesis") is True,
                "valid_when": str(ans.get("valid_when") or "").strip(),
                "findings": [], "evidence_issues": [{"quote": str(i.get("quote", "")), "why": str(i.get("why", ""))}
                                                    for i in ans.get("evidence_issues") or [] if isinstance(i, dict)],
                "repeats": str(ans.get("repeats") or "").strip(),
                "generic": [str(g)[:300] for g in ans.get("generic") or []][:10],
                "org_safety": {"flag": bool(risk.get("flag")), "why": str(risk.get("why") or "")[:600]},
                "revise": [str(r)[:600] for r in ans.get("revise") or []][:5],
                "rubric": rubric, "score": score(rubric)}
    findings = [{"quote": str(f.get("quote", "")), "kind": f["kind"], "evidence": str(f.get("evidence") or ""),
                 "why": str(f.get("why", ""))} for f in ans["findings"]]
    return {"reviewer": cfg["llm"]["providers"].get(name, {}).get("label", name), "reviewer_provider": name,
            "reviewer_route": label, "contract": "v2",
            "thesis": str(ans.get("thesis") or "").strip(),
            "counterargument": str(ans.get("counterargument") or "").strip(),
            "counter_relation": ans["counter_relation"], "counter_reason": str(ans.get("counter_reason") or ""),
            "counter_disputes_thesis": ans["counter_relation"] == "disputes",
            "valid_when": str(ans.get("valid_when") or "").strip(),
            "findings": findings,
            "evidence_issues": [f for f in findings if f["kind"] in DEFECTS],
            "repeats": str(ans.get("repeats") or "").strip(),
            "generic": [str(g)[:300] for g in ans.get("generic") or []][:10],
            "org_safety": {"flag": bool(risk.get("flag")), "why": str(risk.get("why") or "")[:600]},
            "revise": [str(r)[:600] for r in ans.get("revise") or []][:5],
            "rubric": rubric, "score": score(rubric)}


def build(series: str, items: list[dict], cfg: dict, position: str | None = None,
          arm: str = "A") -> tuple[dict, dict, list[str]]:
    """Outline (accepted by code), author from the outline, review, and at most one revision. Returns (package,
    review, notes on what the code changed)."""
    items = [it if it.get("id") else it | {"id": f"E{i}"} for i, it in enumerate(items, 1)]
    RUN["writer_model"] = None
    outline, strategist_by = plan(series, items, cfg, arm)
    pkg, writer = author(series, items, cfg, position, outline=outline)
    rev = review(pkg, items, cfg, writer)
    rev.update(writer=writer, calls=2, rewritten=False, outline=outline, arm=arm, strategist=strategist_by,
               format=outline.get("format"), flat=flat_signals(pkg, items))
    if not rev["counterargument"] or not rev["counter_disputes_thesis"]:
        # a revision cannot fix the reviewer's side: stop here rather than spend a third call
        raise SystemExit("editorial rejected: the review gave no genuinely opposing view (no false counterargument)")
    problems = check(pkg, items, bool(position), with_counter=False)
    rev["gates"] = gates(pkg, rev)
    if rev["score"] < REWRITE_BELOW or rev["gates"] or problems or rev["revise"]:
        weak = [k for k, top in RUBRIC.items() if score({k: rev["rubric"][k]}) < 0.75 * top]
        feedback = "\n".join(
            [f"- {p}" for p in problems] + [f"- hard gate: {g}" for g in rev["gates"]]
            + [f"- \"{i['quote']}\": {i['why']}" for i in rev["evidence_issues"]]
            + [f"- generic or repeated: \"{g}\"" for g in rev["generic"]]
            + [f"- {r}" for r in rev["revise"]]
            + ([f"- the reviewer scored it {rev['score']}/100; strengthen: {', '.join(weak) or 'all parts'}"]
               if rev["score"] < REWRITE_BELOW else [])
            + [f"- the strongest opposing view, to answer in your own words:\n{rev['counterargument']}"])
        pkg, _ = author(series, items, cfg, position, feedback=feedback, writer=writer, previous=pkg, outline=outline)
        rev.update(calls=3, rewritten=True)
    pkg["counterargument"] = rev["counterargument"]
    pkg["valid_when"] = rev["valid_when"]
    changed = drop_repeats(pkg) + scrub(pkg, items)
    rev["flat"] = flat_signals(pkg, items)
    rev["remaining"] = ([p for p in check(pkg, items, bool(position)) if not p.startswith("missing")]
                        + flat_problems(rev["flat"]))
    if (gone := missing(pkg)):
        raise SystemExit(f"editorial rejected: missing {', '.join(gone)} after the checks")
    return pkg, rev, changed


# ---- executive review (owner-approved paid reviewer, 5 Dec 2026) -----------------------------------------------
EXEC_PASS = int(_RUB["pass"])


def evidence_packet(md: str, items: list[dict]) -> list[dict]:
    """The sources the draft cites, as short excerpts: what the executive reviewer may check claims against."""
    used = set(URL.findall(md))
    return [{"title": it.get("title", ""), "url": it["url"], "tier": it.get("source_tier", ""),
             "excerpt": " ".join(str(it.get("text", "")).split())[:1200]}
            for it in items if it["url"] in used or any(r in used for r in it.get("refs") or [])][:10]


def executive_review(md: str, linkedin: str, evidence: list[dict], local: dict, cfg: dict) -> dict:
    """One call to the capped OpenAI reviewer. Never raises: an unavailable reviewer HOLDS the draft (no bypass).
    status: pass | fail | held | off."""
    pc = cfg["llm"]["providers"].get("openai")
    if not pc:
        return {"status": "off", "why": "no executive reviewer configured"}
    if not os.environ.get("OPENAI_API_KEY"):
        return {"status": "held", "why": "no OpenAI key (Keychain item openai-apikey)"}
    if (spent := llm.over_budget("openai", pc)):
        return {"status": "held", "why": f"monthly budget reached ({spent})"}
    findings = {k: local.get(k) for k in ("score", "gates", "remaining", "thesis")}
    system, meta = R.assemble("executive")             # fresh context: final text and evidence only (C2)
    user = ("<policy>\n" + R.text("editorial-qa/policy") + "\n</policy>\n\n<draft>\n" + md.replace("</", "<\\/") + "\n\n--- LinkedIn ---\n"
            + linkedin.replace("</", "<\\/") + "\n</draft>\n\n<evidence>\n"
            + json.dumps(evidence, ensure_ascii=False).replace("</", "<\\/") + "\n</evidence>\n\n<local_review>\n"
            + json.dumps(findings, ensure_ascii=False) + "\n</local_review>\n\nReview it.")
    try:
        k = responses.key("executive", "openai", [str(pc.get("model"))], system, user)
        kept = responses.get(k, float(cfg["llm"].get("reuse_days", 7)))
        text = kept["text"] if kept else _call("executive", "openai", llm.any_json(cfg["llm"]), system, meta, user)
        ans = parse_json(text)
        if not kept:                                     # a paid answer is never paid for twice
            responses.put(k, text, role="executive", provider="openai", models=[str(pc.get("model"))])
    except R.Hold:
        raise
    except Exception as e:  # noqa: BLE001  quota, network, malformed answer: hold, never pass
        return {"status": "held", "why": f"executive review did not complete ({str(e)[:160]})"}
    try:
        sc = max(0, min(100, int(float(ans.get("score", 0)))))
    except (TypeError, ValueError):
        sc = 0
    hard = [str(h)[:300] for h in ans.get("hard_failures") or [] if str(h).strip()][:10]
    return {"status": "pass" if not hard and sc >= EXEC_PASS else "fail", "score": sc, "hard_failures": hard,
            "claims": [c for c in ans.get("claims") or [] if isinstance(c, dict)][:20],
            "counterargument": str(ans.get("counterargument") or "")[:1500],
            "novel_insight": str(ans.get("novel_insight") or "")[:500],
            "edits": [str(e)[:300] for e in ans.get("edits") or []][:8],
            "model": pc.get("label", "openai")}


def exec_lines(ex: dict) -> str:
    if ex["status"] in ("held", "off", "blocked"):
        return f"Executive review: {ex['status'].upper()} - {ex['why']}"
    out = [f"Executive review ({ex['model']}): {ex['status'].upper()}, {ex['score']}/100 (pass at {EXEC_PASS})"]
    out += [f"  HARD FAILURE: {h}" for h in ex["hard_failures"]]
    unsupported = [c.get("claim", "") for c in ex["claims"] if c.get("supported") is False]
    out += [f"  unsupported: {c}" for c in unsupported[:3]]
    out += [f"  edit: {e}" for e in ex["edits"][:3]]
    return "\n".join(out)


EXEC_MAX_CALLS = 2
RUBRIC_VERSION = f"editorial-qa rubric v{_RUB.get('version', 1)}"


def _sha(text: str) -> str:
    return __import__("hashlib").sha256(text.encode()).hexdigest()


def _exec_feedback(ex: dict) -> str:
    return "\n".join([f"- hard failure: {h}" for h in ex["hard_failures"]]
                     + [f"- unsupported: {c.get('claim', '')}" for c in ex["claims"] if c.get("supported") is False][:5]
                     + [f"- {e}" for e in ex["edits"]]
                     + ["- Correct or remove every unsupported statement; add nothing the items do not say."])


def press_gate(pkg: dict, rev: dict, changed: list[str], items: list[dict], series: str, cfg: dict,
               position: str | None, today: date, kind: str = "press") -> tuple[str, str, list[dict]]:
    """Code checks first; only a clean draft reaches the paid executive review. On a fail, one executive-guided
    revision by the same author, the code checks again, then the exact final text is reviewed again. At most
    EXEC_MAX_CALLS calls and providers.openai.per_run_usd per run. Never raises for the reviewer's sake."""
    slug, md = to_markdown(pkg, series, today, rev, kind, position)
    rev.update(executive_calls=0, executive_cost=0.0)
    blocked = rev.get("remaining", []) + [f"hard gate: {g}" for g in rev.get("gates", [])]
    if blocked:
        rev["executive"] = {"status": "blocked", "why": "fix before the executive review: " + "; ".join(blocked[:3])}
        return slug, md, evidence_packet(md, items)
    pc = cfg["llm"]["providers"].get("openai") or {}
    cap = float(pc.get("per_run_usd", 0.20))
    start = llm.spent_this_month("openai", pc) if pc else 0.0

    def spent() -> float:
        return round(llm.spent_this_month("openai", pc) - start, 4) if pc else 0.0

    evidence = evidence_packet(md, items)
    ex = executive_review(md, pkg["linkedin"], evidence, rev, cfg)
    rev["executive_calls"] = int(ex["status"] in ("pass", "fail"))
    max_exec = EXEC_MAX_CALLS - (1 if rev.get("arm") == "B" else 0)   # C1: arm B spent a paid call on the outline
    if ex["status"] == "fail" and rev["executive_calls"] >= max_exec:
        ex["edits"] = ["no revision: this run's paid calls are used up (outline + one review)", *ex["edits"]][:8]
    if ex["status"] == "fail" and rev["executive_calls"] < max_exec:
        if spent() >= cap:
            ex["edits"] = [f"no revision: this run's executive spend reached ${cap:.2f}", *ex["edits"]][:8]
        else:
            new, _ = author(series, items, cfg, position, feedback=_exec_feedback(ex), writer=rev["writer"],
                            previous=pkg, outline=rev.get("outline"))
            new["counterargument"], new["valid_when"] = pkg["counterargument"], pkg.get("valid_when", "")
            changed += drop_repeats(new) + scrub(new, items)
            if (gone := missing(new)):
                raise SystemExit(f"editorial rejected: missing {', '.join(gone)} after the executive revision")
            pkg.clear()
            pkg.update(new)
            rev.update(calls=rev["calls"] + 1, exec_rewritten=True)
            rev["flat"] = flat_signals(pkg, items)
            rev["remaining"] = ([p for p in check(pkg, items, bool(position)) if not p.startswith("missing")]
                                + flat_problems(rev["flat"]))
            slug, md = to_markdown(pkg, series, today, rev, kind, position)
            evidence = evidence_packet(md, items)
            if rev["remaining"]:
                ex = {"status": "blocked", "why": "the executive revision failed the code checks: "
                                                  + "; ".join(rev["remaining"][:3])}
            elif spent() >= cap:
                ex = {"status": "held", "why": f"this run's executive spend reached ${cap:.2f}; re-run the review"}
            else:
                ex = executive_review(md, pkg["linkedin"], evidence, rev, cfg)   # the exact final text
                rev["executive_calls"] += int(ex["status"] in ("pass", "fail"))
    rev["executive"], rev["executive_cost"] = ex, spent()
    return slug, md, evidence


def _private(slug: str, what: str):
    return A.DRAFTS / f".{slug}.{what}"


# ---- output -------------------------------------------------------------------------------------------------
def to_markdown(pkg: dict, series: str, day: date, rev: dict, kind: str = "press",
                position: str | None = None) -> tuple[str, str]:
    """The site article. The LinkedIn version is kept apart (never in the public file)."""
    slug = f"{day}-{PREFIX[kind]}-{A.slugify(pkg['headline'])}"
    titles = {r["url"]: r.get("title") or r["url"] for r in pkg["references"]}
    fm = {"title": pkg["headline"], "date": day.isoformat(), "summary": " ".join(pkg["hook"].split()),
          "tlp": "CLEAR", "series": series, "content_type": "opinion" if kind == "press" else "technical",
          **({"format": rev["format"]} if rev.get("format") else {}),
          "thesis": " ".join(pkg["thesis"].split()), "tags": ["Press" if kind == "press" else "Expert Zone", series],
          "visual": {"kicker": series, "title": pkg["headline"][:60]},
          "status": [{"claim": e["claim"], "state": e["state"], "note": titles.get(e["url"], "")}
                     for e in pkg["evidence"]],
          "sources": [{"title": t, "url": u} for u, t in titles.items()],
          "drafted_by": f"{rev['writer']} (model), reviewed by {rev['reviewer']}, {A.PENDING}",
          "verdict_status": "owner" if position else "proposed"}
    v = pkg["verdict"]
    body = []
    for s in _sections(pkg):
        body += [f"## {str(s.get('heading') or '').strip() or 'The argument'}\n", s["markdown"].strip(), ""]
    other = pkg["counterargument"].strip() + (f"\n\n*Where that view is right:* {pkg['valid_when'].strip()}"
                                              if pkg.get("valid_when") else "")
    body += ["## The other side\n", other, "",
             "## Where this doesn't hold\n", pkg["limits"].strip(), "",
             "## What to do differently\n", *[f"- {r}" for r in pkg["recommendations"]], "",
             "## Architect's Verdict\n", v["position"].strip(), "", f"**Your view:** {v['question'].strip()}", ""]
    md = "---\n" + yaml.safe_dump(fm, sort_keys=False, allow_unicode=True, width=110) + "---\n\n" + "\n".join(body)
    return slug, md


def summary(pkg: dict, rev: dict, changed: list[str]) -> str:
    """One block for Telegram and for --dry-run: what the reviewer found and what the code changed."""
    parts = ", ".join(f"{k} {score({k: rev['rubric'][k]})}/{top}" for k, top in RUBRIC.items())
    words = _words(pkg)
    lines = [f"Reviewer score: {rev['score']}/100 (advisory) - {parts}",
             f"Model calls: {rev['calls']} ({'one revision' if rev['rewritten'] else 'no revision'}); "
             f"author {rev['writer']}, reviewer {rev['reviewer']}",
             f"Thesis (reviewer's reading): {rev['thesis'] or '(none)'}",
             *([f"Format: {rev['format']} (outline by {rev.get('strategist', '?')}, arm {rev.get('arm', 'A')})"]
               if rev.get("format") else []),
             *([f"Roundup check: {rev['flat']['attributed']} of {rev['flat']['paragraphs']} paragraphs report "
                f"sources in a row; {len(rev['flat']['copied'])} copied sentence(s)"] if rev.get("flat") else []),
             *([f"Executive calls: {rev['executive_calls']} (about ${rev.get('executive_cost', 0):.2f})"
                + (", one executive-guided revision" if rev.get("exec_rewritten") else "")]
               if "executive_calls" in rev else []),
             f"Length: {words} words in the argument"
             + ("" if 500 <= words <= 1300 else f" (asked for {WORDS[0]}-{WORDS[1]:,}; check)")]
    if rev["gates"]:
        lines.append("Hard gates raised by the review" + (" (sent back once)" if rev["rewritten"] else "") + ": "
                     + "; ".join(rev["gates"]))
    if rev["org_safety"]["flag"]:
        lines.append(f"EMPLOYER-SAFETY FLAG: {rev['org_safety']['why'] or 'check the framing'}")
    if changed:
        lines.append(f"Changed by the code before you see it: {len(changed)} (e.g. {changed[0]})")
    if rev.get("remaining"):
        lines.append("Still to check: " + "; ".join(rev["remaining"][:3]))
    return "\n".join(lines)


def record(slug: str, series: str, rev: dict, changed: list[str]) -> None:
    """The rubric and review per piece, kept privately on the Mac (four-week calibration)."""
    LOG.parent.mkdir(parents=True, exist_ok=True)
    row = {"t": datetime.now(timezone.utc).isoformat(timespec="seconds"), "slug": slug, "series": series,
           **{k: rev[k] for k in ("writer", "reviewer", "score", "rubric", "calls", "rewritten", "org_safety",
                                  "gates")},
           "executive": {k: (rev.get("executive") or {}).get(k) for k in ("status", "score", "model")},
           "issues": len(rev["evidence_issues"]), "changed": len(changed)}
    with LOG.open("a") as f:
        f.write(json.dumps(row) + "\n")


def _buttons(slug: str, md: str) -> list[list[tuple[str, str]]]:
    """Publish/Drop buttons: bound to the exact text once approvals carry a digest (v4.7 P1), else by id."""
    if hasattr(A, "buttons"):
        return A.buttons(slug, md)
    k = A.key(slug)
    return [[("Publish", f"no:{k}"), ("Drop", f"nd:{k}")]]


def notify(slug: str, md: str, rev: dict, pkg: dict, changed: list[str]) -> bool:
    fm = yaml.safe_load(md.split("---", 2)[1])
    verdict = md.split("## Architect's Verdict", 1)[1].strip()
    where = "Press" if "-press-" in slug else "Expert Zone"
    ex = rev.get("executive")
    if ex and ex["status"] != "pass" and ex["status"] != "off":
        # held or failed: no Publish button on any route (v4.9 review response: no bypass for a failed draft)
        msg = (f"{where} draft NOT READY ({fm['series']}): {fm['title']}\n\n{exec_lines(ex)}\n\n{summary(pkg, rev, changed)}"
               f"\n\nNothing can publish it until it passes. "
               + ("Re-run the review when the reviewer is back: " if ex["status"] == "held" else
                  "Fix and redraft, or drop it. To re-check after edits: ")
               + f"python -m digest.run editorial review {slug}")
        return A.telegram(msg, [[("Drop", f"nd:{A.key(slug) if hasattr(A, 'key') else A.handle_for(slug)}")]])
    msg = (f"{where} draft ({fm['series']}): {fm['title']}\n\n{fm['summary']}\n\n{summary(pkg, rev, changed)}\n\n"
           + (f"{exec_lines(ex)}\n\n" if ex else "") +
           f"VERDICT ({'yours' if fm['verdict_status'] == 'owner' else 'proposed; yours to approve or replace'}):\n"
           f"{verdict}\n\nPublish approves the site article exactly as drafted, with this verdict. To replace the "
           f"verdict first, on the Mac: python -m digest.run editorial verdict {slug} \"your position\"\n\n"
           f"LinkedIn version (approved separately, after the page is live):\n{pkg['linkedin']}\n\n"
           f"Full draft: ~/.watchfloor/notes/{slug}.md. Typed backup: /note ok {slug}")
    return A.telegram(msg, _buttons(slug, md))


def run(series: str, query: str | None = None, days: int = 7, dry: bool = False, today: date | None = None,
        position: str | None = None, kind: str = "press", any_topic: bool = False,
        arm: str | None = None) -> Path | None:
    if series not in SERIES:
        raise SystemExit(f"unknown series {series!r}; one of: {', '.join(SERIES)}")
    today = today or datetime.now(timezone.utc).date()
    RUN.update(id=f"{kind}-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{os.getpid()}", kind=kind)
    if R.check():                                # every role's mandatory assets load, or nothing runs
        raise R.Hold("; ".join(R.check()))
    if query is None and kind == "press" and not any_topic:
        query = PRESS_QUERY                      # AI security first (v4.9); --query or --any-topic override it
    items = pick_items(days, query, today)
    if not items:
        log.info("no collected items%s: no editorial", f" match {query!r}" if query else "")
        return None
    items = EV.select(items, today)              # one anchor (E1) and up to four supporting sources
    cfg = load_config()
    arm = arm or str((cfg.get("editorial") or {}).get("strategist_arm", "A")).upper()
    if arm not in ("A", "B") or (arm == "B" and kind != "press"):
        raise SystemExit(f"arm {arm!r}: A (free strategist) or B (GPT-5.5 strategist, Press only)")
    pkg, rev, changed = build(series, items, cfg, position, arm=arm)
    if kind == "press":                          # weekly Press: code checks, then the executive review
        slug, md, evidence = press_gate(pkg, rev, changed, items, series, cfg, position, today, kind)
    else:
        slug, md = to_markdown(pkg, series, today, rev, kind, position)
        evidence = evidence_packet(md, items)
    if dry:
        print(md)
        print("\n----- LinkedIn version (separate approval) -----\n" + pkg["linkedin"])
        print("\n----- Review -----\n" + summary(pkg, rev, changed)
              + (f"\n{exec_lines(rev['executive'])}" if rev.get("executive") else ""), file=sys.stderr)
        return None
    A.DRAFTS.mkdir(parents=True, exist_ok=True)
    f = A.DRAFTS / f"{slug}.md"
    f.write_text(md)
    (A.DRAFTS / f".{slug}.linkedin.txt").write_text(pkg["linkedin"])    # private; LinkedIn approval comes later
    _private(slug, "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False))   # for a later re-review
    _private(slug, "outline.json").write_text(json.dumps(rev.get("outline") or {}, ensure_ascii=False))
    ev_json = json.dumps(evidence, ensure_ascii=False)
    _private(slug, "review.json").write_text(json.dumps(
        {k: rev[k] for k in ("score", "rubric", "gates", "thesis", "remaining", "writer", "reviewer", "calls")}
        | {k: rev.get(k) for k in ("executive", "executive_calls", "executive_cost", "arm", "strategist", "format",
                                    "flat")}
        | {"evidence_ids": {it["id"]: it["url"] for it in items if it.get("id")}}
        | {"rubric_version": RUBRIC_VERSION, "draft_sha256": _sha(md), "evidence_sha256": _sha(ev_json)},
        ensure_ascii=False))
    A.drafts_store.push(slug, md)
    record(slug, series, rev, changed)
    log.info("editorial draft %s: score %d, %d call(s)", f.name, rev["score"], rev["calls"])
    notify(slug, md, rev, pkg, changed)
    return f


def rereview(slug: str) -> dict:
    """Run the executive review again on a saved draft (after the reviewer was unavailable, or after edits).
    On a pass, sends the normal Publish/Drop message bound to the exact text; otherwise reports why not."""
    f = A.DRAFTS / f"{slug}.md"
    if not A.SLUG_RE.fullmatch(slug) or not f.exists():
        raise SystemExit(f"no editorial draft {slug}")
    md = f.read_text()
    li_f, ev_f, rv_f = _private(slug, "linkedin.txt"), _private(slug, "evidence.json"), _private(slug, "review.json")
    local = json.loads(rv_f.read_text()) if rv_f.exists() else {}
    ex = executive_review(md, li_f.read_text() if li_f.exists() else "",
                          json.loads(ev_f.read_text()) if ev_f.exists() else [], local, load_config())
    local["executive"] = ex
    local["draft_sha256"] = _sha(md)
    local["rubric_version"] = RUBRIC_VERSION
    rv_f.write_text(json.dumps(local, ensure_ascii=False))
    title = yaml.safe_load(md.split("---", 2)[1])["title"]
    if ex["status"] == "pass":
        A.telegram(f"Executive review passed: {title}\n\n{exec_lines(ex)}\n\nPublish approves the article exactly as "
                   f"reviewed. Typed backup: /note ok {slug}", _buttons(slug, md))
    else:
        A.telegram(f"Still NOT READY: {title}\n\n{exec_lines(ex)}\n\nNothing can publish it until it passes.")
    return ex


def set_verdict(slug: str, position: str, question: str | None = None) -> Path:
    """Replace the proposed verdict with the owner's own words (and optionally the question); still a draft."""
    if not A.SLUG_RE.fullmatch(slug) or not any(f"-{p}-" in slug for p in PREFIX.values()):
        raise SystemExit(f"not an editorial draft id: {slug}")
    f = A.DRAFTS / f"{slug}.md"
    if not f.exists():
        raise SystemExit(f"no draft {slug}")
    md = f.read_text()
    head, rest = md.split("## Architect's Verdict", 1)
    old_q = re.search(r"\*\*Your view:\*\* (.+)", rest)
    q = (question or (old_q[1] if old_q else "")).strip()
    if (m := A.BANNED.search(f"{position} {q}")):
        raise SystemExit(f"banned word in the verdict: {m[0]}")
    md = head + f"## Architect's Verdict\n\n{position.strip()}\n\n**Your view:** {q}\n"
    md = md.replace("verdict_status: proposed", "verdict_status: owner")
    f.write_text(md)
    A.drafts_store.push(slug, md)
    if f"-{PREFIX['press']}-" in slug and "openai" in load_config()["llm"]["providers"]:
        rereview(slug)                        # changed text: the executive review runs again before any Publish
        return f
    title = yaml.safe_load(md.split("---", 2)[1])["title"]
    A.telegram(f"Verdict replaced: {title}\n\nYOUR VERDICT:\n{position.strip()}\n\nYour view: {q}\n\n"
               f"Publish approves the piece with this verdict. Typed backup: /note ok {slug}", _buttons(slug, md))
    return f


def internal_press_enabled() -> bool:
    return bool(((load_config().get("editorial") or {}).get("internal_press") or {}).get("enabled"))


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draft")
    d.add_argument("--series", required=True, choices=SERIES)
    d.add_argument("--query", help="regex over title and text; Press defaults to AI security topics")
    d.add_argument("--any-topic", action="store_true", help="Press: no topic filter")
    d.add_argument("--arm", choices=["A", "B"], help="outline by the free chain (A) or GPT-5.5 (B, Press only)")
    d.add_argument("--days", type=int, default=7)
    d.add_argument("--position", help="your one-line thesis; the verdict is then written in your voice")
    d.add_argument("--kind", choices=list(PREFIX), default="press", help="press: opinion; expert: technical guide")
    d.add_argument("--dry-run", action="store_true")
    d.add_argument("--benchmark", action="store_true", help="Press only: run the internal writer as a comparison "
                                                             "(printed, never offered or published)")
    r = sub.add_parser("review", help="re-run the executive review on a saved draft")
    r.add_argument("id")
    v = sub.add_parser("verdict")
    v.add_argument("id")
    v.add_argument("position")
    v.add_argument("--question")
    a = ap.parse_args(argv)
    if a.cmd == "verdict":
        print(set_verdict(a.id, a.position, a.question))
        return
    if a.cmd == "review":
        print(exec_lines(rereview(a.id)))
        return
    if a.kind == "press" and not internal_press_enabled():
        # The weekly Press series is written by ChatGPT through the desk (press_desk, handoff). The internal writer
        # stays available as a benchmark: printed, never offered for approval or published.
        if not a.benchmark:
            raise SystemExit("internal Press generation is off (editorial.internal_press.enabled: false): ChatGPT "
                             "writes The Architect's Perspective. Use --benchmark to run it as a comparison.")
        a.dry_run = True
    try:
        run(a.series, a.query, a.days, a.dry_run, position=a.position, kind=a.kind, any_topic=a.any_topic,
            arm=a.arm)
    except (Exception, SystemExit) as e:  # noqa: BLE001  a failed draft must reach the owner
        if isinstance(e, SystemExit) and e.code in (0, None):
            raise
        if not a.dry_run:
            A.notify_failure(f"editorial ({a.series})", e)
        raise


if __name__ == "__main__":
    main()
