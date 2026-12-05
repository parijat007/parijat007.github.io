"""Expert Zone editorials (plan v4.6-5a): a challenge-led piece in nine fixed parts, written from the brief's
collected sources, argued against by a second model, and published only with the owner's yes.

    python -m digest.editorial draft --series "Security Mythbusters" [--query REGEX] [--days 7] [--dry-run]
    python -m digest.editorial verdict ID "your position" [--question "..."]   # replace the proposed verdict
    python -m digest.run editorial draft ...                                   # the same, with the Mac's keys

The nine parts: headline, hook, the assumption challenged, evidence, analysis, the Devil's Advocate
counterargument, practical recommendations, the Architect's Verdict (with a discussion question), references.

Two model calls normally, three at most:
1. The author model writes eight parts from the collected items only (no counterargument).
2. A different model (the verifier chain, never the author) writes the strongest legitimate counterargument,
   lists unsupported or overstated statements, flags employer risk, and scores a five-part rubric (0-100).
3. Only if the score is under 80 or the code checks or the reviewer found problems: one rewrite by the author.
The score is advisory: facts, sources, employer safety and the owner's approval are the gates.

The verdict is the owner's position: the model only proposes one, marked verdict_status: proposed. Publishing
(the Publish button or /note ok ID) approves the exact text shown in Telegram; to change it, run `verdict`.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import re
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from . import ai_notes as A
from . import llm
from .config import load_config
from .post_judge import tokens
from .render import CAN_CONFIRM, ground_facts, parse_json

log = logging.getLogger("digest.editorial")
LOG = Path(os.environ.get("WF_EDITORIAL_LOG", Path.home() / ".watchfloor" / "editorial.jsonl"))

TUESDAY = "Incident to Architecture"
THURSDAY = ["Security Mythbusters", "The Uncomfortable Question", "Agentic AI Security", "Beyond Compliance",
            "Detection Engineering", "The CISO Dilemma"]
SERIES = [TUESDAY, *THURSDAY]
FIELDS = ["headline", "hook", "assumption", "evidence", "analysis", "counterargument", "recommendations",
          "verdict", "references"]
RUBRIC = ["challenge", "evidence", "counterargument", "recommendations", "clarity"]   # 0-20 each
REWRITE_BELOW = 80
FIRST_PERSON = re.compile(r"\b(I|I'm|I've|I'd|me|my|mine)\b")
PREFIX = "ez"

AUTHOR = """You are a senior security architect writing a challenge-led editorial for practitioners, in the
series "{series}". It challenges one common assumption, using ONLY the items in <items> as evidence.

Rules:
- Never add a fact, number, CVE, version, product, date or name that is not in the items.
- Evidence: each entry is one claim with the url of the item that makes it, copied exactly. A claim is
  "confirmed" only if an authority or vendor item states it; otherwise "reported". Keep every caveat.
- Analysis is your inference from the evidence: say what it means for architecture and detection, and do not
  present inference as fact.
- No first person (I, me, my): the author's own experience is added only by the author.
- Frame the assumption industry-wide. Never name, describe or hint at any organization the author works for,
  and never criticize a named organization beyond what an item reports.
- The verdict is a proposed position for the author to approve or replace: one to three plain sentences, and
  one open discussion question that a practitioner could answer from experience.
- Voice: confident, specific, plain. No hype, no emojis, no rhetorical questions outside the discussion question.
  Never use: landscape, delve, elevate, paradigm, testament, substrate, furthermore, moreover, in conclusion.

Return JSON only:
{{"headline": "<under 90 characters; names the assumption it challenges>",
 "hook": "<two sentences: why a defender should read on>",
 "assumption": "<one paragraph: the belief being challenged and why people hold it>",
 "evidence": [{{"claim": "<one claim>", "state": "confirmed|reported", "url": "<item url>"}}],
 "analysis": "<two to four paragraphs of markdown>",
 "recommendations": ["<a concrete step a team can take>", "..."],
 "verdict": {{"position": "<proposed position>", "question": "<one discussion question>"}},
 "references": [{{"title": "<item title>", "url": "<item url>"}}]}}"""

REVIEWER = """You are the Devil's Advocate and the last reviewer of an editorial before it goes out under a
practitioner's name. You receive the ITEMS (the only allowed evidence) and the DRAFT.

1. Write the strongest legitimate counterargument to the draft's position: the case a thoughtful, experienced
   practitioner would make against it. One or two paragraphs. Use no fact, number or name that is not in the
   items or the draft; general engineering reasoning is fine. Never a straw man.
2. List every statement in the draft that the items do not support, or that overstates them.
3. Flag employer risk: true if the draft could be read as describing a specific organization's internal
   systems, incidents or leadership, or if its topic (leadership, accountability) needs the author's own
   framing before it is safe to publish.
4. Score the draft, each 0-20: challenge (a real, specific assumption is challenged), evidence (claims are
   sourced and carry their caveats), counterargument (the draft's position survives your counterargument),
   recommendations (concrete and practical), clarity (plain, specific, no filler).

Return JSON only:
{"counterargument": "<markdown>",
 "issues": [{"quote": "<exact words from the draft>", "why": "<what the items actually say>"}],
 "employer_risk": {"flag": false, "why": ""},
 "rubric": {"challenge": 0, "evidence": 0, "counterargument": 0, "recommendations": 0, "clarity": 0}}"""


# ---- inputs -------------------------------------------------------------------------------------------------
def pick_items(days: int, query: str | None, today: date | None = None) -> list[dict]:
    """The brief's collected items from the last `days` days, matching `query` if given, best sources first."""
    items = A.load_items(days, today)
    if query:
        rx = re.compile(query, re.I)
        items = [it for it in items if rx.search(f"{it.get('title', '')} {str(it.get('text', ''))[:1500]}")]
    rank = {"authority": 0, "vendor": 1, "research": 2, "press": 3}
    items = [it for it in items if it.get("source_type") != "github_repo"]
    return sorted(items, key=lambda it: rank.get(it.get("source_tier"), 4))[:12]


def _known(items: list[dict]) -> set[str]:
    return tokens(json.dumps(items, ensure_ascii=False))


def _allowed(items: list[dict]) -> set[str]:
    return {it["url"] for it in items} | {r for it in items for r in it.get("refs") or []}


def _text(pkg: dict) -> str:
    """Every word of the package that a reader sees (urls excluded)."""
    v = pkg.get("verdict") or {}
    parts = [pkg.get("headline"), pkg.get("hook"), pkg.get("assumption"), pkg.get("analysis"),
             pkg.get("counterargument"), v.get("position"), v.get("question"),
             *[e.get("claim") for e in pkg.get("evidence") or [] if isinstance(e, dict)],
             *[r for r in pkg.get("recommendations") or [] if isinstance(r, str)]]
    return "\n".join(str(p) for p in parts if p)


# ---- checks -------------------------------------------------------------------------------------------------
def missing(pkg: dict, with_counter: bool = True) -> list[str]:
    """Mandatory parts that are absent or empty."""
    out = [f for f in ("headline", "hook", "assumption", "analysis") if not str(pkg.get(f) or "").strip()]
    if with_counter and not str(pkg.get("counterargument") or "").strip():
        out.append("counterargument")
    if not [e for e in pkg.get("evidence") or [] if isinstance(e, dict) and e.get("claim") and e.get("url")]:
        out.append("evidence")
    if len([r for r in pkg.get("recommendations") or [] if isinstance(r, str) and r.strip()]) < 2:
        out.append("recommendations (at least two)")
    v = pkg.get("verdict") or {}
    if not (str(v.get("position") or "").strip() and str(v.get("question") or "").strip()):
        out.append("verdict (position and question)")
    if not [r for r in pkg.get("references") or [] if isinstance(r, dict) and r.get("url")]:
        out.append("references")
    return out


def check(pkg: dict, items: list[dict], with_counter: bool = True) -> list[str]:
    """Problems the code can see: missing parts, sources not collected, unbacked "confirmed", figures not in the
    items, banned words, first person."""
    allowed, by_url = _allowed(items), {it["url"]: it for it in items}
    problems = [f"missing: {m}" for m in missing(pkg, with_counter)]
    for r in pkg.get("references") or []:
        if isinstance(r, dict) and r.get("url") not in allowed:
            problems.append(f"reference not among the items, remove it: {r.get('url')}")
    for e in pkg.get("evidence") or []:
        if not isinstance(e, dict):
            continue
        if e.get("url") not in allowed:
            problems.append(f"evidence url not among the items: {e.get('url')}")
        elif e.get("state") == "confirmed":
            it = by_url.get(e["url"], {})
            if not (it.get("source_tier") in CAN_CONFIRM or it.get("kev")):
                problems.append(f"'{e.get('claim')}' is marked confirmed but its source is not an authority or vendor")
    text = _text(pkg)
    for t in sorted(tokens(text) - _known(items)):
        problems.append(f"{t} is not in the items: remove it or the sentence carrying it")
    if (m := A.BANNED.search(text)):
        problems.append(f"banned word: {m[0]}")
    if (m := FIRST_PERSON.search(text)):
        problems.append(f"first person ('{m[0]}'): the author adds personal experience, not the model")
    return problems


def _ground(text: str, known: set[str]) -> tuple[str, list[str]]:
    e = {"summary": text or "", "headline": ""}
    notes = ground_facts(e, known)
    return e["summary"] or "", notes


def scrub(pkg: dict, items: list[dict]) -> list[str]:
    """Last line of defence, as for AI notes: drop uncollected sources, downgrade unbacked "confirmed", and remove
    any sentence still carrying a figure that is not in the items."""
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
    for f in ("hook", "assumption", "analysis", "counterargument"):
        pkg[f], n = _ground(str(pkg.get(f) or ""), known)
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
    """The rubric total, each part clamped to 0-20 in code (a model's own total is not trusted)."""
    total = 0
    for k in RUBRIC:
        try:
            total += max(0, min(20, int(float((rubric or {}).get(k, 0)))))
        except (TypeError, ValueError):
            pass
    return total


# ---- model calls --------------------------------------------------------------------------------------------
def _items_block(items: list[dict]) -> str:
    return A._user(items)  # noqa: SLF001  same item format the AI notes use


def author(series: str, items: list[dict], cfg: dict, feedback: str = "", writer: str | None = None,
           previous: dict | None = None) -> tuple[dict, str]:
    """One author call (the first model in the job's chain that answers), or a rewrite by the same model."""
    lc = llm.any_json(cfg["llm"])
    system, user = AUTHOR.format(series=series), _items_block(items)
    if feedback:
        user += ("\n\nAn editor sent your draft back. Fix every point, keep what is right, and return the whole "
                 f"JSON again (without a counterargument):\n{feedback}\n\n<previous>\n"
                 + json.dumps({k: v for k, v in (previous or {}).items() if k != "counterargument"}, ensure_ascii=False)
                 + "\n</previous>")
    last = None
    for name in ([writer] if writer else llm.chain(lc)):
        if name == "local" and not llm.local_up(lc):
            continue
        try:
            pkg = parse_json(llm.complete(name, lc, system, user))
            if not isinstance(pkg, dict) or not pkg.get("headline"):
                raise RuntimeError("no headline in the answer")
            return pkg, name
        except Exception as e:  # noqa: BLE001
            last = e
            log.warning("author %s failed: %s", name, str(e)[:200])
    raise SystemExit(f"no model produced an editorial ({last})")


def review(pkg: dict, items: list[dict], cfg: dict, writer: str) -> dict:
    """The Devil's Advocate call, on a model other than the author's."""
    from .verify import pick_verifier  # noqa: PLC0415
    name = pick_verifier(cfg, writer)
    if not name:
        raise SystemExit("no second model for the Devil's Advocate review: the editorial needs one")
    user = (_items_block(items) + "\n\n<draft>\n" + json.dumps(pkg, ensure_ascii=False).replace("</", "<\\/")
            + "\n</draft>\n\nReview the draft.")
    ans = parse_json(llm.complete(name, llm.any_json(cfg["llm"]), REVIEWER, user))
    risk = ans.get("employer_risk") or {}
    return {"reviewer": cfg["llm"]["providers"].get(name, {}).get("label", name),
            "counterargument": str(ans.get("counterargument") or "").strip(),
            "issues": [{"quote": str(i.get("quote", ""))[:200], "why": str(i.get("why", ""))[:300]}
                       for i in ans.get("issues") or [] if isinstance(i, dict)],
            "employer_risk": {"flag": bool(risk.get("flag")), "why": str(risk.get("why") or "")[:300]},
            "rubric": {k: (ans.get("rubric") or {}).get(k, 0) for k in RUBRIC},
            "score": score(ans.get("rubric") or {})}


def build(series: str, items: list[dict], cfg: dict) -> tuple[dict, dict, list[str]]:
    """Author, review, and at most one rewrite. Returns (package, review, notes on what the code removed)."""
    pkg, writer = author(series, items, cfg)
    rev = review(pkg, items, cfg, writer)
    rev.update(writer=writer, calls=2, rewritten=False)
    problems = check(pkg, items, with_counter=False)
    if rev["score"] < REWRITE_BELOW or problems or rev["issues"]:
        feedback = "\n".join(
            [f"- {p}" for p in problems]
            + [f"- \"{i['quote']}\": {i['why']}" for i in rev["issues"]]
            + ([f"- the reviewer scored it {rev['score']}/100: strengthen the weakest parts "
                f"({', '.join(k for k in RUBRIC if score({k: rev['rubric'][k]}) < 16) or 'all'})"]
               if rev["score"] < REWRITE_BELOW else [])
            + [f"- answer this counterargument in the analysis where the evidence allows:\n{rev['counterargument']}"])
        pkg, _ = author(series, items, cfg, feedback=feedback, writer=writer, previous=pkg)
        rev.update(calls=3, rewritten=True)
    pkg["counterargument"] = rev["counterargument"]
    removed = scrub(pkg, items)
    if (gone := missing(pkg)):
        raise SystemExit(f"editorial rejected: missing {', '.join(gone)} after the checks")
    return pkg, rev, removed


# ---- output -------------------------------------------------------------------------------------------------
def to_markdown(pkg: dict, series: str, day: date, rev: dict, by_url: dict | None = None) -> tuple[str, str]:
    by_url = by_url or {}
    slug = f"{day}-{PREFIX}-{A.slugify(pkg['headline'])}"
    titles = {r["url"]: r.get("title") or r["url"] for r in pkg["references"]}
    fm = {"title": pkg["headline"], "date": day.isoformat(), "summary": " ".join(pkg["hook"].split()),
          "tlp": "CLEAR", "series": series, "tags": ["Expert Zone", series],
          "visual": {"kicker": series, "title": pkg["headline"][:60]},
          "sources": [{"title": t, "url": u} for u, t in titles.items()],
          "drafted_by": f"{rev['writer']} (model), counterargument by {rev['reviewer']}, approved by the owner",
          "verdict_status": "proposed"}
    ev = []
    for e in pkg["evidence"]:
        src = titles.get(e["url"]) or (by_url.get(e["url"]) or {}).get("title") or "source"
        ev.append(f"- {e['claim']} ({e['state'].capitalize()}: [{src}]({e['url']}))")
    v = pkg["verdict"]
    body = [
        "## The assumption\n", pkg["assumption"].strip(), "",
        "## What the evidence shows\n", *ev, "",
        "## Analysis\n", "*AI-drafted analysis of the evidence above, reviewed and approved by the author.*\n",
        pkg["analysis"].strip(), "",
        "## The strongest counterargument\n", pkg["counterargument"].strip(), "",
        "## What to do\n", *[f"- {r}" for r in pkg["recommendations"]], "",
        "## Architect's Verdict\n", v["position"].strip(), "", f"**Your view:** {v['question'].strip()}", "",
    ]
    md = "---\n" + yaml.safe_dump(fm, sort_keys=False, allow_unicode=True, width=110) + "---\n\n" + "\n".join(body)
    return slug, md


def record(slug: str, series: str, rev: dict, removed: list[str]) -> None:
    """The rubric and review per piece, kept privately on the Mac (shared memory comes in 5b)."""
    LOG.parent.mkdir(parents=True, exist_ok=True)
    row = {"t": datetime.now(timezone.utc).isoformat(timespec="seconds"), "slug": slug, "series": series,
           **{k: rev[k] for k in ("writer", "reviewer", "score", "rubric", "calls", "rewritten", "employer_risk")},
           "issues": len(rev["issues"]), "removed": len(removed)}
    with LOG.open("a") as f:
        f.write(json.dumps(row) + "\n")


def notify(slug: str, md: str, rev: dict, removed: list[str]) -> bool:
    fm = yaml.safe_load(md.split("---", 2)[1])
    verdict = md.split("## Architect's Verdict", 1)[1].strip()
    risk = rev["employer_risk"]
    msg = (f"Expert Zone draft ({fm['series']}): {fm['title']}\n\n{fm['summary']}\n\n"
           f"Reviewer score: {rev['score']}/100 (advisory{', after one rewrite' if rev['rewritten'] else ''}). "
           f"Model calls: {rev['calls']}.\n"
           + (f"EMPLOYER-SAFETY FLAG: {risk['why'] or 'check the framing'}\n" if risk["flag"] else "")
           + (f"Removed before you see it: {len(removed)} item(s) the sources do not support.\n" if removed else "")
           + f"\nPROPOSED VERDICT (yours to approve or replace):\n{verdict}\n\n"
           f"Publish approves this verdict exactly as shown. To replace it first, on the Mac:\n"
           f"python -m digest.run editorial verdict {slug} \"your position\"\n\n"
           f"Full draft: ~/.watchfloor/notes/{slug}.md. Typed backup: /note ok {slug}")
    k = A.key(slug)
    return A.telegram(msg, [[("Publish", f"no:{k}"), ("Drop", f"nd:{k}")]])


def run(series: str, query: str | None = None, days: int = 7, dry: bool = False,
        today: date | None = None) -> Path | None:
    if series not in SERIES:
        raise SystemExit(f"unknown series {series!r}; one of: {', '.join(SERIES)}")
    today = today or datetime.now(timezone.utc).date()
    items = pick_items(days, query, today)
    if not items:
        log.info("no collected items%s: no editorial", f" match {query!r}" if query else "")
        return None
    pkg, rev, removed = build(series, items, load_config())
    slug, md = to_markdown(pkg, series, today, rev, {it["url"]: it for it in items})
    if dry:
        print(md)
        return None
    A.DRAFTS.mkdir(parents=True, exist_ok=True)
    f = A.DRAFTS / f"{slug}.md"
    f.write_text(md)
    A.drafts_store.push(slug, md)
    record(slug, series, rev, removed)
    log.info("editorial draft %s: score %d, %d call(s)", f.name, rev["score"], rev["calls"])
    notify(slug, md, rev, removed)
    return f


def set_verdict(slug: str, position: str, question: str | None = None) -> Path:
    """Replace the proposed verdict with the owner's own words (and optionally the question); still a draft."""
    if not A.SLUG_RE.fullmatch(slug) or f"-{PREFIX}-" not in slug:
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
    title = yaml.safe_load(md.split("---", 2)[1])["title"]
    k = A.key(slug)
    A.telegram(f"Verdict replaced: {title}\n\nYOUR VERDICT:\n{position.strip()}\n\nYour view: {q}\n\n"
               f"Publish approves the piece with this verdict. Typed backup: /note ok {slug}",
               [[("Publish", f"no:{k}"), ("Drop", f"nd:{k}")]])
    return f


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draft")
    d.add_argument("--series", required=True, choices=SERIES)
    d.add_argument("--query")
    d.add_argument("--days", type=int, default=7)
    d.add_argument("--dry-run", action="store_true")
    v = sub.add_parser("verdict")
    v.add_argument("id")
    v.add_argument("position")
    v.add_argument("--question")
    a = ap.parse_args()
    if a.cmd == "verdict":
        print(set_verdict(a.id, a.position, a.question))
        return
    try:
        run(a.series, a.query, a.days, a.dry_run)
    except (Exception, SystemExit) as e:  # noqa: BLE001  a failed draft must reach the owner
        if isinstance(e, SystemExit) and e.code in (0, None):
            raise
        if not a.dry_run:
            A.notify_failure(f"Expert Zone editorial ({a.series})", e)
        raise


if __name__ == "__main__":
    main()
