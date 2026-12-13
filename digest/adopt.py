"""Adopt an externally finished editorial (The Architect's Perspective, written by ChatGPT, reviewed by Gemini) for
publication without changing a word of it (7 Dec, Issue 001).

    python -m digest.adopt stage FILE.md [--external-review REVIEW.md] [--date YYYY-MM-DD]
    python -m digest.adopt status SLUG

FILE.md is the editorial converted word for word from the author's document (front matter: schema, series,
issue_no, headline, source document and its SHA-256; sections: ## Article, ## LinkedIn, ## Source ledger).

Stage does, in order, and stops at the first failure (nothing is offered for approval):
1. Evidence: every Source ledger URL is fetched over HTTPS from editorial.primary_hosts and stored with its
   provenance (retrieval time, page date, HTTP status, page hash); instruction-like sentences are removed.
2. Deterministic checks: the same code checks as a desk import (figures, dates, versions and CVEs against the
   evidence; false attribution; banned words; first person; links only to ledger sources; LinkedIn rules), on the
   exact text. Advisory readability notes are recorded, never applied.
3. Independent review: the qualified non-OpenAI reviewer chosen for the series (editorial.series.reviewer,
   Gemini) reviews this exact text through Watchfloor's own route; its decision is binding. An owner-supplied
   external review is stored verbatim with its hash and reconciled with Watchfloor's score (a perfect score, a
   swing of more than 15 points or a different verdict is flagged); it never replaces Watchfloor's review.
4. Staging: the page under Press with its canonical URL; the LinkedIn companion with the URL placeholder
   replaced by that URL (the only change, and it is recorded); the review record bound to the page's exact text.
5. Telegram: both are shown together with Publish / Drop. Publishing the page and posting LinkedIn stay two
   approvals; each destination gets its own receipt (digest.receipts).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import yaml

from . import ai_notes as A
from . import editorial as E
from . import press_desk as D
from . import primary, readability, receipts
from .config import load_config
from .render import note_url

SCHEMA = "watchfloor-external-editorial/1"
PLACEHOLDER = re.compile(r"\\?\[CANONICAL_PRESS_URL\\?\]")
LEDGER_ROW = re.compile(r"^(E\d+)\s*[\u2014-]+\s*(.+?)\[Source\]\((https://[^)\s]+)\)", re.M | re.S)
NAMES = {"content.govdelivery.com": "CISA", "www.cisa.gov": "CISA", "www.nist.gov": "NIST", "nvd.nist.gov": "NIST",
         "genai.owasp.org": "OWASP", "nj.gov": "New Jersey", "www.dol.gov": "U.S. Department of Labor",
         "www.ssa.gov": "Social Security Administration", "www.whitehouse.gov": "White House",
         "apnews.com": "Associated Press"}     # the publisher's name, so the attribution check can test "CISA reports ..."
TIERS = {"content.govdelivery.com": "authority", "www.cisa.gov": "authority", "www.nist.gov": "authority",
         "nvd.nist.gov": "authority", "genai.owasp.org": "standard", "nj.gov": "authority", "www.dol.gov": "authority",
         "www.ssa.gov": "authority", "www.whitehouse.gov": "authority"}


def sha(text: str | bytes) -> str:
    return hashlib.sha256(text if isinstance(text, bytes) else text.encode()).hexdigest()


def parse(text: str) -> tuple[dict, dict[str, str]]:
    if not text.startswith("---\n"):
        raise SystemExit("the file must start with its --- front matter")
    head, body = text[4:].split("\n---\n", 1)
    fm = yaml.safe_load(head) or {}
    secs, cur = {}, None
    for line in body.splitlines():
        m = re.match(r"^## (Article|LinkedIn|Source ledger)\s*$", line)
        if m:
            cur = m[1]
            secs[cur] = []
        elif cur:
            secs[cur].append(line)
    return fm, {k: "\n".join(v).strip() for k, v in secs.items()}


def ledger(md: str) -> list[dict]:
    rows = []
    for m in LEDGER_ROW.finditer(md):
        rows.append({"id": m[1], "note": " ".join(m[2].split()), "url": m[3]})
    return rows


def structure_problems(fm: dict, secs: dict, rows: list[dict]) -> list[str]:
    out = []
    if fm.get("schema") != SCHEMA:
        out.append(f"front matter schema must be {SCHEMA}")
    for k in ("series", "issue_no", "headline", "source_document_sha256"):
        if not fm.get(k):
            out.append(f"front matter {k} is missing")
    for s in ("Article", "LinkedIn", "Source ledger"):
        if not secs.get(s):
            out.append(f"section ## {s} is missing or empty")
    if not rows:
        out.append("the Source ledger lists no sources (E1 ... [Source](https://...))")
    linked = {u for _, u in E.LINK.findall(secs.get("Article", ""))}
    for u in sorted(linked - {r["url"] for r in rows}):
        out.append(f"the article links {u}, which is not in the Source ledger")
    if D.SECRET.search("\n".join(secs.values())) or D.UNSAFE.search("\n".join(secs.values())):
        out.append("the file contains a key-like string or raw HTML")
    return out


def evidence(rows: list[dict], cfg: dict) -> list[dict]:
    """Each ledger source fetched in full, with provenance; a source that cannot be fetched stops staging."""
    hosts = (cfg.get("editorial") or {}).get("primary_hosts") or []
    out, bad = [], []
    for r in rows:
        got = primary.fetch(r["url"], hosts, 20000)
        if "error" in got:
            bad.append(f"{r['id']} {r['url']}: {got['error']}")
            continue
        host = urlparse(r["url"]).hostname
        tier = "press" if host in primary.SECONDARY_HOSTS else TIERS.get(host, "research")
        if tier == "press" and r["id"] == "E1":
            bad.append(f"{r['id']} {host}: secondary reporting cannot anchor an editorial")
            continue
        out.append({"id": r["id"], "role": "anchor" if r["id"] == "E1" else "supporting", "url": r["url"],
                    "title": r["note"][:120], "source": NAMES.get(host, host), "source_name": NAMES.get(host, host),
                    "tier": tier, "source_tier": tier,
                    "text": got["text"], "retrieval": "secondary" if tier == "press" else "primary",
                    "retrieved_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
                   | {k: got.get(k) for k in ("final_url", "http_status", "content_type", "last_modified",
                                              "page_published", "source_sha256", "redacted")})
    if bad:
        raise SystemExit("HOLD: sources could not be fetched, so the facts cannot be verified:\n- " + "\n- ".join(bad))
    return out


def package(fm: dict, secs: dict, items: list[dict]) -> dict:
    """The editorial as the code checks read it. The LinkedIn version is checked with its URL placeholder line
    removed: the page link is the desk's to add (E.check: 'no links; the page link is added at approval')."""
    art = secs["Article"]
    sections, head, buf = [], "", []
    for line in art.splitlines():
        if (m := re.match(r"^###\s+(.+)$", line)):
            if "".join(buf).strip():
                sections.append({"heading": head, "markdown": "\n".join(buf).strip()})
            head, buf = m[1].strip(), []
        else:
            buf.append(line)
    if "".join(buf).strip():
        sections.append({"heading": head, "markdown": "\n".join(buf).strip()})
    li = "\n".join(x for x in secs["LinkedIn"].splitlines() if not PLACEHOLDER.search(x)).strip()
    return {"headline": str(fm["headline"]), "hook": "", "thesis": "", "assumption": "", "body": sections,
            "evidence": [], "limits": "", "recommendations": [], "verdict": {}, "counterargument": "",
            "references": [{"url": it["url"], "title": it["title"]} for it in items], "linkedin": li}


def checks(pkg: dict, items: list[dict]) -> list[str]:
    """The desk import's code checks (missing-part rules belong to the desk's own Markdown schema)."""
    return [p for p in E.check(pkg, items, with_counter=False) if not p.startswith("missing")]


def slug_for(fm: dict, day: str) -> str:
    words = re.sub(r"[^a-z0-9]+", "-", str(fm["headline"]).lower().replace("\u2019", "").replace("'", "")).strip("-")
    return f"{day}-press-{words}"


def page_markdown(fm: dict, secs: dict, slug: str, url: str, rows: list[dict], rev: dict, day: str) -> str:
    """Front matter for the site plus the article exactly as written (### subheads become ## on the page)."""
    first = secs["Article"].split("\n\n", 1)[0]
    front = {"title": str(fm["headline"]), "date": day, "summary": " ".join(E.LINK.sub(r"\1", first).split()),
             "show_lede": False,     # the summary is the opening paragraph: meta and cards only, never shown twice
             "tlp": "CLEAR", "series": str(fm["series"]), "issue_no": int(fm["issue_no"]),
             "content_type": "opinion", "canonical_url": url,
             "tags": ["Press", str(fm["series"]), "AI security"],
             "visual": {"kicker": str(fm["series"]), "title": str(fm["headline"])[:60]},
             "sources": [{"title": r["note"].split(":", 1)[0][:100], "url": r["url"]} for r in rows],
             "drafted_by": f"{fm.get('author', 'ChatGPT')} for the owner; verified by Watchfloor, reviewed by "
                           f"{rev.get('reviewer')}, {A.PENDING}",
             "verdict_status": "proposed"}
    if rev.get("priority"):
        front["priority_adoption"] = True
    body = re.sub(r"(?m)^### ", "## ", secs["Article"])
    return "---\n" + yaml.safe_dump(front, sort_keys=False, allow_unicode=True, width=110) + "---\n\n" + body + "\n"


def reconcile(rev: dict, external: dict | None) -> list[str]:
    flags = []
    if rev.get("score") == 100:
        flags.append("Watchfloor's review gave a perfect score: check that it tested the claims")
    if external and external.get("score") is not None and rev.get("score") is not None:
        if abs(int(external["score"]) - int(rev["score"])) > 15:
            flags.append(f"score discrepancy: external {external['score']} vs Watchfloor {rev['score']}")
    if external and external.get("verdict") and str(external["verdict"]).lower() != \
            ("pass" if rev.get("decision") == "pass" else "fail"):
        flags.append(f"verdict discrepancy: external {external['verdict']} vs Watchfloor {rev.get('decision')}")
    return flags


def read_external(path: Path) -> dict:
    """An owner-supplied review, stored verbatim. 'Reviewer:', 'Verdict:' and 'Score:' lines are read if present."""
    raw = path.read_text(errors="replace")
    get = lambda k: (m[1].strip() if (m := re.search(rf"(?im)^\s*{k}\s*:\s*(.+)$", raw)) else None)  # noqa: E731
    score = get("Score")
    return {"text": raw, "sha256": sha(raw), "reviewer": get("Reviewer") or "external",
            "verdict": get("Verdict"), "score": int(re.match(r"\d+", score)[0]) if score and re.match(r"\d+", score)
            else None}


GOLDEN = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "editorial" / "golden" / "ap-001"


def profile(fm: dict, secs: dict) -> dict:
    """Measurable shape of an issue (compared with the golden benchmark, Issue 001; advisory only)."""
    art = E.LINK.sub(r"\1", secs.get("Article", ""))
    li = secs.get("LinkedIn", "")
    return {"article_words": len(re.sub(r"(?m)^###.*$", "", art).split()),
            "headed_sections": len(re.findall(r"(?m)^### ", secs.get("Article", ""))),
            "sources": len(ledger(secs.get("Source ledger", ""))),
            "article_links": len(E.LINK.findall(secs.get("Article", ""))),
            "linkedin_chars": len(PLACEHOLDER.sub("", li).strip()),
            "linkedin_hashtags": len(re.findall(r"#\w+", li)),
            "linkedin_has_url_placeholder": bool(PLACEHOLDER.search(li))}


def compare(p: dict, golden: dict | None = None) -> list[str]:
    """Advisory differences from the golden benchmark: never part of a decision."""
    g = golden or yaml.safe_load((GOLDEN / "golden.yaml").read_text())["profile"]
    out = []
    if not (0.75 * g["article_words"] <= p["article_words"] <= 1.25 * g["article_words"]):
        out.append(f"{p['article_words']} words; the golden issue has {g['article_words']}")
    for k in ("headed_sections", "sources"):
        if p[k] < g[k]:
            out.append(f"{p[k]} {k.replace('_', ' ')}; the golden issue has {g[k]}")
    if p["linkedin_hashtags"] != g["linkedin_hashtags"] and not 3 <= p["linkedin_hashtags"] <= 5:
        out.append(f"{p['linkedin_hashtags']} LinkedIn hashtags; three to five")
    if not p["linkedin_has_url_placeholder"]:
        out.append("the LinkedIn companion has no [CANONICAL_PRESS_URL] line")
    return out


def stage(path: Path, external: Path | None = None, day: str | None = None, notify: bool = True,
          claim=None) -> dict:
    """Preflight first (digest.preflight): nothing is fetched and no model is called until the files, their format
    and fingerprints, the configuration, the reviewer's remaining attempts and the spending caps all check out."""
    from .preflight import Preflight  # noqa: PLC0415
    cfg = load_config()
    pf = Preflight("adopt stage")
    raw = pf.file(path, "editorial", starts="---")
    ext = None
    if external:
        text = pf.file(external, "external review")
        pf.fields(text, "external review", ["Reviewer", "Verdict", "Score"])
        if text is not None and not pf.problems:
            ext = read_external(Path(external))
    fm, secs, rows = {}, {}, []
    if raw is not None:
        try:
            fm, secs = parse(raw)
            rows = ledger(secs.get("Source ledger", ""))
            pf.problems += structure_problems(fm, secs, rows)
        except (SystemExit, ValueError, yaml.YAMLError) as e:
            pf.problems.append(f"editorial: {e}")
    pf.config(cfg, ["site.url", "editorial.primary_hosts", "editorial.series.reviewer"])
    reviewer = str(((cfg.get("editorial") or {}).get("series") or {}).get("reviewer") or "gemini")
    d = D.root() / f"ap-{int(fm.get('issue_no') or 0):03d}"
    prior = json.loads((d / "stage.json").read_text()) if (d / "stage.json").exists() else None
    if raw is not None and prior and prior.get("editorial_sha256") != sha(raw):
        pf.problems.append("editorial: the text changed since the last staging attempt of this issue; stage it as a "
                           "new attempt only after checking why (the approved text must not change)")
    if claim and prior and prior.get("decision") in ("held", "fail"):
        raise SystemExit("HOLD: prior decision requires editorial attention")
    if prior and prior.get("staged") and raw is not None and prior.get("editorial_sha256") == sha(raw):
        raise SystemExit(f"already staged as {prior['slug']} and sent to Telegram; waiting for your Publish or Drop "
                         "(nothing fetched or called)")
    # one attempt is always reserved: whether a stored answer can be reused is known only after the evidence is
    # fetched (the request must be byte-identical), so the preflight never assumes it
    # The series pin remains binding unless the owner explicitly enables qualified fallbacks.
    eligible = D.eligibility(cfg)
    candidates = [r for r in eligible if r["provider"] == reviewer]
    if cfg.get("editorial", {}).get("series", {}).get("qualified_fallbacks") is True:
        candidates += [r for r in eligible if r["provider"] != reviewer and
                       r["provider"] in ("gemini", "local", "cloudflare")]
    routes, reasons = [], []
    for row in candidates:
        check = Preflight("reviewer")
        check.provider(cfg, row["provider"], attempts=1, workflow=f"press:ap-{int(fm.get('issue_no') or 0):03d}")
        if row["eligible"] and not check.problems:
            routes.append((row["provider"], row["models"]))
        else:
            reasons.extend(check.problems or [row["reason"]])
    if not routes:
        pf.problems.extend(reasons or ["no qualified series reviewer"])
    pf.check()
    day = day or (prior or {}).get("day") or datetime.now(timezone.utc).date().isoformat()
    slug = slug_for(fm, day)
    url = note_url(((cfg.get("site") or {}).get("url") or ""), slug)
    receipts.guard("website", slug)
    items = evidence(rows, cfg)
    if claim:
        suff = primary.sufficiency(items, cfg)
        if not suff["sufficient"]:
            raise SystemExit("HOLD: insufficient evidence: " + "; ".join(suff["reasons"]))
    pkg = package(fm, secs, items)
    problems = checks(pkg, items)
    advisories = readability.findings(secs["Article"]) + [f"golden benchmark: {x}" for x in
                                                          compare(profile(fm, secs))]
    d.mkdir(parents=True, exist_ok=True)
    (d / "editorial.md").write_text(raw)
    (d / "evidence.json").write_text(json.dumps(items, ensure_ascii=False, indent=1))
    rec = {"slug": slug, "day": day, "canonical_url": url, "editorial_sha256": sha(raw),
           "source_document_sha256": fm.get("source_document_sha256"), "problems": problems,
           "advisories": advisories, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if problems:
        rec["decision"] = "held"
        (d / "stage.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
        raise SystemExit("HOLD: the deterministic checks failed (the text is not changed by Watchfloor; return it to "
                         "the author):\n- " + "\n- ".join(problems))
    E.RUN.update(id=f"adopt-{slug}", kind="press", writer_model=("chatgpt", str(fm.get("author"))),
                 writer_vendor="openai")
    rev = E.review(pkg | {"thesis": str(fm["headline"])}, items, cfg, "chatgpt", routes=routes, fatal=E.TRUNCATED)
    rev["gates"] = [g for g in E.gates(pkg | {"thesis": str(fm["headline"])}, rev)]
    rev["decision"] = "pass" if int(rev.get("score") or 0) >= E.EXEC_PASS and not rev["gates"] else "fail"
    rec["review"] = {k: rev.get(k) for k in ("reviewer", "reviewer_route", "score", "rubric", "gates",
                                             "evidence_issues", "counterargument", "decision")}
    rec["review_reused_from"] = E.RUN.get("review_reused")
    (d / "stage.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))   # kept before anything can fail
    rec |= {"review": {k: rev.get(k) for k in ("reviewer", "reviewer_route", "score", "rubric", "gates",
                                                "evidence_issues", "counterargument", "decision")},
            "external_review": {k: v for k, v in (ext or {}).items() if k != "text"} or None,
            "review_flags": reconcile(rev, ext), "decision": rev["decision"]}
    if ext:
        (d / "external-review.md").write_text(ext["text"])
    (d / "stage.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
    if rev["decision"] != "pass":
        raise SystemExit(f"HOLD: Watchfloor's independent review is {rev['decision'].upper()} "
                         f"({rev.get('reviewer')}, {rev.get('score')}/100): " + "; ".join(rev["gates"][:5]))
    if claim:
        claim("staging")
        rev["priority"] = True
    md = page_markdown(fm, secs, slug, url, rows, rev, day)
    companion = PLACEHOLDER.sub(url, secs["LinkedIn"]).strip()
    A.DRAFTS.mkdir(parents=True, exist_ok=True)
    (A.DRAFTS / f"{slug}.md").write_text(md)
    E._private(slug, "linkedin.txt").write_text(companion)
    E._private(slug, "evidence.json").write_text(json.dumps(E.evidence_packet(md, items), ensure_ascii=False))
    E._private(slug, "review.json").write_text(json.dumps({
        "priority": bool(claim), "decision": "pass", "decided_by": rev.get("reviewer"), "score": rev.get("score"), "rubric": rev.get("rubric"),
        "gates": [], "external_review": rec["external_review"], "review_flags": rec["review_flags"],
        "author": fm.get("author"), "series": fm.get("series"), "issue_no": fm.get("issue_no"),
        "editorial_sha256": rec["editorial_sha256"], "source_document_sha256": rec["source_document_sha256"],
        "draft_sha256": sha(md), "linkedin_sha256": sha(companion), "canonical_url": url,
        "linkedin_change": "the URL placeholder replaced by the canonical URL; nothing else"}, ensure_ascii=False))
    if not A.drafts_store.push(slug, md) and claim:
        raise SystemExit("HOLD: private draft storage unavailable")
    if notify:
        msg = (f"{fm['series']} | Issue {int(fm['issue_no']):03d} READY for your approval\n{fm['headline']}\n"
               f"Page: {url}\n\nChecks: all deterministic checks passed against {len(items)} fetched sources.\n"
               f"Review: PASS by {rev.get('reviewer')} ({rev.get('score')}/100)"
               + "".join(f"\nReview flag (read before approving): {x}" for x in rec["review_flags"])
               + (f"\nExternal review ({ext['reviewer']}): {ext.get('verdict')} {ext.get('score') or ''}" if ext else "")
               + f"\n\nLinkedIn companion (posted only after the page is live, with its own Post / Skip):\n\n"
               f"{companion[:2500]}\n\nThe full article is attached. Publish puts this exact text at the URL above.")
        if not D.send_document(A.DRAFTS / f"{slug}.md", f"{slug} (exact text under review)"):
            raise SystemExit("HOLD: document delivery unavailable")
        if not A.telegram(msg, E._buttons(slug, md)):
            raise SystemExit("HOLD: approval delivery unavailable")
    rec["staged"] = True
    (d / "stage.json").write_text(json.dumps(rec, ensure_ascii=False, indent=1))
    return rec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stage")
    s.add_argument("path")
    s.add_argument("--external-review")
    s.add_argument("--date")
    st = sub.add_parser("status")
    st.add_argument("slug")
    a = ap.parse_args(argv)
    if a.cmd == "status":
        print(receipts.summary(a.slug))
        return 0
    with D._desk_env():
        rec = stage(Path(a.path), Path(a.external_review) if a.external_review else None, a.date)
    print(f"staged {rec['slug']}\n{rec['canonical_url']}\nreview {rec['review']['reviewer']} "
          f"{rec['review']['score']}/100" + "".join(f"\nflag: {x}" for x in rec["review_flags"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
