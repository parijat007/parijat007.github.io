"""Static site build: data/*.json + site/templates -> _site/ (deployed to GitHub Pages).

  python site/build.py            # build into _site/
  python site/build.py --out DIR

No JavaScript framework and no build toolchain: pages are pre-rendered and auto-escaped,
so text from feeds or the model can never run as script on the page.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import os
import shutil
import sys
from datetime import date, datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from urllib.parse import urlparse
from xml.sax.saxutils import escape

import yaml
from markdown_it import MarkdownIt
from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
DATA = ROOT / "data"
NOW = datetime.now(timezone.utc)
CVE_LATEST = 60                                  # rows shown before "Older CVEs" on /cve/

LABELS = {
    "sev": {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "INFO": "Info"},
    "x": {"EXPLOITED_CONFIRMED": "Exploited, confirmed", "EXPLOITED_REPORTED": "Exploitation reported",
          "POC_PUBLIC": "Public PoC", "NO_KNOWN_EXPLOIT": "No known exploit", "N/A": "Tooling"},
    "cat": {"ACTIVE_ATTACK": "Active attack", "VULNERABILITY": "Vulnerability", "SUPPLY_CHAIN": "Supply chain",
            "AI_THREAT": "AI threat", "GITHUB_REPO": "GitHub repo"},
    "kind": {"KEV": "KEV", "ADVISORY": "Vendor", "GHSA": "GitHub"},
}


def _dt(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def ago(s: str | None) -> str:
    d = _dt(s)
    if not d:
        return "never"
    mins = int((NOW - d).total_seconds() // 60)
    if mins < 2:
        return "just now"
    if mins < 60:
        return f"{mins} min ago"
    if mins < 48 * 60:
        return f"{mins // 60} h ago"
    return f"{mins // 1440} days ago"


def longdate(s: str) -> str:
    d = date.fromisoformat(s[:10])
    return f"{d.strftime('%A')}, {d.day} {d.strftime('%B %Y')}"


def nicedate(s: str) -> str:
    d = date.fromisoformat(s[:10])
    return f"{d.day} {d.strftime('%b %Y')}"


def days_left(s: str) -> int:
    return max((date.fromisoformat(s[:10]) - NOW.date()).days, 0)


def thin(summary: str | None) -> bool:
    """UX plan item 10: a summary too short to say anything, or one that only repeats the exploitation tag
    ("Active exploitation confirmed.", 25 Dec 2026)."""
    words = re.findall(r"[a-z0-9]+", (summary or "").lower())
    tagish = set(words) <= {"active", "actively", "exploitation", "exploited", "confirmed", "reported", "in", "the", "wild"}
    return len(words) < 6 or tagish


CUT_CVE = re.compile(r"CVE[-\u2010\u2011](\d{4})[-\u2010\u2011](?!\d)")


def complete_cves(text: str, identifiers: list) -> str:
    """Put back a CVE number the fact check cut (22 and 25 Dec 2026: "(CVE-2026-" after the model wrote U+2011
    hyphens; fixed in render.validate for new briefs). Only when the item's own identifiers hold exactly one CVE of
    that year, so nothing is guessed."""
    def fill(m):
        ids = {i for i in identifiers if re.fullmatch(rf"CVE-{m.group(1)}-\d{{4,}}", str(i))}
        return ids.pop() if len(ids) == 1 else m.group(0)
    out = CUT_CVE.sub(fill, text)
    if out != text and out.count("(") > out.count(")") and re.search(r"\(CVE-\d{4}-\d+$", out):
        out += ")"                         # the cut also took the closing bracket
    return out


def safe_url(u: str | None) -> str:
    """Only http(s) links reach the page; javascript:, data: etc. become inert."""
    u = (u or "").strip()
    return u if urlparse(u).scheme in ("http", "https") else "#"


def _riskline(r):
    sys.path.insert(0, str(ROOT))
    from digest.render import risk_line
    return risk_line(r)


def env() -> Environment:
    e = Environment(loader=FileSystemLoader(SITE / "templates"), autoescape=select_autoescape(["html", "xml"]),
                    trim_blocks=True, lstrip_blocks=True)
    e.tests["ok_status"] = lambda v: str(v).startswith("ok")

    e.filters["monthname"] = lambda ym: datetime.strptime(ym, "%Y-%m").strftime("%B %Y")
    e.filters["prevmonthname"] = lambda ym: (datetime.strptime(ym, "%Y-%m").replace(day=1) - timedelta(days=1)).strftime("%B")
    e.filters.update(
        sev=lambda v: LABELS["sev"].get(v, v), xlabel=lambda v: LABELS["x"].get(v, v),
        cat=lambda v: LABELS["cat"].get(v, v), kindlabel=lambda v: LABELS["kind"].get(v, v),
        host=lambda u: urlparse(u).netloc.removeprefix("www.") or u, safe_url=safe_url,
        ago=ago, longdate=longdate, nicedate=nicedate, days_left=days_left, thin=thin, riskline=_riskline,
    )
    return e


def hourly_cells(entries: list[dict]) -> list[dict]:
    cells = []
    for h in range(23, -1, -1):
        start, end = NOW - timedelta(hours=h + 1), NOW - timedelta(hours=h)
        hits = [e for e in entries if (d := _dt(e.get("first_seen"))) and start < d <= end]
        cells.append({"n": len(hits), "kev": any(e["kind"] == "KEV" for e in hits),
                      "label": end.strftime("%H:00 UTC")})
    return cells


def rss(briefs: list[dict], p: dict, base: str) -> str:
    items = []
    for b in briefs[:30]:
        link = f"{base}/brief/{b['run_date']}/"
        pub = datetime.fromisoformat(b["run_date"]).replace(hour=12, tzinfo=timezone.utc)
        # A stored item can lack a summary (19 Dec 2026: null); show the headline alone, never crash the build
        body = "".join(f"<p><b>{escape(e.get('headline') or '')}</b>"
                       + (f"<br>{escape(e['summary'])}" if e.get("summary") else "") + "</p>" for e in b["items"])
        items.append(f"<item><title>Threat brief, {escape(longdate(b['run_date']))}</title><link>{link}</link>"
                     f"<guid isPermaLink=\"true\">{link}</guid><pubDate>{format_datetime(pub)}</pubDate>"
                     f"<description>{escape(b.get('executive_pulse', '') + body)}</description></item>")
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            f"<title>{escape(p['site_title'])}</title><link>{base}/</link>"
            f"<description>Daily source-checked threat brief</description>{''.join(items)}</channel></rss>")


def slugify(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", t.lower()).strip("-")


AI_TOPIC = "AI Security"


def topic_feeds(briefs: list[dict], watch: dict, watchlist: list[str], base: str) -> dict[str, dict]:
    """One feed per watchlist product plus AI Security: brief items and watch entries tagged with it."""
    topics = {slugify(n): {"name": n, "items": []} for n in [*watchlist, AI_TOPIC]}
    by_name = {n.lower(): slugify(n) for n in watchlist}
    for b in briefs[:60]:
        pub = datetime.fromisoformat(b["run_date"]).replace(hour=12, tzinfo=timezone.utc)
        for e in b.get("items", []):
            keys = {by_name[m.lower()] for m in e.get("stack_match") or [] if m.lower() in by_name}
            if e.get("category") == "AI_THREAT" or "llm" in {m.lower() for m in e.get("stack_match") or []}:
                keys.add(slugify(AI_TOPIC))
            link = f"{base}/brief/{b['run_date']}/#item-{e['rank']}"
            for k in keys:
                topics[k]["items"].append({"title": e["headline"], "link": link, "pub": pub, "desc": e.get("summary") or ""})
    for w in watch.get("entries", []):
        try:
            pub = datetime.fromisoformat((w.get("first_seen") or w.get("published") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        for m in w.get("stack_match") or []:
            k = by_name.get(m.lower())
            if k:
                topics[k]["items"].append({"title": w.get("title", ""), "link": safe_url(w.get("url")) or f"{base}/watch/",
                                           "pub": pub, "desc": w.get("summary") or ""})
    for t in topics.values():
        t["items"].sort(key=lambda i: i["pub"], reverse=True)
        t["items"] = t["items"][:40]
    return topics


def category_feeds(briefs: list[dict], watch: dict, base: str, affected_for, PRI, ransom: set) -> dict[str, dict]:
    """feeds/act-now.xml plus one feed per affected category (feeds/affects-<category>.xml)."""
    from digest.affected import CATEGORIES  # noqa: PLC0415
    feeds = {"act-now": {"name": "Act now", "items": [],
                         "desc": "Items with confirmed exploitation (Watchfloor priority Act), from the daily brief and hourly watch"}}
    for k, label in CATEGORIES.items():
        if k != "other":
            feeds[f"affects-{k}"] = {"name": f"Affects: {label}", "items": [],
                                     "desc": f"Brief items and watch entries that affect {label.lower()}"}

    def add(cats, level, item):
        if level == "act":
            feeds["act-now"]["items"].append(item)
        for c in set(cats):
            if f"affects-{c}" in feeds:
                feeds[f"affects-{c}"]["items"].append(item)
    for b in briefs[:60]:
        pub = datetime.fromisoformat(b["run_date"]).replace(hour=12, tzinfo=timezone.utc)
        for e in b.get("items", []):
            add([a["category"] for a in affected_for(e.get("identifiers"), e.get("target") or "")],
                (PRI.for_item(e, ransom) or {}).get("level"),
                {"title": e["headline"], "link": f"{base}/brief/{b['run_date']}/#item-{e['rank']}", "pub": pub,
                 "desc": e.get("summary") or ""})
    for w in watch.get("entries", []):
        try:
            pub = datetime.fromisoformat((w.get("first_seen") or w.get("published") or "").replace("Z", "+00:00"))
        except ValueError:
            continue
        add([a["category"] for a in (w.get("affected") or affected_for(w.get("cves"), w.get("title", ""), w.get("source")))],
            PRI.for_watch(w, ransom)["level"],
            {"title": w.get("title", ""), "link": safe_url(w.get("url")) or f"{base}/watch/", "pub": pub,
             "desc": w.get("summary") or ""})
    for t in feeds.values():
        t["items"].sort(key=lambda i: i["pub"], reverse=True)
        t["items"] = t["items"][:40]
    return feeds


def topic_rss(t: dict, slug: str, p: dict, base: str) -> str:
    items = "".join(
        f"<item><title>{escape(i['title'])}</title><link>{escape(i['link'])}</link>"
        f"<guid isPermaLink=\"false\">{escape(i['link'] + '|' + i['title'][:60])}</guid>"
        f"<pubDate>{format_datetime(i['pub'])}</pubDate><description>{escape(i['desc'] or '')}</description></item>"
        for i in t["items"])
    return ('<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            f"<title>{escape(p['site_title'])}: {escape(t['name'])}</title><link>{base}/feeds/</link>"
            f"<description>{escape(t.get('desc') or ('Exploited and critical issues touching ' + t['name'] + ', from the daily brief and hourly watch'))}</description>"
            f"{items}</channel></rss>")


MD = MarkdownIt("commonmark", {"html": False, "linkify": False}).enable("table")   # raw HTML in notes is escaped
NOTES_DIR, OLD_NOTES_DIR = "expert-zone", "notes"   # same values as digest.render (a test checks they match)
PRESS_DIR = "press"                                 # opinion editorials (v4.8), ids <date>-press-...
PRESS_ID = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}-press-")


def note_series(slug: str, front: dict | None = None) -> str:
    """A note's series: front matter `series:` if set, else from the slug (-ai-daily-, -ai-spotlight-, -ai-topic-)."""
    from digest.render import series_for  # noqa: PLC0415  (one table, shared with the channel and the drafts)
    named = str((front or {}).get("series") or "").strip()
    if named:
        return named
    return series_for(slug)


def redirect_html(to: str, canonical: str, title: str) -> str:
    """A moved-page stub: meta refresh, canonical link and a plain link. No script or inline style, and the
    same Content-Security-Policy as every other page."""
    from markupsafe import escape as h  # noqa: PLC0415
    to, canonical, title = h(to), h(canonical), h(title)
    return ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; style-src \'self\'; '
            "font-src 'self'; script-src 'self'; frame-src 'none'; img-src 'self' data:; base-uri 'self'; "
            'form-action \'none\'">\n'
            '<meta name="robots" content="noindex">\n'
            f'<meta http-equiv="refresh" content="0; url={to}">\n'
            f'<link rel="canonical" href="{canonical}">\n'
            f"<title>Moved: {title}</title>\n</head>\n<body>\n"
            f'<p>This page has moved to the Expert Zone: <a href="{to}">{title}</a>.</p>\n'
            "</body>\n</html>\n")


GLOSS_SKIP = {"a", "code", "pre", "h1", "h2", "h3", "h4", "h5", "h6", "button"}


def glossary(notes: list[dict]) -> dict[str, dict]:
    """Sentinel item 11: terms from the notes' In simple words boxes (owner-approved text; nothing is written here).
    slug -> {"term", "means", "source" (the newest note defining it), "notes" (where it appears, newest first)}."""
    out: dict[str, dict] = {}
    for n in notes:                                   # newest first: the newest definition wins
        for t in (n.get("plain") or {}).get("terms") or []:
            term, means = str(t.get("term") or "").strip(), str(t.get("means") or "").strip()
            slug = slugify(term)
            if term and means and slug and slug not in out:
                out[slug] = {"term": term, "means": means, "slug": slug, "source": n, "notes": []}
    return dict(sorted(out.items(), key=lambda kv: kv[1]["term"].lower()))


def link_terms(rendered: str, terms: dict[str, dict], prefix: str) -> tuple[str, set[str]]:
    """Link the first use of each glossary term in a note's body to its page (outside links, code, headings and
    buttons). Returns the HTML and the slugs it linked. Matching is whole-word and case-insensitive."""
    pats = {slug: re.compile(r"(?<![\w-])(" + re.escape(html.escape(g["term"], quote=False)) + r")(?![\w-])", re.I)
            for slug, g in terms.items()}
    done: set[str] = set()
    skip = 0
    parts = re.split(r"(<[^>]+>)", rendered)
    for i, part in enumerate(parts):
        if part.startswith("<"):
            m = re.match(r"<(/?)([a-zA-Z0-9]+)", part)
            if m and m.group(2).lower() in GLOSS_SKIP and not part.endswith("/>"):
                skip += -1 if m.group(1) else 1
            continue
        if skip > 0 or not part.strip():
            continue
        for slug, rx in pats.items():
            if slug in done:
                continue
            new, k = rx.subn(lambda mm: f'<a class="gloss" href="{prefix}{slug}/">{mm.group(1)}</a>', part, count=1)
            if k:
                done.add(slug)
                part = new
        parts[i] = part
    return "".join(parts), done


def load_notes() -> list[dict]:
    """data/notes/*.md with YAML front matter -> dicts with rendered, escaped HTML."""
    notes = []
    for f in sorted((DATA / "notes").glob("*.md")) if (DATA / "notes").exists() else []:
        raw = f.read_text()
        if not raw.startswith("---"):
            continue
        _, front, body = raw.split("---", 2)
        meta = yaml.safe_load(front) or {}
        meta["date"] = str(meta.get("date", f.stem[:10]))
        if meta.get("updated"):
            meta["updated"] = str(meta["updated"])
        n_tab = iter(range(1, 1000))
        rendered = re.sub(r"<table>", lambda _: f'<div class="scroll" tabindex="0" role="region" '
                          f'aria-label="Table {next(n_tab)}"><table>', MD.render(body))
        rendered = rendered.replace("</table>", "</table></div>").replace("<pre>", '<pre tabindex="0">')
        # ^ keyboard users can scroll wide tables and code; each region gets a unique label
        toc = []                              # UX plan item 6: ids on section headings for the contents list

        def anchor(m):
            text = re.sub(r"<[^>]+>", "", m.group(1)).strip()
            hid = "s-" + (slugify(text) or str(len(toc) + 1))
            while any(hid == h for h, _ in toc):
                hid += "-2"
            toc.append((hid, html.unescape(text)))
            return f'<h2 id="{hid}">{m.group(1)}</h2>'
        rendered = re.sub(r"<h2>(.*?)</h2>", anchor, rendered)
        series = note_series(f.stem, meta)
        press = bool(PRESS_ID.match(f.stem))         # one copy per piece: the id decides the section
        meta.update(slug=f.stem, html=Markup(rendered), toc=toc, tags=meta.get("tags", []), tlp=meta.get("tlp", "CLEAR"),
                    series=series, series_slug=slugify(series), kind="press" if press else "expert",
                    section=PRESS_DIR if press else NOTES_DIR,
                    # Bylines follow authorship, never the template: only `authorship: owner` claims
                    # sole authorship; anything else is shown as AI-drafted and owner-approved.
                    authorship="owner" if meta.get("authorship") == "owner" else "model-drafted")
        meta["checks"] = load_checks(f.stem)
        notes.append(meta)
    return sorted(notes, key=lambda n: n["date"], reverse=True)


CHECK_FILES = (("check.sh", "macOS and Linux (Terminal)", "bash check.sh ~/code"),
               ("check.ps1", "Windows (PowerShell)", "powershell -ExecutionPolicy Bypass -File check.ps1 C:\\code"))


def article_ld(n: dict, p: dict, path: str, og_image: str) -> Markup:
    """Sentinel item 13: schema.org Article for a note page, from the note's own front matter. The author is the
    owner only for `authorship: owner`; an AI-drafted, owner-approved note names the site, matching its byline."""
    base = p.get("site_url") or ""
    owner = {"@type": "Person", "name": p["name"], **({"url": base + "/"} if base else {})}
    ld = {"@context": "https://schema.org", "@type": "Article", "headline": str(n["title"])[:110],
          "description": " ".join(str(n.get("summary") or "").split()),
          "datePublished": str(n["date"])[:10], "dateModified": str(n.get("updated") or n["date"])[:10],
          "author": owner if n.get("authorship") == "owner" else {"@type": "Organization", "name": p["brand"]},
          "keywords": [str(t) for t in n.get("tags") or []], "inLanguage": "en", "isAccessibleForFree": True}
    if base:
        ld |= {"url": f"{base}/{path}", "mainEntityOfPage": f"{base}/{path}", "image": f"{base}/{og_image}"}
    return Markup(json.dumps(ld, ensure_ascii=False).replace("</", "<\\/"))


def load_checks(slug: str) -> list[dict]:
    """Read-only self-check scripts for a note (data/checks/<slug>/): shown in full on the page, offered as a
    download, with a SHA-256 so a reader can confirm the file matches what they read."""
    d = DATA / "checks" / slug
    out = []
    for name, label, run in CHECK_FILES:
        f = d / name
        if f.is_file():
            body = f.read_text()
            out.append({"name": name, "label": label, "run": run, "body": body,
                        "sha256": hashlib.sha256(body.encode()).hexdigest()})
    return out


def _norm_title(t: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (t or "").lower()).strip()


def _doi(u: str | None) -> str | None:
    m = re.search(r"doi\.org/(10\.\S+)", u or "", re.I)
    return m.group(1).lower() if m else None


def merge_publications(manual: list[dict], orcid: dict | None) -> list[dict]:
    """Hand-kept list first (authoritative); ORCID works not already listed (by DOI or title) added after it."""
    pubs = list(manual or [])
    seen_doi = {d for d in (_doi(w.get("url")) for w in pubs) if d}
    seen_title = {_norm_title(w.get("title", "")) for w in pubs}
    for w in (orcid or {}).get("works", []):
        if (w.get("doi") or "").lower() in seen_doi or _norm_title(w["title"]) in seen_title:
            continue
        pubs.append({"title": w["title"], "venue": w.get("venue") or (w.get("type") or "").capitalize() or "ORCID record",
                     "status": "published", "year": w.get("year") or "", "url": w.get("url"), "via_orcid": True})
    return pubs


def ledger_view(entries: list[dict]) -> dict:
    """What the corrections page shows: every replacement or correction, newest first, plus totals."""
    fixes = [e for e in entries if e.get("reason") in ("replaced", "correction")]
    return {"fixes": list(reversed(fixes)), "total": len(entries),
            "briefs": len({e["file"] for e in entries}), "head": entries[-1]["hash"] if entries else None}


def gate_profile(p, preview: bool):
    """Items marked `confirm: true` are drafts: shown (flagged) in preview builds, never published."""
    if isinstance(p, dict):
        return {k: gate_profile(v, preview) for k, v in p.items()
                if preview or not (isinstance(v, dict) and v.get("confirm"))}
    if isinstance(p, list):
        return [gate_profile(x, preview) for x in p
                if preview or not (isinstance(x, dict) and x.get("confirm"))]
    return p


def research_view(publications: list[dict], preview: bool) -> list[dict]:
    """Return publication records allowed in the public Research section."""
    return [w for w in publications or []
            if preview or (w.get("status") == "published" and not w.get("confirm"))]


def build(out: Path) -> None:
    preview = os.environ.get("WF_PREVIEW") == "1"
    p = gate_profile(yaml.safe_load((SITE / "profile.yaml").read_text()), preview)
    p["preview"] = preview
    orcid = json.loads((DATA / "orcid.json").read_text()) if (DATA / "orcid.json").exists() else None
    p["publications"] = merge_publications(p.get("publications"), orcid)
    p["orcid_synced"] = orcid.get("fetched_at") if orcid else None
    sys.path.insert(0, str(ROOT))
    from digest.config import load_config  # noqa: PLC0415
    cfg = load_config()
    base = (cfg.get("site", {}).get("url") or "").rstrip("/")
    p["site_url"] = base
    briefs = sorted((json.loads(f.read_text()) for f in (DATA / "briefs").glob("*.json")),
                    key=lambda b: b["run_date"], reverse=True) if (DATA / "briefs").exists() else []
    for b in briefs:                       # shown pages only; the stored brief (and its ledger hash) is unchanged
        for e in b.get("items") or []:
            for f in ("headline", "summary", "action"):
                if isinstance(e.get(f), str):
                    e[f] = complete_cves(e[f], e.get("identifiers") or [])
    watch = json.loads((DATA / "watch.json").read_text()) if (DATA / "watch.json").exists() else {"entries": []}
    due_soon = sum(1 for e in watch["entries"] if e.get("kev_due") and 0 <= days_left(e["kev_due"]) <= 14)

    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(SITE / "static", out / "static")
    shutil.copyfile(SITE / "static" / "favicon.ico", out / "favicon.ico")   # browsers ask for /favicon.ico
    E = env()
    tl = json.loads((DATA / "cve_timeline.json").read_text()) if (DATA / "cve_timeline.json").exists() else {"cves": {}}
    for cid, rec in tl["cves"].items():    # titles copied from a cut brief headline (22 and 25 Dec 2026)
        if isinstance(rec.get("title"), str):
            rec["title"] = complete_cves(rec["title"], [cid])
    E.globals["cfg_comments"] = cfg.get("comments")
    # Stylesheets and scripts carry a fingerprint of their content (25 Dec 2026): GitHub Pages lets browsers keep
    # them for 10 minutes, so new HTML met the old style.css and the brief headline rendered as overlapping boxes.
    E.globals["asset_v"] = {f.name: hashlib.sha256(f.read_bytes()).hexdigest()[:10]
                            for f in (SITE / "static").iterdir() if f.suffix in (".css", ".js")}
    from digest import featured as _feat  # noqa: PLC0415
    E.globals["has_featured"] = bool(_feat.load(DATA / "featured.yaml", cfg, p.get("name", ""), preview))
    E.globals["glossary_slugs"] = set(glossary(load_notes()))   # Sentinel item 11: footer link and note boxes
    E.filters["slugify"] = slugify
    E.globals["cve_pages"] = set(tl["cves"])          # identifiers that link to a timeline page

    def cvelinks(text: str, root: str) -> Markup:
        """Escape text and link each CVE id that has a timeline page."""
        from markupsafe import escape as h  # noqa: PLC0415
        return Markup(re.sub(r"CVE-\d{4}-\d{4,}", lambda m: f'<a class="id" href="{root}cve/{m[0]}/">{m[0]}</a>'
                             if m[0] in E.globals["cve_pages"] else m[0], str(h(text))))
    E.globals["cvelinks"] = cvelinks

    from digest import affected as AFF  # noqa: PLC0415
    _aff_map = json.loads((DATA / "affected.json").read_text()) if (DATA / "affected.json").exists() else {}

    def affected_for(cves=None, title: str = "", source: str | None = None) -> list[dict]:
        """Affected tags for a set of CVEs (data/affected.json, written by the watch), else from the title."""
        seen, out = set(), []
        for c in cves or []:
            for t in _aff_map.get(str(c).upper(), []):
                if (t["category"], t.get("product")) not in seen:
                    seen.add((t["category"], t.get("product")))
                    out.append(t)
        return out[:6] or ([AFF.tag(title=title, source=source)] if title else [])
    E.globals["affected_for"] = affected_for
    E.globals["aff_labels"] = AFF.CATEGORIES

    from digest import priority as PRI  # noqa: PLC0415
    _ransom = set(json.loads((DATA / "kev_ransomware.json").read_text())) if (DATA / "kev_ransomware.json").exists() else set()
    E.globals["prio_watch"] = lambda e: PRI.for_watch(e, _ransom)
    E.globals["prio_item"] = lambda e: PRI.for_item(e, _ransom)
    E.globals["prio_cve"] = lambda rec: PRI.for_cve(rec, _ransom)
    E.globals["prio_levels"] = PRI.LEVELS

    def bottom_line(items: list[dict]) -> dict:
        """The three-line summary at the top of a brief: what to act on, what to schedule, what to hunt."""
        rows = [(e, v) for e in items or [] if (v := PRI.for_item(e, _ransom))]
        act = [e for e, v in rows if v["level"] == "act"]
        dues = sorted(e["kev_due_date"] for e in act if e.get("kev_due_date"))
        return {"act": act, "attend": [e for e, v in rows if v["level"] == "attend"],
                "due": dues[0] if dues else None, "hunt": [e for e in items or [] if e.get("hunt")],
                "ransomware": [e for e, v in rows if v["ransomware"]]}
    E.globals["bottom_line"] = bottom_line

    def _lines(*pairs) -> str:
        return "\n".join(f"{k}: {v}" for k, v in pairs if v)

    def ticket_item(e: dict, run_date: str) -> str:
        """Plain text for a ticket (Jira, ServiceNow, email) built only from the item's own fields."""
        v, rm = PRI.for_item(e, _ransom) or {"label": "Info", "reasons": []}, e.get("remediation") or {}
        return f"[{v['label']}] {e['headline']}\n" + _lines(
            ("Identifiers", ", ".join(e.get("identifiers") or [])), ("Affected", e.get("target")),
            ("Priority", f"{v['label']}: {'; '.join(v['reasons'])}" if v["reasons"] else v["label"]),
            ("Patch by", f"{e['kev_due_date']} (CISA KEV)" if e.get("kev_due_date") else None),
            ("Do this", e.get("action")), ("Fixed versions", rm.get("fixed_versions")),
            ("Until patched", "; ".join(rm.get("compensating_controls") or [])), ("Verify", rm.get("verify")),
            ("Hunt", e.get("hunt")), ("Source", e.get("primary_source")),
            ("Watchfloor", f"{base}/brief/{run_date}/#item-{e['rank']}"))

    def ticket_cve(rec: dict) -> str:
        v, ev = PRI.for_cve(rec, _ransom), rec.get("events") or {}
        aff = affected_for([rec["cve"]], rec.get("title", ""))
        return f"[{v['label']}] {rec['cve']}: {rec.get('title', '')}\n" + _lines(
            ("Affected", ", ".join(a.get("product") or a["label"] for a in aff)),
            ("Priority", f"{v['label']}: {'; '.join(v['reasons'])}" if v["reasons"] else v["label"]),
            ("Patch by", f"{(ev.get('kev_added') or {}).get('due')} (CISA KEV)" if (ev.get("kev_added") or {}).get("due") else None),
            ("Vendor advisory", (ev.get("vendor_advisory") or {}).get("url")),
            ("Public detections", ", ".join(d["url"] for d in rec.get("detections") or [])),
            ("Watchfloor", f"{base}/cve/{rec['cve']}/"))
    E.globals["ticket_item"] = ticket_item
    E.globals["ticket_cve"] = ticket_cve

    sitemap: list[tuple[str, str | None]] = []

    def page(tpl: str, path: str, page_key: str, lastmod: str | None = None, **ctx):
        if tpl != "404.html":
            sitemap.append((path, lastmod))
        depth = path.count("/")
        root = "../" * depth if depth else "./"
        dest = out / path / "index.html" if path else out / "index.html"
        if tpl == "404.html":
            dest, root = out / "404.html", "/" if not base else base + "/"
        dest.parent.mkdir(parents=True, exist_ok=True)
        canon = None if tpl == "404.html" else path
        dest.write_text(E.get_template(tpl).render(p=p, root=root, page=page_key, path=canon, **ctx))

    today = briefs[0] if briefs else None
    cells = hourly_cells(watch["entries"])
    ld = {"@context": "https://schema.org", "@type": "Person", "name": p["name"], "jobTitle": p["headline"],
          "sameAs": [l["url"] for l in p.get("links", []) if l["url"].startswith("http") and "[" not in l["url"]],
          "knowsAbout": [n["title"] for n in p.get("niches", [])]}
    if p.get("photo") and base:
        ld["image"] = base + "/static/portrait-og.jpg"
    if base:
        ld["url"] = base + "/"
    research = research_view(p.get("publications"), preview)
    page("home.html", "", "", og_type="profile", brief=today, watch=watch, cells=cells, watch_due_soon=due_soon,
         brief_count=len(briefs), latest_note=next((n for n in load_notes() if n["kind"] == "expert"), None),
         latest_press=next((n for n in load_notes() if n["kind"] == "press"), None), research=research,
         person_ld=Markup(json.dumps(ld).replace("</", "<\\/")))
    page("today.html", "today/", "today/", brief=today, watch=watch, cells=cells, watch_due_soon=due_soon,
         og_image=f"og/brief-{today['run_date']}.png" if today else None)
    sys.path.insert(0, str(SITE / "og"))
    from cards import TOOLING, card  # noqa: PLC0415
    card(out / "og" / "site.png", "Daily threat brief · hourly watch", "Exploited vulnerabilities and attacks, checked against their sources",
         "Free, public sources only. No trackers.")
    for b in briefs:
        n = len(b.get("items", []))
        ex = sum(e.get("exploitation") == "EXPLOITED_CONFIRMED" for e in b.get("items", []))
        top = b["items"][0]["headline"] if n else "Quiet day: nothing met the bar."
        detail = (f"{n} item{'s' if n != 1 else ''}" + (f", {ex} exploited (confirmed)" if ex else "") + f". {top}") if n else top
        card(out / "og" / f"brief-{b['run_date']}.png", "Threat brief", longdate(b["run_date"]), detail)
        page("brief.html", f"brief/{b['run_date']}/", "archive/", lastmod=b["run_date"], og_type="article", brief=b,
             og_image=f"og/brief-{b['run_date']}.png")
    page("archive.html", "archive/", "archive/", briefs=briefs)
    page("watch.html", "watch/", "watch/", watch=watch, retain_days=cfg.get("watch", {}).get("retain_days", 7))
    health = json.loads((DATA / "sources.json").read_text()) if (DATA / "sources.json").exists() else {}
    page("method.html", "method/", "method/", sources=cfg["sources"]["apis"] + cfg["sources"]["feeds"] + cfg["watched"],
         health={k: v.get("status", "–") if isinstance(v, dict) else v for k, v in health.get("status", {}).items()})
    allnotes = load_notes()
    terms = glossary(allnotes)                    # Sentinel item 11: glossary pages from the notes' own terms
    for n in allnotes:                            # note pages sit two levels down (expert-zone/<slug>/, press/<slug>/)
        linked, used = link_terms(str(n["html"]), terms, "../../glossary/")
        n["html"] = Markup(linked)
        defined = {slugify(str(t.get("term") or "")) for t in (n.get("plain") or {}).get("terms") or []}
        for slug in sorted((used | defined) & terms.keys()):
            terms[slug]["notes"].append(n)
    if terms:
        page("glossary.html", "glossary/", "glossary/", terms=terms)
        for g in terms.values():
            page("glossary.html", f"glossary/{g['slug']}/", "glossary/", terms=terms, g=g)
    notes = [n for n in allnotes if n["kind"] == "expert"]
    press = [n for n in allnotes if n["kind"] == "press"]
    page("press.html", f"{PRESS_DIR}/", f"{PRESS_DIR}/", pieces=press)
    page("research.html", "research/", "research/", publications=research)
    from digest import featured as FEAT  # noqa: PLC0415
    featured = FEAT.load(DATA / "featured.yaml", cfg, p.get("name", ""), preview)
    if featured:                                  # the section appears only once an entry is published
        page("featured.html", "featured/", "featured/", entries=featured)
    for n in press:
        card(out / "og" / f"note-{n['slug']}.png", "Press · Opinion", n["title"], n.get("summary", ""), accent=TOOLING)
        page("note.html", f"{PRESS_DIR}/{n['slug']}/", f"{PRESS_DIR}/", lastmod=str(n["date"]), og_type="article",
             n=n, og_image=f"og/note-{n['slug']}.png",
             article_ld=article_ld(n, p, f"{PRESS_DIR}/{n['slug']}/", f"og/note-{n['slug']}.png"))
    zone = f"{NOTES_DIR}/"
    series = {}                                   # series slug -> {"name", "notes"}, notes newest first
    for n in notes:
        series.setdefault(n["series_slug"], {"name": n["series"], "notes": []})["notes"].append(n)
    series = dict(sorted(series.items(), key=lambda kv: kv[1]["name"].lower()))
    page("notes.html", zone, zone, notes=notes, series=series)
    for s_slug, s in series.items():
        page("notes.html", f"{zone}series/{s_slug}/", zone, notes=s["notes"], series=series, current=s)
    for n in notes:
        card(out / "og" / f"note-{n['slug']}.png", "Expert Zone", n["title"], n.get("summary", ""), accent=TOOLING)
        page("note.html", f"{zone}{n['slug']}/", zone, lastmod=str(n["date"]), og_type="article", n=n,
             og_image=f"og/note-{n['slug']}.png", article_ld=article_ld(n, p, f"{zone}{n['slug']}/", f"og/note-{n['slug']}.png"))
        for c in n.get("checks") or []:              # downloadable copies, byte-identical to what the page shows
            (out / zone / n["slug"] / c["name"]).write_text(c["body"])
    # Old /notes/ addresses keep working: a stub at each one sends readers on (left out of the sitemap).
    for old, new, title in [("", "", "Expert Zone"), *((f"{n['slug']}/", f"{n['slug']}/", n["title"]) for n in notes)]:
        dest = out / OLD_NOTES_DIR / old / "index.html"
        dest.parent.mkdir(parents=True, exist_ok=True)
        up = "../" * (1 + old.count("/"))
        dest.write_text(redirect_html(f"{up}{zone}{new}", f"{base}/{zone}{new}" if base else f"/{zone}{new}", title))
    from digest.ledger import read as read_ledger  # noqa: PLC0415
    ledger = read_ledger(ROOT)
    note_fixes = sorted(({"date": str(c.get("date", "")), "text": c.get("text", ""), "title": n["title"],
                          "href": f"{n['section']}/{n['slug']}/"}
                         for n in allnotes for c in (n.get("corrections") or []) if isinstance(c, dict)),
                        key=lambda c: c["date"], reverse=True)
    page("corrections.html", "corrections/", "corrections/", ledger=ledger_view(ledger), note_fixes=note_fixes)
    page("security.html", "security/", "security/", ledger=ledger_view(ledger),
         repo=(p.get("repo_url") or "").removeprefix("https://github.com/").strip("/"))
    perf = json.loads((DATA / "perf.json").read_text()) if (DATA / "perf.json").exists() else None
    page("status.html", "status/", "status/", perf=perf)
    topics = topic_feeds(briefs, watch, cfg.get("stack_watchlist", []), base)
    extra = category_feeds(briefs, watch, base, affected_for, PRI, _ransom)
    page("feeds.html", "feeds/", "feeds/", topics=topics, cat_feeds=extra)
    months = [json.loads(f.read_text()) for f in sorted((DATA / "trends").glob("*.json"), reverse=True)] \
        if (DATA / "trends").exists() else []
    page("trends_index.html", "trends/", "trends/", months=months)
    for t in months:
        page("trends.html", f"trends/{t['month']}/", "trends/", lastmod=t["generated_at"][:10], og_type="article", t=t)
    sys.path.insert(0, str(ROOT))
    from digest.timeline import anatomy, axis, gaps, ordered_events  # noqa: PLC0415
    tracked = len(tl["cves"])
    for cid, rec in tl["cves"].items():
        page("cve.html", f"cve/{cid}/", "watch/", rec=rec, events=ordered_events(rec), an=anatomy(rec, tl["cves"]),
             ax=axis(rec), tracked=tracked, lastmod=(rec.get("epss") or [{}])[-1].get("date"))
    an_rows = sorted(({"cve": cid, "title": rec.get("title", ""), "gaps": gaps(rec),
                       "seen": ((rec.get("events") or {}).get("watchfloor_first") or {}).get("date", "")}
                      for cid, rec in tl["cves"].items()),
                     key=lambda r: (r["gaps"].get("kev", 10**6), r["gaps"].get("poc", 10**6), r["cve"]))
    # UX plan item 8: the most recently seen CVEs first; the rest folded under one control (no script needed)
    latest = sorted(an_rows, key=lambda r: (r["seen"], r["cve"]), reverse=True)[:CVE_LATEST]
    older = [r for r in an_rows if r not in latest]

    def _median(k):
        v = sorted(r["gaps"][k] for r in an_rows if k in r["gaps"])
        return v[len(v) // 2] if v else None
    page("cve_index.html", "cve/", "watch/", rows=an_rows, latest=latest, older=older, tracked=tracked,
         med={k: _median(k) for k in ("poc", "kev", "detect")})
    page("404.html", "", "")

    (out / "api").mkdir()
    (out / "api" / "latest.json").write_text(json.dumps(today or {}, indent=1, ensure_ascii=False))
    (out / "api" / "watch.json").write_text(json.dumps(watch, indent=1, ensure_ascii=False))
    if (DATA / "ledger.jsonl").exists():   # the public copy anyone can verify against
        shutil.copyfile(DATA / "ledger.jsonl", out / "api" / "ledger.jsonl")
    (out / "feed.xml").write_text(rss(briefs, p, base))
    (out / "feeds").mkdir(exist_ok=True)
    for slug, t in topics.items():
        (out / "feeds" / f"{slug}.xml").write_text(topic_rss(t, slug, p, base))
    for slug, t in extra.items():
        (out / "feeds" / f"{slug}.xml").write_text(topic_rss(t, slug, p, base))
    robots = "User-agent: *\nAllow: /\n" + (f"Sitemap: {base}/sitemap.xml\n" if base else "")
    (out / "robots.txt").write_text(robots)
    if base:
        urls = "".join(f"<url><loc>{base}/{pth}</loc>" + (f"<lastmod>{lm}</lastmod>" if lm else "") + "</url>\n"
                       for pth, lm in sitemap)
        (out / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n'
                                         '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + urls + "</urlset>\n")
    (out / ".nojekyll").write_text("")
    sc = p.get("security_contact")
    sc = sc.get("address") if isinstance(sc, dict) else sc
    if base and sc:
        # RFC 9116: tells researchers how to report a problem with this site
        expires = (NOW + timedelta(days=330)).strftime("%Y-%m-%dT00:00:00Z")
        (out / ".well-known").mkdir(exist_ok=True)
        (out / ".well-known" / "security.txt").write_text(
            f"Contact: {sc}\nExpires: {expires}\nPreferred-Languages: en\n"
            f"Canonical: {base}/.well-known/security.txt\nPolicy: {base}/method/\n")
    write_manifest(out)
    print(f"built {out} ({len(briefs)} briefs, {len(watch['entries'])} watch entries)")


def write_manifest(out: Path) -> None:
    """build.json: the commit this site was built from and a SHA-256 per file.
    tools/site_check.py compares the live site against it every day (tamper check)."""
    import hashlib
    import os
    import subprocess
    commit = os.environ.get("GITHUB_SHA") or subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    files = {str(f.relative_to(out)): hashlib.sha256(f.read_bytes()).hexdigest()
             for f in sorted(out.rglob("*")) if f.is_file() and f.name != "build.json"}
    sys.path.insert(0, str(ROOT))
    from digest.ledger import head as ledger_head
    (out / "build.json").write_text(json.dumps({"commit": commit, "built_at": NOW.isoformat(timespec="seconds"),
                                               "ledger_head": ledger_head(ROOT), "files": files}, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "_site"))
    build(Path(ap.parse_args().out))
