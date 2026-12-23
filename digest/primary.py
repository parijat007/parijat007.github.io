"""Primary-source text for weekly Press evidence (W49-b: every item was a 600-character feed summary; CISA's advisory
stopped mid-word, so neither the writer nor the reviewer saw its techniques, mitigations or scope).

At export, each authority or vendor item whose URL is on `editorial.primary_hosts` is fetched once over HTTPS, its
readable text extracted with the standard library, cleaned like any feed text (entities, markup and invisible
characters removed), stripped of any sentence carrying instruction-like text, and capped. Anything that fails keeps the feed
summary and says why. Nothing here runs a page's scripts or follows a redirect to a host not on the list.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlparse

import requests

from .collectors import INJECTION_RE, UA, _clean

log = logging.getLogger(__name__)

MAX_BYTES = 3_000_000
TIMEOUT = 30
SKIP = {"script", "style", "noscript", "svg", "nav", "header", "footer", "aside", "form", "template", "iframe"}
BLOCK = {"p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "main", "br", "table",
         "pre", "dd", "dt"}


class _Text(HTMLParser):
    """Readable text; only <main>/<article> content when the page has it."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip = 0
        self.main = 0
        self.all: list[str] = []
        self.inner: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skip += 1
        elif tag in ("main", "article"):
            self.main += 1
        if tag in BLOCK:
            self._add("\n")

    def handle_endtag(self, tag):
        if tag in SKIP and self.skip:
            self.skip -= 1
        elif tag in ("main", "article") and self.main:
            self.main -= 1
        if tag in BLOCK:
            self._add("\n")

    def handle_data(self, data):
        if not self.skip:
            self._add(data)

    def _add(self, s):
        self.all.append(s)
        if self.main:
            self.inner.append(s)

    def text(self) -> str:
        return "".join(self.inner if "".join(self.inner).strip() else self.all)


def _path_in_scope(path: str, prefix: str) -> bool:
    """True when the decoded path sits under `prefix` with no traversal, encoded escapes or backslashes."""
    if "%" in path or "\\" in path:
        return False
    p = unquote(path)
    if "%" in p or "\\" in p or any(seg in (".", "..") for seg in p.split("/")):
        return False
    return p.startswith(prefix) and len(p) > len(prefix)


def allowed(url: str, hosts: list[str], scoped: list[dict] | tuple = ()) -> str | None:
    """Why a URL may not be fetched (None when it may). `hosts` admits whole hosts; `scoped` admits one path
    prefix on one host (for a vendor site that also hosts unrelated content)."""
    u = urlparse(url)
    if u.scheme != "https":
        return "not https"
    host = (u.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        return "an IP address, not a host name"
    except ValueError:
        pass
    if u.port not in (None, 443):
        return "not the standard port"
    if host in {h.lower() for h in hosts}:
        return None
    for s in scoped or ():
        if host == str(s.get("host", "")).lower() and _path_in_scope(u.path, str(s.get("path_prefix", ""))):
            return None
    return f"{host} is not in editorial.primary_hosts"


def extract(html: str) -> str:
    p = _Text()
    p.feed(html)
    p.close()
    lines = [" ".join(ln.split()) for ln in p.text().splitlines()]
    return "\n".join(ln for ln in lines if ln)


META_DATE = re.compile(r"""<meta[^>]+(?:property|name|itemprop)=["'](?:article:published_time|datePublished|"""
                       r"""date|dc\.date|publish[-_]?date|citation_publication_date)["'][^>]*content=["']([^"']+)""",
                       re.IGNORECASE)
TIME_TAG = re.compile(r"""<time[^>]+datetime=["']([^"']+)""", re.IGNORECASE)
TEXT_DATE = re.compile(r"(?:Publication Date|Published|Release Date|Date Published)\s*:?\s*"
                       r"(\d{1,2}/\d{1,2}/\d{4}|\d{4}-\d{2}-\d{2}|[A-Z][a-z]+ \d{1,2}, \d{4})")


def page_date(html: str, text: str) -> str | None:
    """The page's own publication date (ISO yyyy-mm-dd) from metadata, a <time> tag or a "Publication Date:" line;
    None when the page states none. Kept apart from the retrieval time and the feed's date."""
    for rx, src in ((META_DATE, html), (TIME_TAG, html), (TEXT_DATE, text)):
        if (m := rx.search(src)):
            raw = m.group(1).strip()
            for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%B %d, %Y", "%b %d, %Y"):
                try:
                    return datetime.strptime(raw[:10] if fmt == "%Y-%m-%d" else raw, fmt).date().isoformat()
                except ValueError:
                    continue
    return None


def redact(text: str) -> tuple[str, int]:
    """Remove every sentence that carries instruction-like text (the collectors' injection patterns). Returns the
    text and how many sentences were removed; the removal is marked in place so a reader sees that it happened."""
    parts = re.split(r"(?<=[.!?])\s+", text)
    kept, n = [], 0
    for p in parts:
        if INJECTION_RE.search(p):
            kept.append("[sentence removed: instruction-like text]")
            n += 1
        else:
            kept.append(p)
    return " ".join(kept), n


def fetch(url: str, hosts: list[str], limit: int, scoped: list[dict] | tuple = ()) -> dict:
    """{"text", "source_sha256", "final_url"} or {"error"}. Redirects are followed only to allowed hosts (3 hops)."""
    for _ in range(4):
        if (why := allowed(url, hosts, scoped)):
            return {"error": why}
        try:
            r = requests.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False, stream=True)
        except requests.RequestException as e:
            return {"error": f"fetch failed ({type(e).__name__})"}
        if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
            url = urljoin(url, r.headers.get("location", ""))
            r.close()
            continue
        if r.status_code != 200:
            r.close()
            return {"error": f"HTTP {r.status_code}"}
        if "html" not in r.headers.get("content-type", "html").lower():
            r.close()
            return {"error": "not an HTML page"}
        body = b""
        for chunk in r.iter_content(65536):
            body += chunk
            if len(body) > MAX_BYTES:
                r.close()
                return {"error": "page larger than 3 MB"}
        html = body.decode(r.encoding or "utf-8", errors="replace")
        raw = extract(html)
        clean, removed = redact(_clean(raw, limit=len(raw) + 1))
        return {"text": clean[:limit], "source_sha256": hashlib.sha256(raw.encode()).hexdigest(), "final_url": url,
                "full_chars": len(raw), "redacted": removed, "http_status": r.status_code,
                "content_type": r.headers.get("content-type", ""), "last_modified": r.headers.get("last-modified"),
                "page_published": page_date(html, raw)}
    return {"error": "too many redirects"}


def enrich(items: list[dict], cfg: dict, anchor_chars: int = 9000, other_chars: int = 5000) -> list[dict]:
    """Each item with its provenance: `retrieval` ("primary" or "feed_summary"), `retrieval_note` (why), and for a
    primary page final_url, retrieved_at (UTC), http_status, content_type, last_modified, source_sha256 (the full
    page) and how many instruction-like sentences were removed. Never raises."""
    hosts = (cfg.get("editorial") or {}).get("primary_hosts") or []
    scoped = (cfg.get("editorial") or {}).get("primary_scoped") or []
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    out = []
    for it in items:
        it = dict(it) | {"retrieved_at": now}
        it["text"], n = redact(str(it.get("text") or ""))       # feed summaries are untrusted too
        it["redacted"] = n
        if it.get("source_tier") not in ("authority", "vendor") or not it.get("url"):
            out.append(it | {"retrieval": "feed_summary", "retrieval_note": "not an authority or vendor source"})
            continue
        got = fetch(it["url"], hosts, anchor_chars if it.get("role") == "anchor" else other_chars, scoped)
        feed = str(it.get("text") or "")
        if "error" in got:
            note = got["error"]
        elif len(got["text"]) <= len(feed):
            note = "page text no longer than the feed summary (page may need scripts); feed summary kept"
        else:
            it.update(text=got["text"], feed_summary=feed, **{k: got[k] for k in (
                "source_sha256", "final_url", "http_status", "content_type", "last_modified", "redacted",
                "page_published")})
            out.append(it | {"retrieval": "primary", "retrieval_note": (
                f"primary source, {got['full_chars']:,} characters on the page, {len(got['text']):,} kept"
                + (f"; {got['redacted']} instruction-like sentence(s) removed" if got["redacted"] else ""))})
            continue
        log.info("primary source not used for %s: %s", it.get("id"), note)
        out.append(it | {"retrieval": "feed_summary", "retrieval_note": note})
    return out


def sufficiency(records: list[dict], cfg: dict) -> dict:
    """Whether the evidence can carry an investigative piece (editorial.evidence_sufficiency): the anchor is a
    primary page of at least min_anchor_chars, and at least min_primary_items items are primary pages."""
    rule = (cfg.get("editorial") or {}).get("evidence_sufficiency") or {}
    need_chars, need_items = rule.get("min_anchor_chars", 1500), rule.get("min_primary_items", 2)
    anchor = next((r for r in records if r.get("role") == "anchor"), records[0] if records else {})
    # relevance: only the anchor and items selected because they share its CVEs or names (role "supporting")
    # count; a primary page on an unrelated topic adds length, not evidence
    prim = [r for r in records if r.get("retrieval") == "primary" and r.get("role") in ("anchor", "supporting")]
    reasons = []
    if anchor.get("retrieval") != "primary":
        reasons.append(f"the anchor ({anchor.get('id')}) is a feed summary: {anchor.get('retrieval_note')}")
    elif len(str(anchor.get("text") or "")) < need_chars:
        reasons.append(f"the anchor has {len(str(anchor.get('text') or '')):,} characters of primary text; "
                       f"at least {need_chars:,} needed")
    if len(prim) < need_items:
        reasons.append(f"{len(prim)} relevant primary source(s) (the anchor and items on its topic); "
                       f"at least {need_items} needed")
    return {"sufficient": not reasons, "reasons": reasons, "primary_items": len(prim),
            "anchor_chars": len(str(anchor.get("text") or "")), "formats": rule.get("formats") or [],
            "max_age_days": rule.get("max_age_days", 7)}
