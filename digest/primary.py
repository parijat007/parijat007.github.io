"""Primary-source text for weekly Press evidence (W49-b: every item was a 600-character feed summary; CISA's advisory
stopped mid-word, so neither the writer nor the reviewer saw its techniques, mitigations or scope).

At export, each authority or vendor item whose URL is on `editorial.primary_hosts` is fetched once over HTTPS, its
readable text extracted with the standard library, cleaned like any feed text (entities, markup and invisible
characters removed), flagged if it contains instruction-like text, and capped. Anything that fails keeps the feed
summary and says why. Nothing here runs a page's scripts or follows a redirect to a host not on the list.
"""
from __future__ import annotations

import hashlib
import ipaddress
import logging
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

import requests

from .collectors import UA, _clean, injection_suspect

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


def allowed(url: str, hosts: list[str]) -> str | None:
    """Why a URL may not be fetched (None when it may)."""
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
    if host not in {h.lower() for h in hosts}:
        return f"{host} is not in editorial.primary_hosts"
    return None


def extract(html: str) -> str:
    p = _Text()
    p.feed(html)
    p.close()
    lines = [" ".join(ln.split()) for ln in p.text().splitlines()]
    return "\n".join(ln for ln in lines if ln)


def fetch(url: str, hosts: list[str], limit: int) -> dict:
    """{"text", "source_sha256", "final_url"} or {"error"}. Redirects are followed only to allowed hosts (3 hops)."""
    for _ in range(4):
        if (why := allowed(url, hosts)):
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
        raw = extract(body.decode(r.encoding or "utf-8", errors="replace"))
        text = _clean(raw, limit=limit)
        # kept, as feed text is (AI-security advisories quote such phrases), but recorded; the text reaches models
        # only inside the evidence block, which every prompt treats as data
        return {"text": text, "source_sha256": hashlib.sha256(raw.encode()).hexdigest(), "final_url": url,
                "full_chars": len(raw), "instruction_like": injection_suspect(raw)}
    return {"error": "too many redirects"}


def enrich(items: list[dict], cfg: dict, anchor_chars: int = 9000, other_chars: int = 5000) -> list[dict]:
    """Each authority or vendor item with its primary-source text when that is longer than the feed summary.
    Adds `primary` (bool) and `primary_note` (what happened) to every item; never raises."""
    hosts = (cfg.get("editorial") or {}).get("primary_hosts") or []
    out = []
    for it in items:
        it = dict(it)
        if it.get("source_tier") not in ("authority", "vendor") or not it.get("url"):
            out.append(it | {"primary": False, "primary_note": "not an authority or vendor source"})
            continue
        got = fetch(it["url"], hosts, anchor_chars if it.get("role") == "anchor" else other_chars)
        feed = str(it.get("text") or "")
        if "error" in got:
            note = got["error"]
        elif len(got["text"]) <= len(feed):
            note = "page text no longer than the feed summary (page may need scripts); feed summary kept"
        else:
            it.update(text=got["text"], feed_summary=feed, source_sha256=got["source_sha256"])
            out.append(it | {"primary": True, "primary_note": f"primary source, {got['full_chars']:,} characters "
                                                               f"on the page, {len(got['text']):,} kept"
                             + ("; contains instruction-like text (kept as data)" if got["instruction_like"] else "")})
            continue
        log.info("primary source not used for %s: %s", it["id"], note)
        out.append(it | {"primary": False, "primary_note": note})
    return out
