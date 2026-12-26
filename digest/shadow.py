"""Shadow sources (Sentinel plan item 3): supply-chain research feeds and malicious-package data.

Collected hourly into data/shadow.json for the weekly missed-topics check. Nothing here is sent to a model, ranked
into the brief or shown as a claim: shadow items only show what Watchfloor would have seen. Feed items carry the
score digest/novelty.py would give them, for comparison only. A source moves to the live brief only when the owner
changes its `stage` in sources.yaml.

Watched pages (Sentinel item 5): labs without a feed are read through their sitemap, one request per hour, and only
when their robots.txt allows it at that moment. A URL is new when first seen (lastmod is not trusted); the first
run for a source records a baseline and adds no items. Hacker News search hits are kept apart as `triggers`: a hit
only starts a check and is never cited as a source.

  python -m digest.shadow            # collect once
"""
from __future__ import annotations

import html
import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.robotparser import RobotFileParser

import requests

from . import collectors as C
from . import novelty
from .config import load_config

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "shadow.json"
KEEP_DAYS = 21
OSV = "https://storage.googleapis.com/osv-vulnerabilities"
OSV_ECOSYSTEMS = ("npm", "PyPI")
SAMPLES = 10            # package names kept per source per day: enough to recognise a wave, small enough to commit
LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)   # sitemap URLs; no XML parser on untrusted input
MAX_BYTES = 5_000_000
HN_QUERIES = ("worm", "MCP", "npm", "PyPI", "GitHub Actions", "AI agent")
HN_ITEM = "https://news.ycombinator.com/item?id="
log = logging.getLogger("digest.shadow")


def _http(url: str, params: dict | None = None) -> tuple[int, str]:
    r = requests.get(url, params=params, headers=C.UA, timeout=C.TIMEOUT)
    return r.status_code, r.text[:MAX_BYTES]


def robots_allow(url: str, get=_http) -> bool:
    """True only if the site's robots.txt lets our user agent fetch `url` now. A missing robots.txt (404 and other
    4xx) allows; 401/403, a server error or a failed request skip this hour."""
    p = urlsplit(url)
    code, text = get(f"{p.scheme}://{p.netloc}/robots.txt")
    if code in (401, 403) or code >= 500:
        return False
    if code != 200:
        return True
    rp = RobotFileParser()
    rp.parse(text.splitlines())
    return rp.can_fetch(C.UA["User-Agent"], url)


def sitemap_posts(src: dict, get=_http) -> list[str]:
    """Post URLs in the source's sitemap: same host, HTTPS, under one of its `paths` (the listing page itself
    excluded)."""
    code, text = get(src["url"])
    if code != 200:
        raise RuntimeError(f"HTTP {code}")
    host, out = urlsplit(src["url"]).netloc, []
    for loc in LOC.findall(text):
        u = html.unescape(loc)
        p = urlsplit(u)
        if p.scheme == "https" and p.netloc == host and u not in out and any(
                p.path.startswith(x) and p.path.rstrip("/") != x.rstrip("/") for x in src["paths"]):
            out.append(u)
    return out


def _slug_title(url: str) -> str:
    return urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1].replace("-", " ")


def hn_triggers(src: dict, since: int, get=_http) -> list[dict]:
    """HN stories since `since` (epoch seconds) that match a query and carry an attack topic in the title."""
    out: dict[str, dict] = {}
    for q in HN_QUERIES:
        code, text = get(src["url"], {"tags": "story", "query": q, "numericFilters": f"created_at_i>{since}",
                                      "hitsPerPage": 50})
        if code != 200:
            raise RuntimeError(f"HTTP {code}")
        for h in json.loads(text).get("hits") or []:
            hid, title = str(h.get("objectID") or ""), str(h.get("title") or "")
            t = novelty.topics({"title": title})
            if not hid.isdigit() or not t or hid in out:
                continue
            link = str(h.get("url") or "")
            out[hid] = {"hn_id": hid, "title": title[:200], "hn_url": HN_ITEM + hid,
                        "url": link if link.startswith(("https://", "http://")) else HN_ITEM + hid,
                        "created": h.get("created_at"), "query": q, "topics": t}
    return list(out.values())


def ghsa_malware(since: datetime) -> list[dict]:
    """GitHub reviewed advisories of type malware published since `since`."""
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    data = C._get_json("https://api.github.com/advisories", headers=headers, params={
        "type": "malware", "per_page": 100, "published": f">={since.date().isoformat()}"})
    out = []
    for a in data or []:
        for v in (a.get("vulnerabilities") or [])[:1]:
            p = v.get("package") or {}
            out.append({"id": a.get("ghsa_id"), "ecosystem": p.get("ecosystem") or "?", "name": p.get("name") or "?",
                        "published": a.get("published_at") or ""})
    return out


def osv_malware(since: datetime, ecosystems=OSV_ECOSYSTEMS, limit: int = 2000) -> list[dict]:
    """MAL- records modified since `since`. modified_id.csv lists newest first, so reading stops at the first
    older line (no full download)."""
    out = []
    for eco in ecosystems:
        r = requests.get(f"{OSV}/{eco}/modified_id.csv", stream=True, timeout=C.TIMEOUT, headers=C.UA)
        r.raise_for_status()
        try:
            for n, raw in enumerate(r.iter_lines(decode_unicode=True)):
                if not raw or n >= limit:
                    break
                stamp, _, rid = raw.partition(",")
                try:
                    t = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                except ValueError:
                    continue
                if t < since:
                    break
                rid = rid.rsplit("/", 1)[-1].strip()
                if rid.startswith("MAL-"):
                    out.append({"id": rid, "ecosystem": eco, "modified": t.isoformat()})
        finally:
            r.close()
    return out


def _feed_entry(it: dict, now: str, cov: dict) -> dict:
    n = novelty.score(it, cov)   # Sentinel item 4: scored as the brief would score it, never sent to the brief
    return {"id": it["id"], "title": it["title"][:200], "url": it["url"], "source": it["source_name"],
            "tier": it.get("source_tier"), "published": it.get("published"), "first_seen": now,
            "score": n["score"], "topics": n["topics"], "covered": n["covered"]}


def update(cfg: dict, now: datetime | None = None, fetch=None) -> dict:
    """Merge one collection into data/shadow.json and return it. `fetch` replaces the network in tests."""
    now = now or datetime.now(timezone.utc)
    stamp = now.isoformat(timespec="seconds")
    since = now - timedelta(hours=48)
    fetch = fetch or {}
    status: dict[str, str] = {}
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    items = {i["url"]: i for i in old.get("items", [])}
    malware = old.get("malware", {})

    feeds = (fetch.get("feeds") or (lambda: C.rss_items(cfg.get("shadow_feeds", []), since,
                                                         cfg.get("max_entries_per_feed", 15), status)))()
    pages = [w for w in cfg.get("watched", []) if w.get("kind") != "trigger"]
    cov = novelty.covered(ROOT, now, cfg.get("repeat_suppression_days", 7)) if feeds or pages else {}
    for it in feeds:
        items.setdefault(it["url"], _feed_entry(it, stamp, cov))

    get = fetch.get("http") or _http
    seen = old.get("watched", {})
    for src in pages:
        name = src["name"]
        try:
            if not robots_allow(src["url"], get):
                status[name] = "skipped: robots.txt"
                continue
            urls = sitemap_posts(src, get)
        except Exception as e:  # noqa: BLE001  one source failing never stops the others
            status[name] = f"error: {type(e).__name__}"
            log.warning("%s failed: %s", name, type(e).__name__)
            continue
        known = seen.get(name)
        new = [u for u in urls if known is not None and u not in known]
        seen[name] = sorted(set(known or []) | set(urls))
        status[name] = f"ok ({len(urls)}, {len(new)} new)" if known is not None else f"baseline ({len(urls)})"
        for u in new:
            items.setdefault(u, _feed_entry({"id": u, "title": _slug_title(u), "url": u, "source_name": name,
                                             "source_tier": src.get("tier"), "published": None}, stamp, cov))

    triggers = {t["hn_id"]: t for t in old.get("triggers", [])}
    hn_last = old.get("hn_last")
    for src in (w for w in cfg.get("watched", []) if w.get("kind") == "trigger"):
        # its own name: `since` (a datetime) is still needed by the malware sources below (25 Dec 2026 regression)
        hn_since = max(int(hn_last or (now - timedelta(hours=2)).timestamp()), int((now - timedelta(hours=48)).timestamp()))
        try:
            got = hn_triggers(src, hn_since, get)
        except Exception as e:  # noqa: BLE001
            status[src["name"]] = f"error: {type(e).__name__}"
            log.warning("%s failed: %s", src["name"], type(e).__name__)
            continue
        status[src["name"]] = f"ok ({len(got)})"
        hn_last = int(now.timestamp())
        for t in got:
            triggers.setdefault(t["hn_id"], {**t, "first_seen": stamp})

    for name, fn in (("GitHub Malware Advisories", fetch.get("ghsa") or (lambda: ghsa_malware(since))),
                     ("OSV Malicious Packages", fetch.get("osv") or (lambda: osv_malware(since)))):
        try:
            got = fn()
            status[name] = f"ok ({len(got)})"
        except Exception as e:  # noqa: BLE001  one source failing never stops the others
            status[name] = f"error: {type(e).__name__}"
            log.warning("%s failed: %s", name, type(e).__name__)
            continue
        for m in got:
            day = (m.get("published") or m.get("modified") or stamp)[:10]
            d = malware.setdefault(day, {}).setdefault(name, {"ids": [], "by_ecosystem": {}, "samples": []})
            if m["id"] in d["ids"]:
                continue
            d["ids"].append(m["id"])
            d["by_ecosystem"][m["ecosystem"]] = d["by_ecosystem"].get(m["ecosystem"], 0) + 1
            if m.get("name") and len(d["samples"]) < SAMPLES:
                d["samples"].append(f"{m['ecosystem']}:{m['name']}")

    cutoff = (now - timedelta(days=KEEP_DAYS)).isoformat()
    data = {"updated": stamp, "note": "Shadow sources: collected for comparison only, not published as claims.",
            "status": status,
            "items": sorted((i for i in items.values() if i["first_seen"] >= cutoff),
                            key=lambda i: i["first_seen"], reverse=True),
            "malware": {d: v for d, v in sorted(malware.items(), reverse=True) if d >= cutoff[:10]},
            "watched": seen,
            "triggers": sorted((t for t in triggers.values() if t["first_seen"] >= cutoff),
                               key=lambda t: t["first_seen"], reverse=True),
            "hn_last": hn_last}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False))
    log.info("shadow: %d feed items, %d malware days", len(data["items"]), len(data["malware"]))
    return data


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    update(load_config())


if __name__ == "__main__":
    main()
