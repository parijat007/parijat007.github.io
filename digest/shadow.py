"""Shadow sources (Sentinel plan item 3): supply-chain research feeds and malicious-package data.

Collected hourly into data/shadow.json for the weekly missed-topics check. Nothing here is sent to a model, ranked
into the brief or shown as a claim: shadow items only show what Watchfloor would have seen. Feed items carry the
score digest/novelty.py would give them, for comparison only. A source moves to the live brief only when the owner
changes its `stage` in sources.yaml.

  python -m digest.shadow            # collect once
"""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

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
log = logging.getLogger("digest.shadow")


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
    cov = novelty.covered(ROOT, now, cfg.get("repeat_suppression_days", 7)) if feeds else {}
    for it in feeds:
        items.setdefault(it["url"], _feed_entry(it, stamp, cov))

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
            "malware": {d: v for d, v in sorted(malware.items(), reverse=True) if d >= cutoff[:10]}}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1, ensure_ascii=False))
    log.info("shadow: %d feed items, %d malware days", len(data["items"]), len(data["malware"]))
    return data


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    update(load_config())


if __name__ == "__main__":
    main()
