"""Sentinel Researcher (plan item 8a): research strong new shadow items and send each result to Telegram, in shadow.

For each shadow item (data/shadow.json) first seen in the last `sentinel.window_hours`, with a novelty score of at
least `sentinel.min_score`, not covered and not researched before, at most `sentinel.max_per_run` a run:
1. Read the primary report: only on a host listed for a shadow feed or watched page in sources.yaml (or on
   editorial.primary_hosts), only when robots.txt allows it then, through digest/primary.py (HTTPS, no scripts,
   redirects only to allowed hosts, instruction-like sentences removed). A Hacker News trigger is never fetched.
2. Look for a second, independent source: another collected shadow item from a different site whose title shares
   enough words with this one. Found by code, not by a model. None found means the story stays single-source.
3. Ask the Researcher (skills/sentinel-research, job `sentinel`: local model first, free cloud fallback) for claims
   with exact quotes and indicators. Code keeps only the claims whose quote and the indicators whose value appear
   in the report text.
4. Send a research card to Telegram and keep the record privately (~/.watchfloor/sentinel/). Nothing is published,
   committed or sent to LinkedIn. The Writer and Checker (items 8b, 8c) build on these records.

  python -m digest.run sentinel             # on the Mac, after the brief (mac/run_brief.sh)
  python -m digest.sentinel research [--dry-run]
"""
from __future__ import annotations

import argparse
import json
import logging
import re
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import llm, novelty, primary
from . import registry as R
from .config import load_config
from .render import parse_json

ROOT = Path(__file__).resolve().parent.parent
SHADOW = ROOT / "data" / "shadow.json"
INDICATOR_TYPES = {"package", "version", "domain", "url", "ip", "hash", "file", "repository", "cve", "account", "other"}
log = logging.getLogger("digest.sentinel")


def store() -> Path:
    return llm._state_dir() / "sentinel"


def hosts(cfg: dict) -> list[str]:
    """Hosts the Researcher may read: the terms-checked domains of shadow feeds and watched pages (with and without
    www.), plus editorial.primary_hosts. Trigger sources (Hacker News) are never a source."""
    out = list((cfg.get("editorial") or {}).get("primary_hosts") or [])
    for s in cfg.get("shadow_feeds", []) + [w for w in cfg.get("watched", []) if w.get("kind") != "trigger"]:
        for d in s.get("domains") or []:
            out += [d, d if d.startswith("www.") else f"www.{d}"]
    return sorted(set(out))


def _host(url: str) -> str:
    h = (urlsplit(url).hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def candidates(shadow: dict, done: set[str], now: datetime, sc: dict) -> list[dict]:
    """Shadow items worth researching, best first."""
    cut = (now - timedelta(hours=sc.get("window_hours", 48))).isoformat()
    got = [i for i in shadow.get("items", []) if (i.get("first_seen") or "") >= cut and not i.get("covered")
           and (i.get("score") or 0) >= sc.get("min_score", novelty.SLOT_MIN) and i.get("url") not in done]
    return sorted(got, key=lambda i: (-(i.get("score") or 0), i.get("first_seen") or ""))[: sc.get("max_per_run", 3)]


def second_source(item: dict, shadow: dict) -> dict | None:
    """Another collected item from a different site about the same story (shared title words, as novelty.is_covered
    matches headlines). Independent means a different site: the same lab's two posts are one source."""
    w = novelty._words(item.get("title") or "")
    best, best_n = None, 0
    for o in shadow.get("items", []):
        if not o.get("url") or _host(o["url"]) == _host(item.get("url") or ""):
            continue
        h = novelty._words(o.get("title") or "")
        n = len(w & h)
        if w and h and n >= 2 and n >= 0.4 * min(len(w), len(h)) and n > best_n:
            best, best_n = o, n
    return {"title": best["title"], "url": best["url"], "source": best.get("source")} if best else None


def _norm(s: str) -> str:
    return " ".join(str(s).replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"').split()).lower()


def ground(res: dict, text: str) -> tuple[dict, int]:
    """Keep only claims whose quote (5 to 40 words) and indicators whose value appear in the report text. Returns
    the cleaned result and how many entries were dropped."""
    body, dropped = _norm(text), 0
    claims = []
    for c in res.get("claims") or []:
        q = _norm(c.get("quote") or "") if isinstance(c, dict) else ""
        if q and c.get("claim") and 5 <= len(q.split()) <= 40 and q in body:
            claims.append({"claim": str(c["claim"])[:300], "quote": str(c["quote"])[:400]})
        else:
            dropped += 1
    inds = []
    for i in res.get("indicators") or []:
        v = str(i.get("value") or "") if isinstance(i, dict) else ""
        if v.strip() and _norm(v) in body and i.get("type") in INDICATOR_TYPES:  # v is "" unless i is a dict
            inds.append({"type": i["type"], "value": v.strip()[:200]})
        else:
            dropped += 1
    out = {"headline": str(res.get("headline") or "")[:200], "simple": str(res.get("simple") or "")[:600],
           "attack_type": str(res.get("attack_type") or "")[:40], "claims": claims[:8], "indicators": inds[:20],
           "affected": [str(a)[:120] for a in (res.get("affected") or []) if _norm(a) in body][:5],
           "actions": [str(a)[:200] for a in (res.get("actions") or [])][:5]}
    return out, dropped


def research(text: str, cfg: dict, run_id: str) -> tuple[dict, str, int]:
    """The Researcher's grounded result, the provider that wrote it, and the entries dropped. Raises when no
    provider gives a result with at least one grounded claim."""
    lc = llm.any_json(cfg["llm"])
    system, meta = R.assemble("researcher")
    user = f"<report>\n{text}\n</report>"
    last = None
    for name in llm.chain(lc):
        if name == "local" and not llm.local_up(lc):
            continue
        pc = lc["providers"].get(name) or {}
        ok, need, limit = R.fits(pc, system, user)
        row = {"run": run_id, "job": "sentinel", "role": "researcher", "provider": name, "assets": meta["assets"],
               "system_sha": meta["system_sha"], "system_chars": meta["system_chars"], "user_chars": len(user),
               "est_tokens": need, "context_limit": limit}
        if not ok:
            R.trace(row | {"outcome": "skipped", "reason": "context"})
            continue
        try:
            res, dropped = ground(parse_json(llm.complete(name, lc, system, user)), text)
        except Exception as e:  # noqa: BLE001  try the next provider
            R.trace(row | {"outcome": "error", "reason": type(e).__name__})
            last = e
            log.warning("researcher %s failed: %s", name, type(e).__name__)
            continue
        u = pc.get("_last_usage") or {}
        R.trace(row | {"model": pc.get("_used_model"), "outcome": "ok" if res["claims"] else "empty",
                       "tokens_in": u.get("prompt_tokens"), "tokens_out": u.get("completion_tokens")})
        if res["claims"]:
            return res, name, dropped
        last = RuntimeError("no claim with an exact quote")
    raise RuntimeError(f"no provider gave a grounded result ({type(last).__name__ if last else 'none tried'})")


def card(rec: dict) -> str:
    r = rec.get("research") or {}
    second = rec.get("second_source")
    lines = ["Sentinel research (shadow: nothing published)", f"{rec['source']}: {rec['title']}", rec["url"],
             f"Score {rec['score']} ({', '.join(rec.get('topics') or [])})"]
    if rec.get("error"):
        return "\n".join(lines + [f"Not researched: {rec['error']}"])
    lines += ["", r.get("headline", ""), r.get("simple", ""), "",
              f"Second source: {second['source']}: {second['title']}\n{second['url']}" if second
              else "Second source: none found yet (single source: Reported)", ""]
    for c in r.get("claims", []):
        lines.append(f"- {c['claim']}\n  \"{c['quote']}\"")
    if r.get("indicators"):
        lines.append("\nIndicators: " + "; ".join(f"{i['type']} {i['value']}" for i in r["indicators"]))
    if r.get("actions"):
        lines.append("Report's actions: " + "; ".join(r["actions"]))
    lines.append(f"\nModel: {rec['provider']}. Dropped (not in the report): {rec['dropped']}. "
                 f"Instruction-like sentences removed: {rec.get('redacted', 0)}.")
    return "\n".join(lines)


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:50].rstrip("-") or "item"


def run(cfg: dict | None = None, now: datetime | None = None, dry: bool = False, send=None, get=None,
        fetch=None) -> list[dict]:
    """Research today's candidates; returns the records. `send`, `get` (robots.txt) and `fetch` (primary.fetch)
    replace Telegram and the network in tests."""
    from .shadow import _http, robots_allow  # noqa: PLC0415
    cfg = cfg or load_config()
    now = now or datetime.now(timezone.utc)
    sc = cfg.get("sentinel") or {}
    shadow = json.loads(SHADOW.read_text()) if SHADOW.exists() else {}
    done_f = store() / "researched.json"
    done = json.loads(done_f.read_text()) if done_f.exists() else {}
    allowed_hosts = hosts(cfg)
    fetch = fetch or primary.fetch
    if send is None:
        from .ai_notes import telegram as send  # noqa: PLC0415
    run_id = f"sentinel-{int(time.time())}"
    out = []
    for it in candidates(shadow, set(done), now, sc):
        rec = {k: it.get(k) for k in ("title", "url", "source", "tier", "score", "topics", "first_seen")}
        rec |= {"researched_at": now.isoformat(timespec="seconds"), "second_source": second_source(it, shadow)}
        why = primary.allowed(it["url"], allowed_hosts)
        if not why and not robots_allow(it["url"], get or _http):
            why = "robots.txt does not allow it"
        got = {"error": why} if why else fetch(it["url"], allowed_hosts, sc.get("report_chars", 12000))
        if "error" in got:
            rec["error"] = f"primary report not read ({got['error']})"
        else:
            rec |= {"final_url": got["final_url"], "source_sha256": got["source_sha256"],
                    "redacted": got.get("redacted", 0), "page_published": got.get("page_published")}
            try:
                rec["research"], rec["provider"], rec["dropped"] = research(got["text"], cfg, run_id)
            except Exception as e:  # noqa: BLE001  one item failing never stops the others
                rec["error"] = str(e)[:200]
        out.append(rec)
        if dry:
            print(card(rec), "\n")
            continue
        store().mkdir(parents=True, exist_ok=True)
        (store() / f"{now:%Y-%m-%d}-{_slug(rec['title'] or '')}.json").write_text(json.dumps(rec, indent=1))
        send(card(rec))
        done[it["url"]] = rec["researched_at"]        # one attempt per item: a failure is reported, not retried daily
        done_f.write_text(json.dumps(done, indent=1))
    log.info("sentinel: %d item(s) researched", len(out))
    return out


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser(prog="digest.sentinel")
    ap.add_argument("cmd", choices=["research"])
    ap.add_argument("--dry-run", action="store_true", help="print the cards; send and keep nothing")
    a = ap.parse_args(argv)
    run(dry=a.dry_run)


if __name__ == "__main__":
    main()
