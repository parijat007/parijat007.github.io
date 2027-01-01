"""Sentinel Researcher, Writer and Checker (plan items 8a-8c): research strong new shadow items, draft a story page
from each result, check the draft with a different model, and send the results to Telegram, in shadow.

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
4. The Writer (item 8b, same job) drafts a story page from the grounded record and the report: summary, body,
   actions, an In simple words box, an Am I affected checklist and a LinkedIn opening. The AI notes' checks apply
   (sources only from the inputs, research sources stay "reported", no figure the report lacks, plain words); one
   revision, then whatever still fails is removed.
5. The Checker (item 8c) reads the report and the finished draft on a free cloud model from verify.chain other
   than the writer's (never the local model) and lists the statements the report does not support.
6. Send a research card and a draft card (with the Checker's verdict) to Telegram and keep the record and the page
   draft privately (~/.watchfloor/sentinel/). Nothing is published, committed or sent to LinkedIn.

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


def _chain(role: str, user: str, cfg: dict, run_id: str, accept, names: list[str] | None = None):
    """Try the job's providers in order with the role's registry prompt. `accept(ask)` gets `ask(extra="")`, which
    sends the user message (plus any editor's note) and returns the text; it returns a result, or raises to move to
    the next provider. Every call writes one private trace row (IDs, hashes, sizes, tokens; never text)."""
    lc = llm.any_json(cfg["llm"])
    system, meta = R.assemble(role)
    last = None
    for name in (names if names is not None else llm.chain(lc)):
        if name not in lc["providers"]:
            continue
        if name == "local" and not llm.local_up(lc):
            continue
        pc = lc["providers"].get(name) or {}
        row = {"run": run_id, "job": "sentinel", "role": role, "provider": name, "assets": meta["assets"],
               "system_sha": meta["system_sha"], "system_chars": meta["system_chars"]}

        def ask(extra: str = "", name=name, pc=pc, row=row) -> str:
            u = user + extra
            ok, need, limit = R.fits(pc, system, u)
            r = row | {"user_chars": len(u), "est_tokens": need, "context_limit": limit}
            if not ok:
                R.trace(r | {"outcome": "skipped", "reason": "context"})
                raise RuntimeError("request does not fit the model's context")
            try:
                out = llm.complete(name, lc, system, u)
            except Exception as e:
                R.trace(r | {"outcome": "error", "reason": "timeout" if "Timeout" in str(e) else type(e).__name__})
                raise
            got = pc.get("_last_usage") or {}
            R.trace(r | {"model": pc.get("_used_model"), "outcome": "ok", "tokens_in": got.get("prompt_tokens"),
                         "tokens_out": got.get("completion_tokens")})
            return out

        try:
            return accept(ask), name
        except Exception as e:  # noqa: BLE001  try the next provider
            last = e
            log.warning("%s %s failed: %s", role, name, type(e).__name__)
    raise RuntimeError(f"no provider gave a usable result ({type(last).__name__ if last else 'none tried'})")


def research(text: str, cfg: dict, run_id: str) -> tuple[dict, str, int]:
    """The Researcher's grounded result, the provider that wrote it, and the entries dropped. Raises when no
    provider gives a result with at least one grounded claim."""
    def accept(ask):
        res, dropped = ground(parse_json(ask()), text)
        if not res["claims"]:
            raise ValueError("no claim with an exact quote")
        return res, dropped
    (res, dropped), name = _chain("researcher", f"<report>\n{text}\n</report>", cfg, run_id, accept)
    return res, name, dropped


OPENING_MAX = 200


def _items(rec: dict, text: str) -> list[dict]:
    """The Writer's inputs in the AI notes' item shape, so ai_notes.check and ai_notes.scrub apply unchanged."""
    out = [{"title": rec["title"], "url": rec["url"], "source_name": rec.get("source"),
            "source_tier": rec.get("tier"), "text": text}]
    if (s := rec.get("second_source")):
        out.append({"title": s["title"], "url": s["url"], "source_name": s.get("source"), "source_tier": "research",
                    "text": s["title"]})
    return out


def _opening_problems(op: str, known: set[str]) -> list[str]:
    from .ai_notes import BANNED  # noqa: PLC0415
    from .post_judge import tokens  # noqa: PLC0415
    out = [] if op.strip() else ["linkedin_opening is required"]
    if len(op) > OPENING_MAX:
        out.append(f"linkedin_opening is {len(op)} characters; keep it under {OPENING_MAX}")
    out += [f"linkedin_opening: {t} is not in the report" for t in sorted(tokens(op) - known)]
    if (m := BANNED.search(op)):
        out.append(f"linkedin_opening: banned word {m[0]}")
    return out


def write(rec: dict, text: str, cfg: dict, run_id: str) -> tuple[dict, str, list[str]]:
    """The Writer's page draft from a grounded research record and its report: (draft, provider, what the final
    clean-up removed). One revision with the editor's list, then ai_notes.scrub removes what still fails; a draft
    without a title, summary, body or a complete In simple words box is a failure, never a card."""
    from . import ai_notes as A  # noqa: PLC0415
    from .post_judge import tokens  # noqa: PLC0415
    items = _items(rec, text)
    known = tokens(json.dumps(items, ensure_ascii=False))
    research_in = {k: rec.get(k) for k in ("title", "url", "source", "tier", "page_published", "second_source")}
    research_in |= rec.get("research") or {}
    user = ("<research>\n" + json.dumps(research_in, ensure_ascii=False, indent=1).replace("</", "<\\/") +
            "\n</research>\n<report>\n" + text + "\n</report>")

    def accept(ask):
        note = parse_json(ask())
        problems = A.check(note, items) + _opening_problems(str(note.get("linkedin_opening") or ""), known)
        if problems:
            note = parse_json(ask("\n\nAn editor sent your draft back. Fix every point and return the whole JSON "
                                  "again:\n- " + "\n- ".join(problems) + "\n\n<previous>\n" +
                                  json.dumps(note, ensure_ascii=False) + "\n</previous>"))
        removed = A.scrub(note, items)
        if _opening_problems(str(note.get("linkedin_opening") or ""), known):
            removed.append("LinkedIn opening removed (failed the checks)")
            note["linkedin_opening"] = None
        A.require_content(note)
        if A.simple_problems(note):
            raise ValueError("In simple words box incomplete after the checks")
        return note, removed
    (note, removed), name = _chain("sentinel_writer", user, cfg, run_id, accept)
    return note, name, removed


def checker_chain(cfg: dict, writer: str) -> list[str]:
    """The Checker's providers: verify.chain without the local model and without the writer's provider, so the
    draft is always checked by a different, free cloud model."""
    return [n for n in (cfg.get("verify") or {}).get("chain") or [] if n not in ("local", writer)]


def check_draft(note: dict, text: str, writer: str, cfg: dict, run_id: str) -> dict:
    """{"verdict": "pass" | "fail" | "unavailable", "provider", "unsupported", "ignored"}. A statement the Checker
    names that is not in the draft is ignored (counted), so a confused checker cannot fail a draft on its own words.
    Never raises: no checker means "unavailable", shown as such."""
    draft = {k: note.get(k) for k in ("title", "summary", "body", "actions", "status", "plain", "affected",
                                       "affected_note", "linkedin_opening")}
    body = _norm(json.dumps(draft, ensure_ascii=False))
    user = (f"<report>\n{text}\n</report>\n<draft>\n" +
            json.dumps(draft, ensure_ascii=False, indent=1).replace("</", "<\\/") + "\n</draft>")

    def accept(ask):
        got = parse_json(ask())
        if not isinstance(got.get("unsupported"), list):
            raise ValueError("no unsupported list")
        return got["unsupported"]
    try:
        found, name = _chain("sentinel_checker", user, cfg, run_id, accept, names=checker_chain(cfg, writer))
    except Exception as e:  # noqa: BLE001
        return {"verdict": "unavailable", "provider": None, "unsupported": [], "ignored": 0,
                "reason": str(e)[:160]}
    real = [{"field": str(u.get("field") or "")[:40], "statement": str(u["statement"])[:300],
             "why": str(u.get("why") or "")[:200]}
            for u in found if isinstance(u, dict) and str(u.get("statement") or "").strip()
            and _norm(u["statement"]).strip(" .") in body]
    return {"verdict": "fail" if real else "pass", "provider": name, "unsupported": real[:10],
            "ignored": len(found) - len(real)}


def draft_markdown(rec: dict, note: dict, provider: str, day: str) -> str:
    """The page draft, kept privately on the Mac. Shadow: marked not for publication."""
    import yaml  # noqa: PLC0415
    from . import ai_notes as A  # noqa: PLC0415
    fm = {"title": note["title"], "date": day, "summary": note["summary"], "tlp": "CLEAR", "tags": ["Sentinel"],
          **A._simple_fields(note), "status": note.get("status") or [], "sources": note.get("sources") or [],
          "linkedin_opening": note.get("linkedin_opening"),
          "drafted_by": f"{provider} (model), Sentinel shadow draft: not for publication"}
    body = [f"## {sec.get('heading', 'What happened')}\n\n{sec['markdown'].strip()}\n"
            for sec in note.get("body") or [] if str(sec.get("markdown") or "").strip()]
    acts = [ln for a in note.get("actions") or [] if (ln := A._action_line(a))]
    if acts:
        body += ["## What to do\n", *acts, ""]
    return "---\n" + yaml.safe_dump(fm, sort_keys=False, allow_unicode=True, width=110) + "---\n\n" + "\n".join(body)


def draft_card(rec: dict) -> str:
    d, pl = rec["draft"], rec["draft"].get("plain") or {}
    lines = ["Sentinel draft (shadow: nothing published)", d["title"], rec["url"], "", d["summary"], "",
             "In simple words", f"What happened: {pl.get('what', '')}", f"Who is affected: {pl.get('who', '')}",
             f"What to do: {pl.get('do', '')}"]
    if d.get("affected"):
        lines += ["", "Am I affected?", *[f"- {q}" for q in d["affected"]]]
        if d.get("affected_note"):
            lines.append(d["affected_note"])
    if d.get("linkedin_opening"):
        lines += ["", f"LinkedIn opening: {d['linkedin_opening']}"]
    ck = rec.get("check") or {}
    if ck.get("verdict") == "pass":
        lines.append(f"\nChecker ({ck['provider']}): every statement is supported by the report.")
    elif ck.get("verdict") == "fail":
        lines.append(f"\nChecker ({ck['provider']}): {len(ck['unsupported'])} statement(s) not supported by the report:")
        lines += [f"- {u['field']}: \"{u['statement']}\" ({u['why']})" for u in ck["unsupported"]]
    elif ck:
        lines.append("\nChecker: unavailable (no other free cloud model answered); read it against the report.")
    lines.append(f"\nWriter: {rec['writer']}. Removed by the checks: {len(rec.get('draft_removed') or [])}. "
                 "Full page draft kept on the Mac.")
    return "\n".join(lines)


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
    if rec.get("draft_error"):
        lines.append(f"No page draft: {rec['draft_error']}")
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
            if "research" in rec:
                try:                                       # Writer (item 8b): a failure keeps the research card
                    rec["draft"], rec["writer"], rec["draft_removed"] = write(rec, got["text"], cfg, run_id)
                except Exception as e:  # noqa: BLE001
                    rec["draft_error"] = str(e)[:200]
            if "draft" in rec:                             # Checker (item 8c): a different free cloud model
                rec["check"] = check_draft(rec["draft"], got["text"], rec["writer"], cfg, run_id)
        out.append(rec)
        msgs = [card(rec)] + ([draft_card(rec)] if rec.get("draft") else [])
        if dry:
            print("\n\n".join(msgs), "\n")
            continue
        store().mkdir(parents=True, exist_ok=True)
        base = store() / f"{now:%Y-%m-%d}-{_slug(rec['title'] or '')}"
        base.with_suffix(".json").write_text(json.dumps(rec, indent=1))
        if rec.get("draft"):
            base.with_suffix(".md").write_text(draft_markdown(rec, rec["draft"], rec["writer"], f"{now:%Y-%m-%d}"))
        for m in msgs:
            send(m)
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
