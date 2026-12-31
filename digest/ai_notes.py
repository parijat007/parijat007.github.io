"""AI Security notes on autopilot: a short daily note and a weekly Spotlight, drafted by the local model (cloud
models if it is down), approved by the owner in Telegram, then published to /expert-zone/ (and from there to LinkedIn).

    python -m digest.ai_notes auto        # daily, or the weekly Spotlight on Wednesdays (Mac, after the brief)
    python -m digest.ai_notes daily|weekly [--dry-run]
    python -m digest.ai_notes publish ID  # what "/note ok ID" in Telegram runs

Rules that keep a model-written note publishable:
- Inputs are only what the brief collected (state/inputs/*.json.gz): every source must be one of those URLs.
- Every CVE, advisory id, version, percentage and number must appear in those inputs (render.ground_facts);
  a sentence that fails is sent back once, then removed.
- "confirmed" only for a claim backed by an authority or vendor source; everything else is "reported".
- No AI news worth a note means no note: a quiet day produces nothing, never filler.
- Nothing is published until the owner replies /note ok ID. Drafts stay on the Mac (~/.watchfloor/notes).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import llm
from . import drafts_store
from .config import load_config
from .post_judge import tokens
from .render import CAN_CONFIRM, SERIES_PREFIX, clean_title, ground_facts, note_url, parse_json, series_for

ROOT = Path(__file__).resolve().parent.parent
INPUTS = ROOT / "state" / "inputs"
DRAFTS = Path(os.environ.get("WF_NOTES_DIR", Path.home() / ".watchfloor" / "notes"))
log = logging.getLogger("digest.ai_notes")

AI = re.compile(r"\b(AI|LLMs?|large language models?|agents?|agentic|MCP|model context protocol|prompt injection|"
                r"jailbreak|copilot|langflow|langchain|llama|openai|anthropic|claude|gemini|chatgpt|gpt-\d|"
                r"hugging ?face|machine learning|model (?:poisoning|theft|weights)|RAG|vector (?:db|database))\b", re.I)
PENDING = "awaiting the owner's approval"     # draft metadata; publish() turns it into "approved by the owner"
BANNED = re.compile(r"\b(landscape|delve|elevate|paradigm|testament|substrate|furthermore|moreover|in conclusion|game-?changer)\b", re.I)

SIMPLE = """In simple words: also write for a reader who is not a security expert.
- "plain": "what" (what happened), "who" (who is affected) and "do" (the one thing to do now). Each one to three
  short sentences of under 25 words, everyday words, no acronyms. Name the tools or products readers use.
- "plain.terms": up to four technical words the page uses, each explained in one short everyday sentence.
- "affected": two to five yes/no questions a reader can check alone (a file, folder, version, setting or product
  named in the items), each ending with "?". Use only details from the items; use [] if they give none.
- "affected_note": one sentence on what to do if any answer is yes, or null.
The same fact rules apply: nothing in these fields that is not in the items."""

SIMPLE_JSON = (' "plain": {{"what": "<...>", "who": "<...>", "do": "<...>", "terms": [{{"term": "<word>", '
               '"means": "<everyday sentence>"}}]}},\n "affected": ["<yes/no question?>"], "affected_note": "<sentence or null>",\n')
PLAIN_MAX_WORDS = 30

SYSTEM = """You are a senior detection and response architect writing an AI Security {kind} note for practitioners.
Write ONLY from the items in <items>. Never add a fact, number, CVE, version, product, date or name that is not
in them. If the items do not support a section, leave it out.

Status: a claim is "confirmed" only when an item from an authority or vendor source states it; anything from
press, research, honeypots or social posts is "reported". Keep every caveat an item attaches to a figure.
A fix step is copied whole (upgrade AND the rotation/restriction the item requires).

Voice: confident, specific, plain. No hype, no emojis, no rhetorical questions. Never use: landscape, delve,
elevate, paradigm, testament, substrate, furthermore, moreover, in conclusion, game-changer. Spell out a less common acronym the first time (MCP, RAG); "AI" and "LLM" need no expansion.

""" + SIMPLE + """

Return JSON only:
{{"title": "<specific finding, under 80 characters; no series name or prefix>",
 "summary": "<2-3 sentences: what happened and why a defender should care>",
 "body": [{{"heading": "What happened" | "How the attack works" | "Why it matters", "markdown": "<paragraphs>"}}],
 "actions": [{{"verb": "Patch|Inventory|Contain|Hunt|Detect", "text": "<one concrete step>"}}],
 "hunt": "<log source and event names to look for, only if an item gives them, else null>",
 "status": [{{"claim": "<short claim>", "state": "confirmed|reported", "note": "<who says so>"}}],
""" + SIMPLE_JSON + """ "sources": [{{"title": "<item title>", "url": "<item url, exactly as given>"}}],
 "visual": {{"title": "<image headline, under 60 characters>", "steps": ["<only if the items describe a real sequence>"],
            "figures": [{{"value": "<a number from the items>", "label": "<what it counts>", "state": "confirmed|reported"}}]}}}}
{size}"""

SIZE = {"daily": "Length: 250 to 450 words in body. One to three items; lead with the most consequential.",
        "weekly": "Length: 700 to 1,100 words in body, with an attack walk-through when the items allow it. "
                  "Cover the week's three to five most consequential items as one story where they connect."}


def load_items(days: int, today: date | None = None) -> list[dict]:
    today = today or datetime.now(timezone.utc).date()
    seen, out = set(), []
    for i in range(days):
        f = INPUTS / f"{today - timedelta(days=i)}.json.gz"
        if not f.exists():
            continue
        for it in json.load(gzip.open(f, "rt")):
            if it["url"] not in seen:
                seen.add(it["url"])
                out.append(it)
    return out


def ai_items(items: list[dict]) -> list[dict]:
    hits = [it for it in items if AI.search(f"{it.get('title', '')} {str(it.get('text', ''))[:800]}")]
    rank = {"authority": 0, "vendor": 1, "research": 2, "press": 3}
    return sorted(hits, key=lambda it: (it.get("source_type") == "github_repo", rank.get(it.get("source_tier"), 4)))


def worth_a_note(items: list[dict]) -> bool:
    """At least one AI item that is not just a new GitHub repository."""
    return any(it.get("source_type") != "github_repo" for it in items)


def _user(items: list[dict]) -> str:
    rows = [{k: it.get(k) for k in ("title", "url", "source_name", "source_tier", "published", "cves", "kev")}
            | {"text": str(it.get("text", ""))[:9000 if it.get("source_type") == "reference" else 2500]} for it in items[:12]]
    return "<items>\n" + json.dumps(rows, ensure_ascii=False, indent=1).replace("</", "<\\/") + "\n</items>"


def check(note: dict, items: list[dict]) -> list[str]:
    allowed = {it["url"] for it in items} | {r for it in items for r in it.get("refs") or []}
    by_url = {it["url"]: it for it in items}
    known = tokens(json.dumps(items, ensure_ascii=False))
    problems = []
    if not note.get("title") or not note.get("summary") or not note.get("body"):
        problems.append("title, summary and body are required")
    for s in note.get("sources") or []:
        if s.get("url") not in allowed:
            problems.append(f"source not among the items, remove it: {s.get('url')}")
    for st in note.get("status") or []:
        if st.get("state") == "confirmed":
            backed = [by_url[s["url"]] for s in note.get("sources") or [] if s.get("url") in by_url]
            if not any(b.get("source_tier") in CAN_CONFIRM or b.get("kev") for b in backed):
                problems.append(f"'{st.get('claim')}' is marked confirmed but no authority or vendor source backs it")
    problems += simple_problems(note)
    text = json.dumps(note, ensure_ascii=False)
    for t in sorted(tokens(text) - known):
        problems.append(f"{t} is not in the items: remove it or the sentence carrying it")
    if (m := BANNED.search(text)):
        problems.append(f"banned word: {m[0]}")
    return problems


def simple_problems(note: dict) -> list[str]:
    """The "In simple words" box is for non-experts: required, short sentences, everyday words."""
    from .readability import PLAIN, SENT  # noqa: PLC0415
    pl = note.get("plain") or {}
    out = [f"plain.{k} is required (In simple words)" for k in ("what", "who", "do") if not str(pl.get(k) or "").strip()]
    for k in ("what", "who", "do"):
        for s in SENT.split(str(pl.get(k) or "").strip()):
            if len(s.split()) > PLAIN_MAX_WORDS:
                out.append(f"plain.{k}: split this sentence (over {PLAIN_MAX_WORDS} words): {s[:80]}")
            for hard, easy in PLAIN.items():
                if re.search(r"\b" + re.escape(hard) + r"\b", s, re.I):
                    out.append(f"plain.{k}: use '{easy}' instead of '{hard}'")
    for q in note.get("affected") or []:
        if not str(q).strip().endswith("?"):
            out.append(f"affected: make this a yes/no question ending with '?': {str(q)[:80]}")
    return out


def require_content(note: dict) -> None:
    """An empty note is a failure to report, never a draft to save (empty drafts went unnoticed 28 Nov - 1 Dec)."""
    missing = [k for k in ("title", "summary", "body") if not str(note.get(k) or "").strip()]
    if missing:
        raise RuntimeError(f"the note has no {', '.join(missing)} after the checks")


def scrub(note: dict, items: list[dict]) -> list[str]:
    """Last line of defence: remove any sentence still carrying a figure that is not in the items."""
    known = tokens(json.dumps(items, ensure_ascii=False))
    notes = []
    allowed = {it["url"] for it in items} | {r for it in items for r in it.get("refs") or []}
    by_url = {it["url"]: it for it in items}
    bad = [s for s in note.get("sources") or [] if s.get("url") not in allowed]
    note["sources"] = [s for s in note.get("sources") or [] if s.get("url") in allowed]
    notes += [f"source removed (not among the inputs): {s.get('url')}" for s in bad]
    backed = any(by_url[s["url"]].get("source_tier") in CAN_CONFIRM or by_url[s["url"]].get("kev")
                 for s in note["sources"] if s["url"] in by_url)
    for st in note.get("status") or []:
        if st.get("state") == "confirmed" and not backed:
            st["state"] = "reported"
            notes.append(f"downgraded to reported: {st.get('claim')}")
    for sec in note.get("body") or []:
        e = {"summary": sec.get("markdown", ""), "headline": ""}
        notes += ground_facts(e, known)
        sec["markdown"] = e["summary"] or ""
    for a in note.get("actions") or []:
        e = {"action": a.get("text", ""), "headline": ""}
        notes += ground_facts(e, known)
        a["text"] = e["action"] or ""
    note["actions"] = [a for a in note.get("actions") or [] if a["text"]]
    e = {"summary": note.get("summary", ""), "hunt": note.get("hunt") or "", "headline": note.get("title", "")}
    notes += ground_facts(e, known)
    note.update(summary=e["summary"] or "", hunt=e["hunt"] or None, title=e["headline"])
    pl = note.get("plain") or {}
    for k in ("what", "who", "do"):
        e = {"summary": str(pl.get(k) or ""), "headline": ""}
        notes += ground_facts(e, known)
        pl[k] = e["summary"] or ""
    pl["terms"] = [x for x in pl.get("terms") or [] if not (tokens(f"{x.get('term')} {x.get('means')}") - known)]
    if pl:
        note["plain"] = pl
    keep = [q for q in note.get("affected") or [] if not (tokens(str(q)) - known)]
    notes += [f"affected question removed (detail not in the inputs): {q}" for q in note.get("affected") or [] if q not in keep]
    note["affected"] = keep
    v = note.get("visual") or {}
    v["figures"] = [f for f in v.get("figures") or [] if not (tokens(f"{f.get('value')} {f.get('label')}") - known)]
    return notes


LABEL = {"daily": "AI Daily", "weekly": "AI Spotlight", "topic": "AI Topic"}   # the site's series names (render.py)
PREFIX = {"daily": "ai-daily", "weekly": "ai-spotlight", "topic": "ai-topic"}


def draft(kind: str, items: list[dict], cfg: dict, system: str | None = None) -> tuple[dict, str]:
    label = "Spotlight" if kind == "weekly" else "Daily"
    system = system or SYSTEM.format(kind=label.lower(), label=label, size=SIZE[kind])
    user = _user(items)
    lc = llm.any_json(cfg["llm"])
    last_err = None
    for name in llm.chain(lc):
        if name == "local" and not llm.local_up(lc):
            continue
        try:
            note = parse_json(llm.complete(name, lc, system, user))
            for _ in range(2):
                problems = check(note, items)
                if not problems:
                    break
                log.info("%s draft sent back: %s", name, "; ".join(problems)[:300])
                note = parse_json(llm.complete(name, lc, system, user + "\n\nAn editor sent your draft back. Fix every "
                                  "point and return the whole JSON again:\n- " + "\n- ".join(problems) +
                                  "\n\n<previous>\n" + json.dumps(note, ensure_ascii=False) + "\n</previous>"))
            if not (note.get("title") and note.get("summary") and note.get("body")):
                raise RuntimeError("empty note after the editor's retries")   # try the next model, never save it
            return note, name
        except Exception as e:  # noqa: BLE001
            last_err = e
            log.warning("%s failed: %s", name, str(e)[:200])
    raise SystemExit(f"no model produced a note ({last_err})")


def slugify(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60].rstrip("-")


def to_markdown(note: dict, kind: str, day: date, provider: str, extra: dict | None = None) -> tuple[str, str]:
    label = LABEL[kind]
    title = clean_title(note["title"])          # the series is the label above the title, never in it (30 Dec)
    slug = f"{day}-{PREFIX[kind]}-{slugify(title)}"
    v = note.get("visual") or {}
    visual = {"kicker": label, "title": v.get("title") or title}
    if v.get("steps"):
        visual["steps"] = v["steps"][:5]
    if v.get("figures"):
        visual["figures"] = v["figures"][:3]
    fm = {"title": title, "date": day.isoformat(), "summary": note["summary"], "tlp": "CLEAR",
          "tags": ["AI security", *(extra or {}).pop("tags", [])], **(extra or {}), "visual": visual,
          **_simple_fields(note),
          "status": note.get("status") or [], "sources": note.get("sources") or [],
          "drafted_by": f"{provider} (model), {PENDING}"}
    body = []
    for sec in note.get("body") or []:
        if sec.get("markdown", "").strip():
            body.append(f"## {sec.get('heading', 'What happened')}\n\n{sec['markdown'].strip()}\n")
    acts = note.get("actions") or []
    if acts or note.get("hunt"):
        body.append("## What to do\n")
        body += [ln for a in acts if (ln := _action_line(a))]
        if note.get("hunt"):
            body.append(f"\n**Hunt** (adapt to your logging): {note['hunt']}")
        body.append("")
    md = "---\n" + yaml.safe_dump(fm, sort_keys=False, allow_unicode=True, width=110) + "---\n\n" + "\n".join(body)
    return slug, md


def _simple_fields(note: dict) -> dict:
    out = {}
    pl = {k: v for k, v in (note.get("plain") or {}).items() if v}
    if pl:
        out["plain"] = pl
    if note.get("affected"):
        out["affected"] = [str(q) for q in note["affected"]][:5]
        if note.get("affected_note"):
            out["affected_note"] = note["affected_note"]
    return out


VERBS = ("Patch", "Inventory", "Contain", "Hunt", "Detect")


def _action_line(a) -> str | None:
    """One "What to do" bullet. Models do not always keep the requested shape ({"verb", "text"}): accept a plain
    string, another key for the step, or a verb inside the text; skip anything with no step at all."""
    if isinstance(a, str):
        text, verb = a.strip(), ""
    elif isinstance(a, dict):
        text = str(a.get("text") or a.get("step") or a.get("action") or a.get("description") or "").strip()
        verb = str(a.get("verb") or a.get("type") or a.get("category") or "").strip()
    else:
        return None
    if not text:
        return None
    if not verb and (m := re.match(rf"^\**({'|'.join(VERBS)})\**\s*[:\-]\s*", text, re.I)):
        verb, text = m.group(1).capitalize(), text[m.end():]
    return f"- **{verb}:** {text}" if verb else f"- {text}"


def key(slug: str) -> str:
    """A short handle for a draft: Telegram button data is capped at 64 bytes, and slugs can be longer."""
    return hashlib.sha256(slug.encode()).hexdigest()[:12]


def content_sha(text: str) -> str:
    """The first 16 hex of the draft's SHA-256: carried on its Publish and Drop buttons, so a tap acts only on the
    exact text the owner was shown (cloud desk, digest/desk.py; the Mac desk checks it too)."""
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def settle_published() -> list[str]:
    """Mark local drafts whose note is already on the site (published by the cloud desk while the Mac was off), so
    the Mac never offers or publishes them again. Returns their ids."""
    done = [f for f in DRAFTS.glob("*.md") if (ROOT / "data" / "notes" / f.name).exists()] if DRAFTS.exists() else []
    for f in done:
        f.rename(f.with_suffix(".published"))
    return [f.stem for f in done]


def slug_for(k: str) -> str | None:
    """The draft a button's handle points to, or None if no such draft is waiting."""
    if not re.fullmatch(r"[0-9a-f]{12}", k or ""):
        return None
    return next((f.stem for f in DRAFTS.glob("*.md") if key(f.stem) == k), None)


def telegram(text: str, buttons: list[list[tuple[str, str]]] | None = None) -> bool:
    """Send a message to the owner; True only when Telegram accepted it (failures are logged, never raised)."""
    tok, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not (tok and chat):
        log.warning("telegram: no bot token or chat id in the environment; message not sent")
        return False
    import requests  # noqa: PLC0415
    body = {"chat_id": chat, "text": text[:4000], "disable_web_page_preview": True}
    if buttons:
        body["reply_markup"] = {"inline_keyboard": [[{"text": t, "callback_data": d} for t, d in row] for row in buttons]}
    try:
        r = requests.post(f"https://api.telegram.org/bot{tok}/sendMessage", timeout=30, json=body)
    except requests.RequestException as e:
        log.warning("telegram: send failed (%s)", type(e).__name__)
        return False
    if not r.ok:
        # Status and Telegram's own description only: the URL carries the token and is never logged.
        desc = (r.json().get("description") if r.headers.get("content-type", "").startswith("application/json") else "")
        log.warning("telegram: send failed: HTTP %s %s", r.status_code, (desc or "")[:120])
        return False
    log.info("telegram: draft notice sent")
    return True


def notify(slug: str, md: str, problems: list[str]) -> bool:
    fm = yaml.safe_load(md.split("---", 2)[1])
    msg = (f"Draft note: {fm['title']}\n\n{fm['summary']}\n\nSources: {len(fm['sources'])}. "
           + (f"Removed before you see it: {len(problems)} sentence(s) with figures not in the sources.\n" if problems else "")
           + (f"\nDrafted in the cloud: the Mac missed this morning's run (kept in your private drafts store).\n\n"
              if os.environ.get("WF_DRAFT_ORIGIN") == "cloud" else
              f"\nFull draft on the Mac: ~/.watchfloor/notes/{slug}.md\n\n")
           + f"No time limit: tap Publish or Drop whenever you are ready, or reply \"publish\" to this message. "
           + f"Typed backup: /note ok {slug}\n\n"
           + f"Text SHA-256: {hashlib.sha256(md.encode()).hexdigest()}")   # the cloud desk checks the whole hash
    k, h = key(slug), content_sha(md)
    return telegram(msg, [[("Publish", f"no:{k}:{h}"), ("Drop", f"nd:{k}:{h}")]])


def notify_failure(what: str, err: object) -> None:
    """Tell the owner a draft could not be made, so a missing post is never a mystery."""
    telegram(f"Watchfloor: the {what} draft could not be made today.\nReason: {str(err)[:300]}\n"
             "The brief is unaffected. Details: ~/Library/Logs/watchfloor.log on the Mac.")


def run(kind: str, dry: bool = False, today: date | None = None) -> Path | None:
    cfg = load_config()
    today = today or datetime.now(timezone.utc).date()
    items = ai_items(load_items(1 if kind == "daily" else 7, today))
    if not worth_a_note(items):
        log.info("no AI security news worth a %s note", kind)
        return None
    DRAFTS.mkdir(parents=True, exist_ok=True)
    if any(DRAFTS.glob(f"{today}-ai-{'spotlight' if kind == 'weekly' else 'daily'}-*.md")):
        log.info("a %s draft for %s already exists", kind, today)
        return None
    note, provider = draft(kind, items, cfg)
    removed = scrub(note, items)
    require_content(note)
    slug, md = to_markdown(note, kind, today, provider)
    if dry:
        print(md)
        return None
    f = DRAFTS / f"{slug}.md"
    f.write_text(md)
    drafts_store.push(slug, md)            # private store: the cloud desk sees it too (v4.6-3)
    from . import training  # noqa: PLC0415
    no_train = any(it.get("source_name") in set(cfg.get("no_train", [])) for it in items)
    training.on_drafted(slug, kind, provider, _user(items), md, no_train)   # private, for a future fine-tune
    log.info("draft %s (%s); %d sentence(s) removed", f, provider, len(removed))
    notify(slug, md, removed)
    return f


SLUG_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-(ai-(daily|spotlight|topic)|ez|press)-[a-z0-9-]+")   # ez: editorials
CLOUD_ART = re.compile(r"note-drafts-[0-9]{4}-[0-9]{2}-[0-9]{2}")


def _gh(path: str) -> bytes:
    gh = shutil.which("gh") or "/opt/homebrew/bin/gh"
    return subprocess.run([gh, "api", path], cwd=ROOT, capture_output=True, timeout=60, check=True).stdout


def fetch_cloud_drafts() -> int:
    """Copy drafts waiting in the private store (made in the cloud while the Mac was off) into the drafts folder, so
    an approved one is published here like any other. A draft already waiting, published or dropped on this Mac is
    left alone. Returns how many were added."""
    DRAFTS.mkdir(parents=True, exist_ok=True)
    added = 0
    for slug in drafts_store.names():
        if any((DRAFTS / f"{slug}{ext}").exists() for ext in (".md", ".published", ".dropped")):
            continue
        if (text := drafts_store.get(slug)) is not None:
            (DRAFTS / f"{slug}.md").write_text(text)
            added += 1
    if added:
        log.info("drafts store: %d draft(s) added", added)
    return added


def press_cleared(slug: str, text: str) -> None:
    """A Press editorial publishes only with an executive PASS for this exact text, whatever route asked (button,
    /note ok, CLI): no bypass for a failed, held or edited draft. Raises SystemExit with the reason otherwise."""
    if "-press-" not in slug:
        return
    f = DRAFTS / f".{slug}.review.json"
    try:
        rv = json.loads(f.read_text())
    except (OSError, ValueError):
        raise SystemExit(f"{slug}: no review record; run: python -m digest.run editorial review {slug}") from None
    if rv.get("decision"):                      # ChatGPT-led desk (v5.0 PR 2b): a non-OpenAI reviewer decides
        if rv["decision"] != "pass":
            raise SystemExit(f"{slug}: the review decision is {str(rv['decision']).upper()}; it cannot be published")
        if rv.get("draft_sha256") != hashlib.sha256(text.encode()).hexdigest():
            raise SystemExit(f"{slug}: the text changed after the review; import the corrected draft again")
        return
    ex = rv.get("executive") or {}
    if ex.get("status") == "off":
        return                                  # no executive reviewer configured at all
    if ex.get("status") != "pass":
        raise SystemExit(f"{slug}: executive review is {str(ex.get('status') or 'missing').upper()}; it cannot be "
                         f"published until it passes")
    if rv.get("draft_sha256") != hashlib.sha256(text.encode()).hexdigest():
        raise SystemExit(f"{slug}: the text changed after the executive review; re-run: "
                         f"python -m digest.run editorial review {slug}")


def clean_series(text: str, slug: str) -> str:
    """Front matter of a note written before 30 Dec 2026 (or by a model that still adds it): take the series name
    out of the title, the series tag and the image kicker, so a draft from the old code publishes clean. Only those
    lines change, so the rest of the note is byte for byte what the owner approved."""
    head, sep, rest = text.partition("\n---\n")
    out, series = [], series_for(slug)
    for ln in head.split("\n"):
        m = re.match(r"^title:\s*(['\"]?)(.*)\1\s*$", ln)
        if m and SERIES_PREFIX.match(m.group(2)):
            t = clean_title(m.group(2).replace("''", "'"))
            ln = "title: " + (t if re.fullmatch(r"[A-Za-z0-9][^:#'\"]*", t) else json.dumps(t, ensure_ascii=False))
        elif re.match(r"^\s+kicker:\s*AI Security (Daily|Spotlight|Topics?)\s*$", ln):
            ln = re.sub(r"AI Security (Daily|Spotlight|Topics?)", series, ln)
        elif re.match(r"^- AI Security (Daily|Spotlight|Topics?)\s*$", ln):
            continue
        out.append(ln)
    return "\n".join(out) + sep + rest


def publish(slug: str) -> str:
    """Move an approved draft into data/notes/ and push it (tools/publish.sh records it in the ledger)."""
    if not SLUG_RE.fullmatch(slug):
        raise SystemExit(f"not a note draft id: {slug}")
    from . import receipts  # noqa: PLC0415
    receipts.guard("website", slug)                  # never published twice (7 Dec), even if re-staged
    src = DRAFTS / f"{slug}.md"
    if not src.exists():
        raise SystemExit(f"no draft {slug}")
    dest = ROOT / "data" / "notes" / f"{slug}.md"
    # An editorial's proposed verdict is approved by this very step: the owner saw it in full before tapping.
    text = src.read_text()
    press_cleared(slug, text)
    # Draft metadata said "awaiting the owner's approval" (v4.9 decision: no false approval in a draft); this step
    # is the approval, so it is recorded here and nowhere earlier.
    # YAML folds long front-matter lines, so the phrase can be split across a line break and an indent (7 Dec: a
    # desk draft went live still saying "awaiting the owner's approval"); match it across that whitespace
    text = re.sub(r"\s+".join(map(re.escape, PENDING.split())), "approved by the owner", text, count=1)
    text = clean_series(text, slug)                  # drafts from before 30 Dec carried the series in the title
    dest.write_text(text.replace("\nverdict_status: proposed\n", "\nverdict_status: approved\n", 1))
    venv = ROOT / ".venv" / "bin" / "python"                # the Mac's venv; the cloud desk runs its own Python
    env = {**os.environ, "PYTHON": str(venv if venv.exists() else sys.executable), "PUBLISH_PREFER": "ours"}
    r = subprocess.run(["bash", "tools/publish.sh", f"note: {slug}"], cwd=ROOT, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"publish failed: {(r.stderr or r.stdout)[-300:]}")
    src.rename(src.with_suffix(".published"))
    from .linkedin import _site  # noqa: PLC0415
    receipts.record("website", slug, "accepted", url=note_url(_site(load_config()), slug),
                    note="pushed; verified when the page answers", text_sha256=receipts.text_sha(text))
    drafts_store.remove(slug, "published")
    from . import memory  # noqa: PLC0415
    memory.on_published(slug, text)                  # an approved example for editorial memory (v5.0 PR 2b)
    from . import training  # noqa: PLC0415
    training.on_published(slug, text)
    from .linkedin import _site  # noqa: PLC0415
    return note_url(_site(load_config()), slug)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["auto", "daily", "weekly", "publish"])
    ap.add_argument("id", nargs="?")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    if a.cmd == "publish":
        print(publish(a.id or ""))
        return
    kind = a.cmd if a.cmd != "auto" else ("weekly" if datetime.now(timezone.utc).weekday() == 2 else "daily")
    try:
        run(kind, a.dry_run)
    except (Exception, SystemExit) as e:  # noqa: BLE001  a failed draft must reach the owner, then still fail the step
        if isinstance(e, SystemExit) and e.code in (0, None):
            raise
        if not a.dry_run:
            notify_failure(f"AI {'Spotlight' if kind == 'weekly' else 'news'} note", e)
        raise


if __name__ == "__main__":
    main()
