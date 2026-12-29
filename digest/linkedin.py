"""LinkedIn agent: draft -> check -> you approve -> publish. Nothing posts by itself.

  python -m digest.linkedin auth                 # one-time: sign in to LinkedIn, token saved to Keychain
  python -m digest.linkedin draft --from note    # draft a post from the latest analyst note
  python -m digest.linkedin draft --from brief   # ...or from today's brief
  python -m digest.linkedin draft --from file post-idea.md
  python -m digest.linkedin list                 # drafts waiting for you
  python -m digest.linkedin show <id>
  python -m digest.linkedin judge <id>           # re-run the judge (after you edit a draft)
  python -m digest.linkedin publish <id>         # judge, show post and image, ask "Publish? [y/N]"
  python -m digest.linkedin status               # token expiry and author
  python -m digest.linkedin autopilot            # Mac, every 10 min: draft new notes, act on Telegram replies

Drafts live outside the public repo (~/.watchfloor/linkedin). The model writes only from the
source you point it at; every draft is checked (length, banned words, links, employer names)
before you see it, gets a branded image drawn from the source (digest/post_visual.py), and is
reviewed by the judge (digest/post_judge.py): facts matched against the source, then a second
model. Publishing is blocked unless the judge passes, and you still approve every post. Publishing uses LinkedIn's own API for your own profile (scope
w_member_social), never browser automation.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import logging
import os
import re
import secrets
import subprocess
import sys
import time
import urllib.parse
import webbrowser
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
import yaml

from . import llm, post_judge, post_visual
from .config import load_config
from .render import is_press, note_url

log = logging.getLogger("digest.linkedin")
ROOT = Path(__file__).resolve().parent.parent
STORE = Path(os.environ.get("WF_LINKEDIN_DIR", Path.home() / ".watchfloor" / "linkedin"))
API = "https://api.linkedin.com"
MAX_CHARS = 3000                       # LinkedIn commentary limit
BANNED = re.compile(r"\b(landscape|delve|elevate|paradigm|testament|substrate|furthermore|moreover|"
                    r"in conclusion|game[- ]changer|spearhead\w*|synerg\w*|thrilled|excited to share)\b", re.I)
URL_RE = re.compile(r"https?://[^\s)>\]\"'<]+")
KEYCHAIN_ACCOUNT = "watchfloor"
# Wording that could read as job-seeking, outside consulting, or speaking for an employer
EMPLOYMENT_RISK = re.compile(
    r"\b(open to (work|new (roles|opportunities))|looking for (a )?(new )?(role|job|opportunit\w+)|hire me|"
    r"for hire|freelanc\w*|consult(ing|ancy|ant)|my (services|clients?)|(dm|message) me for|"
    r"(my|our) (employer|company|team|organi[sz]ation|firm|soc)|at work (we|I)|in my (day )?job|"
    r"internal(ly)? (data|incident|tool)|on behalf of)\b", re.I)

SYSTEM = """You write LinkedIn posts for {name}, {headline}
Voice: a senior practitioner briefing other defenders. Confident, specific, plain. No hype, no emojis,
no "I'm excited", no motivational lines, no rhetorical questions, no engagement bait.
Never use: landscape, delve, elevate, paradigm, testament, substrate, furthermore, moreover, in conclusion, game-changer.

Facts (non-negotiable):
- Use ONLY facts in <source>. Do not add numbers, names, CVEs, versions, dates or claims that are not there.
- Keep "confirmed" and "reported" exactly as the source's status list marks them. Keep every caveat the
  source attaches to a figure (for example "flagged does not mean malicious").
- Copy a fix step whole: if the source says upgrade and then rotate or restrict, say both.
- Time words must be true: do not say "this month" or "this week" about something the source dates earlier.
- Never mention any employer or client, never imply you speak for one, never describe your own workplace.
- No job-seeking or sales language ("open to work", "hire me", "consulting", "services", "DM me").

Craft (how an expert post reads):
1. Opening: one or two sentences, under 200 characters, that state the finding and why it matters.
   LinkedIn cuts the post at about 210 characters, so the opening must stand alone. Spell out an acronym
   the first time ("Model Context Protocol (MCP)"). Write the opening in simple, everyday words that a
   reader outside security understands; keep the technical detail for the lines after it.
2. The evidence: a short lead-in line, then two to four "- " lines, one per data point, each with its
   number, its status (confirmed or reported) where the source gives one, and its caveat.
3. The mechanism in two or three sentences: how the attack works and why defenders' usual controls miss it.
4. "What to do this week:" then three to five "- " lines grouped by verb, each starting with one word and a
   colon: Patch, Inventory, Contain, Hunt (use the ones the source supports). Include a Hunt line whenever
   the source gives hunting or detection guidance, naming the log source and the event names it gives.
5. One closing sentence: the principle a defender should keep.
6. A line naming what the full write-up adds (framework mapping, sources, hunting guidance), then the
   link {link} on its own line, then three to five specific hashtags on the last line.
- 1,400 to 2,200 characters; every "- " line under 220 characters (split a long step in two). Plain text only:
  no markdown, no bullet symbols other than "-". No closing question: end on the principle, the link and the tags.

<example> shows the structure and voice to match. It is about a different subject: never reuse its facts,
numbers or wording.
<example>
{example}
</example>
Return only the post text."""


# ---------- secrets (env first, then macOS Keychain) ----------

def secret(name: str) -> str | None:
    return _keychain(name)


def _keychain(name: str) -> str | None:
    env = "WF_" + name.upper().replace("-", "_")
    if os.environ.get(env):
        return os.environ[env]
    if sys.platform == "darwin":
        r = subprocess.run(["security", "find-generic-password", "-a", KEYCHAIN_ACCOUNT, "-s", name, "-w"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            return r.stdout.strip()
    return None


def setting(name: str) -> str | None:
    """A non-secret value kept next to the secrets (member URN, token expiry date, Telegram chat id)."""
    return _keychain(name)


def save_secret(name: str, value: str) -> None:
    if sys.platform != "darwin":
        raise SystemExit(f"save {name} yourself: set WF_{name.upper().replace('-', '_')} in your environment")
    subprocess.run(["security", "add-generic-password", "-U", "-a", KEYCHAIN_ACCOUNT, "-s", name, "-w", value],
                   check=True, capture_output=True)


# ---------- LinkedIn "little text" format ----------

_RESERVED = re.compile(r"([\\|{}@\[\]()<>#*_~])")
_HASHTAG = re.compile(r"(?<!\w)#([A-Za-z][A-Za-z0-9_]{1,60})")


def little_text(text: str) -> str:
    """Escape LinkedIn's reserved characters; keep #hashtags working and URLs intact."""
    out, pos = [], 0
    for m in URL_RE.finditer(text):
        out.append(_escape_plain(text[pos:m.start()]))
        out.append(m.group(0))          # URLs are auto-linked; escaping would break them
        pos = m.end()
    out.append(_escape_plain(text[pos:]))
    return "".join(out)


def _escape_plain(s: str) -> str:
    tags: list[str] = []

    def keep(m: re.Match) -> str:
        tags.append(m.group(1))
        return f"\x00{len(tags) - 1}\x00"
    s = _HASHTAG.sub(keep, s)
    s = _RESERVED.sub(r"\\\1", s)
    return re.sub(r"\x00(\d+)\x00", lambda m: "{hashtag|\\#|" + tags[int(m.group(1))] + "}", s)


# ---------- sources ----------

def _site(cfg: dict) -> str:
    return (cfg.get("site", {}).get("url") or "").rstrip("/")


def note_drafted(base: str, stem: str, drafted: set) -> bool:
    """True if a draft already links to this note, at its /expert-zone/ address or, for drafts made before
    v4.6-4, its old /notes/ address, so a recent note is not drafted twice after the move."""
    return note_url(base, stem) in drafted or note_url(base, stem, old=True) in drafted


def source_from_note(cfg: dict, stem: str | None = None) -> dict:
    notes = sorted((ROOT / "data" / "notes").glob("*.md"), reverse=True)
    if stem:
        notes = [n for n in notes if n.stem == stem]
    if not notes:
        raise SystemExit("no analyst notes in data/notes/")
    f = notes[0]
    raw = f.read_text()
    _, fm, body = raw.split("---", 2)
    meta = yaml.safe_load(fm)
    return {"kind": "note", "title": meta["title"], "summary": meta.get("summary", ""),
            "text": f"{meta.get('summary', '')}\n\n{body[:9000]}", "raw": raw,
            "visual": post_visual.spec_from_note(meta),
            "link": note_url(_site(cfg), f.stem), "urls": URL_RE.findall(raw)}


def trends_step(cfg: dict) -> None:
    """On the 1st to the 3rd, draft last month's KEV trends once (autopilot step 1b)."""
    now = datetime.now(timezone.utc)
    if now.day > 3:
        return
    try:
        src = source_from_trends(cfg)
        drafted = {(json.loads(f.read_text()).get("source") or {}).get("link") for f in STORE.glob("*.json")}
        last = (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
        if src["link"].rstrip("/").endswith(last) and src["link"] not in drafted:
            notify_draft(draft(cfg, src))
    except SystemExit as e:
        log.info("no trends to draft (%s)", e)


def source_from_trends(cfg: dict, month: str | None = None) -> dict:
    """A month of KEV trends (data/trends/YYYY-MM.json). Every figure in it is counted from CISA KEV."""
    from . import kev_trends  # noqa: PLC0415
    files = sorted((ROOT / "data" / "trends").glob("*.json"), reverse=True)
    f = next((x for x in files if x.stem == month), None) if month else \
        next((x for x in files if not json.loads(x.read_text()).get("partial")), None)
    if not f:
        raise SystemExit("no finished month in data/trends/ (run python -m digest.kev_trends --last)")
    t = json.loads(f.read_text())
    label = datetime.strptime(t["month"], "%Y-%m").strftime("%B %Y")
    lines = [f"What attackers exploited in {label}: CISA KEV, counted from the catalog.",
             f"Added: {t['total']}" + ("" if t["partial"] else
                                       f" (previous month {t['previous_month']}, 12-month average {t['avg_12m']})"),
             f"Known ransomware use: {t['ransomware_known']}",
             f"Entries with CVE ids from {t['old_cutoff_year']} or earlier: {t['old_cves']}",
             f"Median days from listing to federal due date: {t['median_window']}",
             "Most listed vendors: " + ", ".join(f"{v} ({n})" for v, n in t["vendors"]),
             "Most common weaknesses: " + ", ".join(f"{name or c} {c} ({n})" for c, name, n in t["cwes"]),
             "What to do:"] + [f"- {a['verb']}: {a['text']}" for a in t["actions"]] + \
        ["Entries:"] + [f"- {e['cve']} {e['vendor']} {e['product']}: {e['name']} (added {e['added']}, due {e['due']}"
                        + (", known ransomware use" if e["ransomware"] else "") + ")" for e in t["entries"]]
    text = "\n".join(lines)
    return {"kind": "trends", "title": f"KEV trends {label}", "summary": lines[0], "text": text[:9000],
            "raw": json.dumps(t, ensure_ascii=False) + "\n" + text, "visual": kev_trends.visual(t),
            "link": f"{_site(cfg)}/trends/{t['month']}/", "urls": [t["source"]]}


def note_source(cfg: dict, stem: str) -> dict | None:
    """The source for a draft made from a note, re-read from the repo (drafts made before images existed)."""
    f = ROOT / "data" / "notes" / f"{stem}.md"
    if not f.exists():
        return None
    raw = f.read_text()
    meta = yaml.safe_load(raw.split("---", 2)[1])
    return {"raw": raw, "visual": post_visual.spec_from_note(meta)}


def source_from_brief(cfg: dict) -> dict:
    briefs = sorted((ROOT / "data" / "briefs").glob("*.json"), reverse=True)
    if not briefs:
        raise SystemExit("no briefs in data/briefs/")
    b = json.loads(briefs[0].read_text())
    lines = [f"Pulse: {b.get('executive_pulse', '')}"]
    for e in b.get("items", [])[:5]:
        if e.get("category") == "GITHUB_REPO":
            continue
        lines.append(f"- {e['headline']} | label: {e.get('exploitation')} | severity: {e.get('severity')} | "
                     f"action: {e.get('action')} | fixed: {e.get('fixed_versions')} | source: {e.get('primary_source')}")
    return {"kind": "brief", "title": f"Threat brief {b['run_date']}", "summary": b.get("executive_pulse", ""),
            "text": "\n".join(lines), "raw": json.dumps(b, ensure_ascii=False),
            "visual": {"kicker": "Daily threat brief", "title": f"Threat brief {b['run_date']}",
                       "detail": b.get("executive_pulse", "")},
            "link": f"{_site(cfg)}/brief/{b['run_date']}/", "urls": URL_RE.findall(json.dumps(b))}


def source_from_file(cfg: dict, path: str) -> dict:
    text = Path(path).read_text()
    return {"kind": "file", "title": Path(path).stem, "text": text[:9000], "raw": text, "link": _site(cfg) + "/",
            "urls": URL_RE.findall(text)}


# ---------- drafting and checks ----------

def check(text: str, src: dict, cfg: dict) -> list[str]:
    """Return problems; an empty list means the draft can be shown to you for approval."""
    problems = []
    if len(text) > MAX_CHARS:
        problems.append(f"too long: {len(text)} > {MAX_CHARS} characters")
    if len(text) < 200:
        problems.append("too short to be useful")
    if (m := BANNED.search(text)):
        problems.append(f"banned phrase: {m.group(0)!r}")
    if src["link"] not in text:
        problems.append(f"missing the link {src['link']}")
    allowed = {src["link"].rstrip("/")} | {u.rstrip("/.,") for u in src["urls"]}
    site = _site(cfg)
    for u in URL_RE.findall(text):
        u = u.rstrip("/.,")
        if u not in allowed and not (site and u.startswith(site)):
            problems.append(f"link not in the source: {u}")
    for org in cfg.get("linkedin", {}).get("never_name", []):
        if re.search(rf"\b{re.escape(org)}\b", text, re.I):
            problems.append(f"names {org!r}: posts must not mention employers or clients")
    if (m := EMPLOYMENT_RISK.search(text)):
        problems.append(f"employment-sensitive wording: {m.group(0)!r} (no job-seeking, consulting or workplace references)")
    if len(re.findall(r"(?<!\w)#\w+", text)) > 5:
        problems.append("more than five hashtags")
    if not src.get("no_craft"):
        problems += style_problems(text)
    return problems + craft(text, src)


OPENING_MAX = 210                      # LinkedIn shows about this much before "see more"


def craft(text: str, src: dict) -> list[str]:
    """Structure an expert post needs. Applied to model drafts of notes and briefs; not to the
    plain fallback, and not at publish time, so a post you edited by hand is never blocked on style."""
    if src.get("kind") not in ("note", "brief", "trends") or src.get("no_craft"):
        return []
    problems = []
    opening = text.strip().split("\n\n", 1)[0]
    if len(opening) > OPENING_MAX:
        problems.append(f"opening paragraph is {len(opening)} characters; keep it under 200 so it shows "
                        "in full before 'see more'")
    actions = [ln for ln in text.splitlines() if re.match(r"^- (Patch|Inventory|Contain|Hunt|Detect|Harden|"
                                                          r"Restrict|Rotate|Monitor|Mitigate)\b", ln)]
    if len(actions) < 2:
        problems.append("the action list needs two to five lines that start with a verb and a colon "
                        "(Patch:, Inventory:, Contain:, Hunt:)")
    if re.search(r"(?mi)^#+\s*hunt|\*\*hunt", src.get("text", "")) and not re.search(r"(?m)^- Hunt\b", text):
        problems.append("the source gives hunting guidance: add a '- Hunt:' line naming its log source and events")
    if len(text) > POST_MAX:
        problems.append(f"{len(text)} characters: cut to {POST_MAX:,} or fewer by tightening, not by dropping a "
                        "caveat or the second part of a fix step")
    for ln in text.splitlines():
        if ln.startswith("- ") and len(ln) > LINE_MAX:
            problems.append(f"this line is {len(ln)} characters; keep each line under {LINE_MAX} (split or "
                            f"tighten): {ln[:60]}...")
    tags = re.findall(r"(?<!\w)#\w+", text)
    if len(tags) < 3:
        problems.append("end with three to five specific hashtags")
    return problems


POST_MAX = 2200                        # one ceiling for model drafts (prompt and check agree, 26 Dec)
LINE_MAX = 220                         # a "- " line; about four lines on a phone (the published example tops at 218)
# Tags too broad to reach the readers a post is for (26 Dec review). Specific ones (#AISecurity, #MCP) are fine.
GENERIC_TAGS = {"cybersecurity", "cyber", "security", "infosec", "informationsecurity", "tech", "technology", "it",
                "ai", "news", "hacking", "innovation", "digital"}


def style_problems(text: str) -> list[str]:
    """Owner's LinkedIn rules for every drafted post, Press included (not at publish: a hand edit is never
    blocked on style): no generic hashtags, and no closing question unless the owner writes one himself."""
    out = [f"#{t}: too generic; use a specific tag (e.g. #AISecurity, #SupplyChainSecurity)"
           for t in dict.fromkeys(re.findall(r"(?<!\w)#(\w+)", text)) if t.lower() in GENERIC_TAGS]
    if closing_question(text):
        out.append("ends on a question: end on the principle or the practical choice instead (no closing question "
                   "unless the owner asks for one)")
    return out


def closing_question(text: str) -> bool:
    """True when the last paragraph before the link and hashtag lines ends with a question mark."""
    paras = [p.strip() for p in text.strip().split("\n\n") if p.strip()]
    while paras and (re.fullmatch(r"(?:#\w+\s*)+", paras[-1])
                     or (URL_RE.search(paras[-1].splitlines()[-1]) and len(paras[-1]) < 200)):
        paras.pop()
    return bool(paras) and paras[-1].rstrip().endswith("?")


FALLBACK_TAGS = ["#ThreatIntelligence", "#DetectionEngineering", "#CloudSecurity"]
FALLBACK_LABEL = ("FALLBACK: no model answered, so this is a plain post built from the note's own words "
                  "(its summary, its What to do steps and its tags). Read it before you tap Post.")


def _note_actions(raw: str) -> list[str]:
    """The note's own "What to do" bullets as plain "- " lines (bold markers and code ticks removed)."""
    body = raw.split("---", 2)[-1] if raw.startswith("---") else raw
    m = re.search(r"(?ms)^## What to do\s*$(.*?)(?=^## |\Z)", body)
    if not m:
        return []
    out = []
    for ln in m.group(1).splitlines():
        if ln.startswith("- "):
            out.append("- " + re.sub(r"\*\*|`", "", ln[2:]).strip())
    return out[:5]


def _note_tags(raw: str) -> list[str]:
    """The note's front-matter tags as hashtags (CamelCase, letters and digits), generic ones left out."""
    try:
        meta = yaml.safe_load(raw.split("---", 2)[1]) if raw.startswith("---") else {}
    except (yaml.YAMLError, IndexError):
        meta = {}
    out = []
    for t in (meta or {}).get("tags") or []:
        words = re.findall(r"[A-Za-z0-9]+", str(t))
        tag = "".join(w if w.isupper() else w[:1].upper() + w[1:] for w in words)
        if tag and tag.lower() not in GENERIC_TAGS and tag.lower() not in {x.lower() for x in out}:
            out.append(tag)
    return [f"#{t}" for t in out[:5]]


def fallback_post(src: dict) -> str:
    """No model available: a plain, factual post built from the source's own words: its summary, its own
    "What to do" steps and its own tags when it has them. Labelled as a fallback in the Telegram card."""
    first = src.get("summary") or re.sub(r"(?m)^#+\s.*$", "", src["text"])
    first = re.sub(r"\s+", " ", first).strip()
    summary = first if len(first) <= 700 else first[:700].rsplit(". ", 1)[0] + "."
    raw = src.get("raw") or ""
    acts = _note_actions(raw)
    tags = _note_tags(raw)
    tags += [t for t in FALLBACK_TAGS if t.lower() not in {x.lower() for x in tags}][:max(0, 3 - len(tags))]
    parts = [src["title"], summary] + (["What to do:\n" + "\n".join(acts)] if acts else [])
    return "\n\n".join(parts) + f"\n\nFull write-up, sources and hunting guidance:\n{src['link']}\n\n" + " ".join(tags)


def draft(cfg: dict, src: dict) -> dict:
    p = yaml.safe_load((ROOT / "site" / "profile.yaml").read_text())
    example = (Path(__file__).parent / "linkedin_example.txt").read_text().strip()
    system = SYSTEM.format(name=p["name"], headline=p["headline"], link=src["link"], example=example)
    user = f"<source title={json.dumps(src['title'])}>\n{src['text']}\n</source>\nWrite the post."
    lc = cfg["llm"]
    plain = {**lc, "providers": {k: {**v, "json": None} for k, v in lc["providers"].items()}}
    text, provider, problems = None, "fallback", []
    image_text = post_visual.numbers(src["visual"]) if src.get("visual") else ""
    verdict = None
    for name in llm.chain(lc):
        if name == "local" and not llm.local_up(lc):
            continue
        try:
            # Write, check, judge, revise: up to three drafts. Problems from the code checks and the judge's
            # findings go back to the writer, the way an editor would hand a draft back.
            for attempt in range(3):
                text = llm.complete(name, plain, system, user).strip()
                problems = check(text, src, cfg)
                verdict = None
                if not problems:
                    verdict = post_judge.judge(text, image_text, src.get("raw", src["text"]), cfg, name)
                    if verdict["verdict"] in ("pass", "unavailable"):
                        break
                notes = problems + (verdict.get("facts", []) if verdict else []) + \
                    [f"{i['kind']}: \"{i['quote']}\" - {i['why']}" for i in (verdict or {}).get("issues", [])]
                log.info("draft %d from %s sent back: %s", attempt + 1, name, "; ".join(notes)[:300])
                user += ("\n\nAn editor sent your previous draft back. Fix every point, keep everything else, "
                         "and return the whole post again:\n- " + "\n- ".join(notes) +
                         f"\n\n<previous_draft>\n{text}\n</previous_draft>")
            provider = name
            break
        except Exception as e:  # noqa: BLE001
            log.warning("%s failed: %s", name, e)
    if not text or problems:
        text, provider, verdict = fallback_post(src), "fallback", None
        problems = check(text, {**src, "no_craft": True}, cfg)
    did = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M") + "-" + hashlib.sha1(text.encode()).hexdigest()[:6]
    d = {"id": did, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "status": "draft",
         "source": {k: src[k] for k in ("kind", "title", "link")}, "provider": provider,
         "problems": problems, "text": text, "source_raw": src.get("raw", src["text"])}
    STORE.mkdir(parents=True, exist_ok=True)
    attach_image(d, src.get("visual"))
    d["judge"] = verdict or post_judge.judge(text, d.get("image_text", ""), d["source_raw"], cfg, provider)
    (STORE / f"{did}.json").write_text(json.dumps(d, indent=1, ensure_ascii=False))
    return d


def press_teaser(stem: str) -> str | None:
    """The LinkedIn version written with a Press editorial (v4.8), kept privately next to the drafts."""
    from . import ai_notes  # noqa: PLC0415
    f = ai_notes.DRAFTS / f".{stem}.linkedin.txt"
    return f.read_text().strip() if f.exists() and f.read_text().strip() else None


def with_link(text: str, link: str) -> str:
    """Put the article link just before the closing hashtag line (or at the end)."""
    if link and link in text:          # the companion already carries its canonical URL (Issue 001): never twice
        return text.strip()
    paras = text.strip().split("\n\n")
    line = f"Read the full editorial: {link}"
    if paras and re.fullmatch(r"(?:#\w+\s*)+", paras[-1].strip()):
        return "\n\n".join([*paras[:-1], line, paras[-1]])
    return "\n\n".join([*paras, line])


def draft_from_text(cfg: dict, src: dict, text: str, provider: str) -> dict:
    """A LinkedIn draft from text written elsewhere (a Press editorial's LinkedIn version): no model call here.
    The same code checks and the same judge as any draft; you still approve the exact text with Post."""
    src = {**src, "kind": "press"}               # the editorial's own structure, not the note action-list rules
    text = with_link(text, src["link"])
    did = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M") + "-" + hashlib.sha1(text.encode()).hexdigest()[:6]
    d = {"id": did, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "status": "draft",
         "source": {k: src[k] for k in ("kind", "title", "link")}, "provider": provider,
         "problems": check(text, src, cfg), "text": text, "source_raw": src.get("raw", src["text"])}
    STORE.mkdir(parents=True, exist_ok=True)
    attach_image(d, src.get("visual"))
    d["judge"] = post_judge.judge(text, d.get("image_text", ""), d["source_raw"], cfg, None)
    (STORE / f"{did}.json").write_text(json.dumps(d, indent=1, ensure_ascii=False))
    return d


def page_live(url: str) -> bool:
    try:
        return requests.get(url, timeout=10).status_code == 200
    except requests.RequestException:
        return False


def attach_image(d: dict, spec: dict | None) -> None:
    """Draw the post image from the source's own words and keep its text for the judge."""
    if not spec:
        return
    out = post_visual.render(spec, STORE / f"{d['id']}.png")
    d["image"], d["image_text"] = str(out), post_visual.numbers(spec)
    d["alt"] = (spec.get("title", "") + ". " + "; ".join(spec.get("steps") or [])).strip()[:1000]


def complete_draft(d: dict, cfg: dict) -> dict:
    """Older drafts: fill in the source snapshot and image from the note they were drafted from."""
    if d["source"]["kind"] == "note" and not (d.get("source_raw") and d.get("image")):
        src = note_source(cfg, d["source"]["link"].rstrip("/").rsplit("/", 1)[-1])
        if src:
            d.setdefault("source_raw", src["raw"])
            if not d.get("image") or not Path(d["image"]).exists():
                attach_image(d, src["visual"])
    return d


# ---------- cloud publishing (plan PR3): the M1 drafts and judges, the cloud posts what the owner approved ----------
DESTINATION = "linkedin_personal"             # the owner's profile; the Company Page is reposted by hand
GH_REPO = "parijat007/parijat007.github.io"


def cloud_on(cfg: dict) -> bool:
    """linkedin.cloud_publish in config.yaml: off until the owner has stored the token in the `linkedin` Environment."""
    return bool((cfg.get("linkedin") or {}).get("cloud_publish"))


def post_package(d: dict) -> tuple[dict, bytes | None]:
    """The exact post the owner approves: text, image, alt text and destination, plus what the cloud checks."""
    img = Path(d["image"]).read_bytes() if d.get("image") and Path(d["image"]).exists() else None
    return ({"id": d["id"], "destination": DESTINATION, "text": d["text"], "alt": d.get("alt", "") if img else "",
             "image_sha256": hashlib.sha256(img).hexdigest() if img else "", "source": d["source"],
             "judge": (d.get("judge") or {}).get("verdict"), "problems": d.get("problems") or []}, img)


def post_sha(pkg: dict) -> str:
    """SHA-256 of what is approved: the text, the image, its alt text and the destination, nothing else."""
    core = {k: pkg.get(k, "") for k in ("destination", "text", "alt", "image_sha256")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def share_draft(cfg: dict, d: dict) -> str | None:
    """Store the exact post in the private drafts store for the cloud desk, if cloud publishing is on and the draft
    passed the code checks and the judge on the M1. Returns its SHA-256 (shown in the notice), or None: then the
    notice keeps the Mac-only buttons and the Mac judges again when you tap Post, as before."""
    if not cloud_on(cfg) or d.get("problems") or (d.get("judge") or {}).get("verdict") != "pass":
        return None
    from . import drafts_store  # noqa: PLC0415
    pkg, img = post_package(d)
    if img is not None and not drafts_store.put_bytes(f"linkedin/{d['id']}.png", img):
        return None
    if not drafts_store.put_bytes(f"linkedin/{d['id']}.json", json.dumps(pkg, ensure_ascii=False).encode()):
        return None
    return post_sha(pkg)


def _marker(link: str) -> str:
    from . import receipts  # noqa: PLC0415
    return "linkedin/posted/" + (re.sub(r"[^a-z0-9-]+", "-", receipts.key_of(link).lower()).strip("-")[:120] or "piece") + ".json"


def claim_piece(link: str, did: str, by: str) -> bool | None:
    """Create the piece's marker before posting: True = ours to post, False = the Mac or the cloud already has it,
    None = the store did not answer (do not post: it cannot be ruled out)."""
    from . import drafts_store  # noqa: PLC0415
    rec = {"status": "posting", "draft": did, "by": by, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    return drafts_store.put_bytes(_marker(link), json.dumps(rec).encode(), create_only=True)


def piece_marker(link: str) -> dict | None:
    from . import drafts_store  # noqa: PLC0415
    raw = drafts_store.get_bytes(_marker(link))
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def finish_piece(link: str, did: str, by: str, status: str, **fields) -> None:
    """status: posted | unknown (never posted again by itself) | released (LinkedIn refused: nothing was posted)."""
    from . import drafts_store  # noqa: PLC0415
    if status == "released":
        drafts_store.remove_path(_marker(link), "nothing posted")
        return
    rec = {"status": status, "draft": did, "by": by, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **fields}
    drafts_store.put_bytes(_marker(link), json.dumps(rec).encode())


def settle_cloud_posts(cfg: dict) -> list[str]:
    """When the M1 wakes: drafts the cloud posted (or tried to) while it was off are marked here, with a receipt, so
    the Mac never offers or posts them again. Returns their ids."""
    if not cloud_on(cfg):
        return []
    from . import receipts  # noqa: PLC0415
    done = []
    for d in waiting_drafts():
        m = piece_marker(d["source"]["link"])
        if not m or m.get("by") != "cloud" or m.get("draft") != d["id"] or m.get("status") not in ("posted", "unknown"):
            continue
        d.update(status="published" if m["status"] == "posted" else "unknown", url=m.get("url"), post_urn=m.get("urn"),
                 published=m.get("at"), via="cloud")
        (STORE / f"{d['id']}.json").write_text(json.dumps(d, indent=1, ensure_ascii=False))
        if m["status"] == "posted":
            receipts.record("linkedin_personal", d["source"]["link"], "accepted", url=m.get("url"), post_urn=m.get("urn"),
                            draft=d["id"], via="cloud desk", text_sha256=receipts.text_sha(d["text"]))
        done.append(d["id"])
    return done


def notify_draft(d: dict) -> None:
    """Send the draft to Telegram so you can review it on your phone."""
    tok, chat = os.environ.get("TELEGRAM_BOT_TOKEN") or secret("telegram-bot-token"), \
        os.environ.get("TELEGRAM_CHAT_ID") or setting("telegram-chat-id")
    if not (tok and chat):
        return
    head = f"LinkedIn draft {d['id']} ({len(d['text'])} chars, {d['provider']})"
    if d.get("provider") == "fallback":
        head = f"{FALLBACK_LABEL}\n{head}"
    if d["problems"]:
        head += "\nNeeds attention: " + "; ".join(d["problems"])
    if d.get("judge"):
        head += "\n" + post_judge.report(d["judge"])
    if d.get("image") and Path(d["image"]).exists():
        with open(d["image"], "rb") as fh:
            requests.post(f"https://api.telegram.org/bot{tok}/sendPhoto", data={"chat_id": chat,
                          "caption": f"Image for draft {d['id']}"}, files={"photo": fh}, timeout=60)
    try:
        sha = share_draft(load_config(), d)
    except Exception as e:  # noqa: BLE001  the notice still goes out, with the Mac-only buttons
        log.warning("cloud publishing: could not share the draft (%s)", type(e).__name__)
        sha = None
    how = ("Post publishes this exact text, image and destination (your profile) from the cloud, Mac on or off."
           if sha else "Post still goes through the judge.")
    msg = (f"{head}\n\n{d['text']}\n\nNo time limit: tap Post whenever you are ready, or reply \"publish\" to this "
           f"message. Skip drops it. {how} Draft {d['id']} (typed backup: /post {d['id']})"
           + (f"\n\nPost SHA-256: {sha}" if sha else ""))
    tail = f":{sha[:16]}" if sha else ""
    r = requests.post(f"https://api.telegram.org/bot{tok}/sendMessage", timeout=20,
                      json={"chat_id": chat, "text": msg[-4000:] if sha else msg[:4000], "disable_web_page_preview": True,
                            "reply_markup": {"inline_keyboard": [[{"text": "Post", "callback_data": f"p:{d['id']}{tail}"},
                                                                  {"text": "Skip", "callback_data": f"s:{d['id']}{tail}"}]]}})
    log.info("telegram: draft notice %s", "sent" if r.ok else f"NOT sent (HTTP {r.status_code})")


# ---------- publishing ----------

def _headers(token: str, version: str) -> dict:
    return {"Authorization": f"Bearer {token}", "LinkedIn-Version": version,
            "X-Restli-Protocol-Version": "2.0.0", "Content-Type": "application/json"}


def upload_image(path: str, token: str, author: str, version: str) -> str:
    """LinkedIn Images API: register an upload for this author, PUT the bytes, return the image URN."""
    r = requests.post(f"{API}/rest/images?action=initializeUpload", headers=_headers(token, version),
                      json={"initializeUploadRequest": {"owner": author}}, timeout=30)
    if r.status_code != 200:
        raise RuntimeError(f"LinkedIn image init HTTP {r.status_code}: {r.text[:300]}")
    v = r.json()["value"]
    with open(path, "rb") as fh:
        u = requests.put(v["uploadUrl"], data=fh, timeout=120, headers={"Authorization": f"Bearer {token}"})
    if u.status_code not in (200, 201):
        raise RuntimeError(f"LinkedIn image upload HTTP {u.status_code}: {u.text[:300]}")
    return v["image"]


class PostUnknown(RuntimeError):
    """LinkedIn may or may not have created the post (no answer, or a server error): never retry automatically."""


def verify_post(channel: str, key: str, urn: str, author: str, text: str, token: str, version: str) -> dict:
    """Read the post back by its URN and compare author and text. LinkedIn's personal read permission
    (r_member_social) is restricted, so a 401/403 there is recorded as unverifiable, not as success."""
    from . import receipts  # noqa: PLC0415
    url = f"https://www.linkedin.com/feed/update/{urn}/" if urn else None
    try:
        r = requests.get(f"{API}/rest/posts/{urllib.parse.quote(urn, safe='')}", headers=_headers(token, version),
                         timeout=30)
    except requests.RequestException as e:
        return receipts.record(channel, key, "unverifiable", url=url, post_urn=urn, note=f"read-back failed: "
                               f"{type(e).__name__}")
    if r.status_code in (401, 403):
        return receipts.record(channel, key, "unverifiable", url=url, post_urn=urn, http_status=r.status_code,
                               note="the post cannot be read back with the permissions held")
    body = r.json() if r.ok else {}
    ok = r.ok and body.get("author") == author and receipts.text_sha(body.get("commentary", "")) == \
        receipts.text_sha(little_text(text))
    return receipts.record(channel, key, "verified" if ok else "failed", url=url, post_urn=urn,
                           http_status=r.status_code, note="author and text match" if ok else
                           "the post read back does not match the approved text")


def org_page(cfg: dict) -> dict:
    """linkedin.organization: an organization page the owner administers. Off unless enabled, with its URN and name
    set by the owner; never a page whose name matches linkedin.never_name (no employer pages)."""
    o = (cfg.get("linkedin") or {}).get("organization") or {}
    if not o.get("enabled"):
        raise SystemExit("the LinkedIn organization page is not enabled (linkedin.organization.enabled)")
    if not (str(o.get("urn") or "").startswith("urn:li:organization:") and o.get("name")):
        raise SystemExit("set linkedin.organization.urn (urn:li:organization:...) and its name first")
    banned = [n for n in (cfg.get("linkedin") or {}).get("never_name") or [] if n.lower() in str(o["name"]).lower()]
    if banned:
        raise SystemExit(f"refused: the organization page name matches never_name ({banned[0]})")
    return o


def publish_org(cfg: dict, did: str, yes: bool = False) -> None:
    """Post an approved, already published profile post's exact text to the organization page; its own receipt.
    Needs LinkedIn's Community Management API (w_organization_social) and the owner's page admin role."""
    from . import receipts  # noqa: PLC0415
    o = org_page(cfg)
    d = json.loads((STORE / f"{did}.json").read_text())
    if d.get("status") != "published":
        raise SystemExit(f"{did}: post it to the profile first (its text is the approved text)")
    receipts.guard("linkedin_org", d["source"]["link"])
    token = secret("linkedin-access-token")
    if not token:
        raise SystemExit("not signed in: run `python -m digest.linkedin auth`")
    if not yes and input(f"Post this to {o['name']}? [y/N] ").strip().lower() != "y":
        print("Not posted.")
        return
    version = cfg.get("linkedin", {}).get("api_version", "202608")
    urn = post(d["text"], token, o["urn"], version, None, "")
    receipts.record("linkedin_org", d["source"]["link"], "accepted", post_urn=urn, draft=did,
                    url=f"https://www.linkedin.com/feed/update/{urn}/", text_sha256=receipts.text_sha(d["text"]))
    verify_post("linkedin_org", d["source"]["link"], urn, o["urn"], d["text"], token, version)


def post(text: str, token: str, author: str, version: str, image: str | None = None, alt: str = "") -> str:
    body = {"author": author, "commentary": little_text(text), "visibility": "PUBLIC",
            "distribution": {"feedDistribution": "MAIN_FEED", "targetEntities": [],
                             "thirdPartyDistributionChannels": []},
            "lifecycleState": "PUBLISHED", "isReshareDisabledByAuthor": False}
    if image:
        body["content"] = {"media": {"id": image, "altText": alt[:4086]}}
    try:
        r = requests.post(f"{API}/rest/posts", json=body, timeout=30, headers=_headers(token, version))
    except requests.RequestException as e:
        raise PostUnknown(f"LinkedIn did not answer ({type(e).__name__})") from e
    if r.status_code >= 500:
        raise PostUnknown(f"LinkedIn server error HTTP {r.status_code}")
    if r.status_code != 201:
        raise RuntimeError(f"LinkedIn HTTP {r.status_code}: {r.text[:300]}")   # rejected: nothing was posted
    return r.headers.get("x-restli-id", "")


def edit_post(cfg: dict, did: str, text: str) -> str:
    """Replace the text of a post that is already live (image, reactions and link stay). Judge first."""
    f = STORE / f"{did}.json"
    d = json.loads(f.read_text())
    if d.get("status") != "published" or not d.get("post_urn"):
        raise SystemExit(f"{did} is not a published post")
    problems = check(text, {**d["source"], "urls": URL_RE.findall(text), "no_craft": True}, cfg)
    if problems:
        raise SystemExit("fix first:\n- " + "\n- ".join(problems))
    complete_draft(d, cfg)
    trial = {**d, "text": text}
    v = run_judge(cfg, trial)
    if v["verdict"] != "pass":
        raise SystemExit("Not edited:\n" + post_judge.report(v))
    token = secret("linkedin-access-token")
    if not token:
        raise SystemExit("not signed in: run `./mac/linkedin.sh auth`")
    version = cfg.get("linkedin", {}).get("api_version", "202608")
    r = requests.post(f"{API}/rest/posts/{urllib.parse.quote(d['post_urn'], safe='')}", timeout=30,
                      headers={**_headers(token, version), "X-RestLi-Method": "PARTIAL_UPDATE"},
                      json={"patch": {"$set": {"commentary": little_text(text)}}})
    if r.status_code not in (200, 204):
        raise RuntimeError(f"LinkedIn edit HTTP {r.status_code}: {r.text[:300]}")
    d.update(text=text, judge=v, edited=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    f.write_text(json.dumps(d, indent=1, ensure_ascii=False))
    return d.get("url") or d["post_urn"]


def run_judge(cfg: dict, d: dict) -> dict:
    d["judge"] = post_judge.judge(d["text"], d.get("image_text", ""), d.get("source_raw", ""), cfg, d.get("provider"))
    d["judged_text"] = hashlib.sha1(d["text"].encode()).hexdigest()
    return d["judge"]


UNKNOWN_HELP = ("LinkedIn may or may not have published it, so I will not post it again by myself. Check your "
                "profile's recent activity: if the post is there, nothing to do; if it is not, run "
                "`python -m digest.linkedin publish {did} --retry-unknown` on the Mac.")


WAITING_DAYS = 7


def already_posted(d: dict) -> str | None:
    """URL of another, already published draft from the same source page. Used to leave such drafts out of
    "publish" (23 Dec: the desk drafted AI Hulud again after it was posted). Posting twice is refused anyway by
    receipts.guard in publish()."""
    link = (d.get("source") or {}).get("link")
    if not link:
        return None
    for f in STORE.glob("*.json"):
        if f.stem == d.get("id"):
            continue
        try:
            o = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(o, dict) and o.get("status") == "published" and (o.get("source") or {}).get("link") == link:
            return o.get("url") or o.get("post_urn") or o.get("id")
    return None


def waiting_drafts(now: datetime | None = None) -> list[dict]:
    """Drafts from the last week that are still waiting and whose source is not already on LinkedIn."""
    now = now or datetime.now(timezone.utc)
    out = []
    for f in sorted(STORE.glob("*.json")):
        try:
            d = json.loads(f.read_text())
            made = datetime.fromisoformat(d.get("created", "")) if isinstance(d, dict) else None
        except (OSError, ValueError):
            continue
        if made is None:
            continue
        if d.get("status") == "draft" and now - made <= timedelta(days=WAITING_DAYS) and not already_posted(d):
            out.append(d)
    return out


def publish(cfg: dict, did: str, yes: bool = False, skip_judge: bool = False, retry_unknown: bool = False) -> None:
    f = STORE / f"{did}.json"
    if not f.exists():
        raise SystemExit(f"no draft {did}; run `list`")
    d = json.loads(f.read_text())
    if d["status"] == "published":
        raise SystemExit(f"{did} was already published: {d.get('url')}")
    if d["status"] == "unknown" and not retry_unknown:
        raise SystemExit(f"{did}: an earlier attempt has an unknown outcome. " + UNKNOWN_HELP.format(did=did))
    problems = check(d["text"], {**d["source"], "urls": URL_RE.findall(d["text"]), "no_craft": True}, cfg)
    if problems:
        raise SystemExit("fix the draft first (edit the JSON file):\n- " + "\n- ".join(problems))
    token, author = secret("linkedin-access-token"), secret("linkedin-person-urn")
    if not (token and author):
        raise SystemExit("not signed in: run `python -m digest.linkedin auth`")
    complete_draft(d, cfg)
    if not d.get("source_raw"):
        raise SystemExit("this draft has no source to judge against; draft it again")
    v = run_judge(cfg, d)
    f.write_text(json.dumps(d, indent=1, ensure_ascii=False))
    print(post_judge.report(v))
    if v["verdict"] == "fail":
        raise SystemExit("Not published: fix the draft (edit the JSON file), then run `judge` or `publish` again.")
    if v["verdict"] == "unavailable" and not skip_judge:
        raise SystemExit("Not published: no second model answered. Try again later, or pass --skip-judge "
                         "if you have checked the post against the source yourself.")
    print("-" * 60 + f"\n{d['text']}\n" + "-" * 60)
    if d.get("image"):
        print(f"Image: {d['image']}")
        if sys.platform == "darwin" and not yes:
            subprocess.run(["open", d["image"]], check=False)
    if not yes and input("Publish this to your LinkedIn profile? [y/N] ").strip().lower() != "y":
        print("Not published.")
        return
    version = cfg.get("linkedin", {}).get("api_version", "202608")
    from . import receipts  # noqa: PLC0415
    receipts.guard("linkedin_personal", d["source"]["link"])        # one post per piece on the profile (7 Dec)
    link, shared = d["source"]["link"], cloud_on(cfg)
    if shared:                                     # the cloud desk may post too: one marker per piece, shared
        got = claim_piece(link, did, "mac")
        if got is None:
            raise SystemExit(f"{did}: the drafts store did not answer, so I cannot rule out that the cloud desk is "
                             f"posting it. Nothing was posted; try again shortly.")
        if got is False:
            m = piece_marker(link) or {}
            raise SystemExit(f"{did}: this piece is already {m.get('status', 'taken')} on LinkedIn (by the "
                             f"{m.get('by', 'other desk')}, draft {m.get('draft', '?')}). Nothing was posted.")
    try:
        image = upload_image(d["image"], token, author, version) if d.get("image") else None
        urn = post(d["text"], token, author, version, image, d.get("alt", ""))
    except PostUnknown as e:
        if shared:
            finish_piece(link, did, "mac", "unknown", reason=str(e))
        d.update(status="unknown", unknown_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 unknown_reason=str(e), image_urn=image)
        f.write_text(json.dumps(d, indent=1, ensure_ascii=False))
        raise SystemExit(f"{did}: {e}. " + UNKNOWN_HELP.format(did=did)) from e
    except RuntimeError:
        if shared:
            finish_piece(link, did, "mac", "released")   # LinkedIn refused: nothing was posted
        raise
    if shared:
        finish_piece(link, did, "mac", "posted", url=f"https://www.linkedin.com/feed/update/{urn}/" if urn else None, urn=urn)
    d.update(status="published", published=datetime.now(timezone.utc).isoformat(timespec="seconds"),
             post_urn=urn, image_urn=image, url=f"https://www.linkedin.com/feed/update/{urn}/" if urn else None)
    f.write_text(json.dumps(d, indent=1, ensure_ascii=False))
    receipts.record("linkedin_personal", d["source"]["link"], "accepted", url=d["url"], post_urn=urn, draft=did,
                    text_sha256=receipts.text_sha(d["text"]))
    verify_post("linkedin_personal", d["source"]["link"], urn, author, d["text"], token, version)
    print(f"Published: {d['url'] or urn}")
    page_reminder(cfg, d)


# ---------- Company Page: repost reminder ----------
# Posting as a page needs LinkedIn's Community Management API, which LinkedIn grants only to registered legal
# organizations (26 Dec 2026: not available to the owner). So the desk reminds the owner to repost each published
# profile post to the page by hand, and records what the owner reports. Nothing is posted as the page by code.

def page_reminder(cfg: dict, d: dict) -> bool:
    """After a profile post is published: a Telegram message with the post's link, the page's admin link and
    Done / Skip buttons. Off unless linkedin.page_reminder.enabled. Never raises: the post is already live."""
    pr = (cfg.get("linkedin") or {}).get("page_reminder") or {}
    if not (pr.get("enabled") and d.get("url")):
        return False
    from . import receipts  # noqa: PLC0415
    if receipts.latest("linkedin_org", d["source"]["link"]):
        return False                                  # already on the page, or the owner already answered
    chat = os.environ.get("TELEGRAM_CHAT_ID") or setting("telegram-chat-id")
    if not chat:
        return False
    admin = str(pr.get("admin_url") or "")
    text = ("Your post is live on your profile. To show it on your Company Page too: open the post, tap Repost "
            f"and choose to repost as the page.\n\nPost: {d['url']}"
            + (f"\nPage posts: {admin}" if admin.startswith("https://www.linkedin.com/company/") else "")
            + "\n\nTap Done once you have reposted it, or Skip.")
    try:
        ok = bool(_tg("sendMessage", chat_id=chat, text=text, disable_web_page_preview=True,
                      reply_markup={"inline_keyboard": [[{"text": "Done", "callback_data": f"pd:{d['id']}"},
                                                         {"text": "Skip", "callback_data": f"px:{d['id']}"}]]})
                  .get("ok"))
    except Exception as e:  # noqa: BLE001
        log.warning("page reminder: %s", type(e).__name__)
        ok = False
    log.info("page reminder: %s", "sent" if ok else "NOT sent")
    return ok


def page_answer(did: str, done: bool) -> str:
    """The owner's Done / Skip on a page reminder, kept as a linkedin_org receipt: "reported_by_owner" (a repost
    made by hand, not read back: the page cannot be read with the permissions we hold) or "skipped"."""
    from . import receipts  # noqa: PLC0415
    f = STORE / f"{did}.json"
    if not f.exists():
        return f"No draft {did}."
    d = json.loads(f.read_text())
    if d.get("status") != "published":
        return f"Draft {did} is not published on your profile, so there is nothing to repost."
    key = d["source"]["link"]
    if (r := receipts.latest("linkedin_org", key)):
        return f"Already recorded for the Company Page: {r['status']} ({r['at']})."
    receipts.record("linkedin_org", key, "reported_by_owner" if done else "skipped", draft=did, url=d.get("url"),
                    via="repost by hand")
    return ("Recorded: reposted to your Company Page by hand." if done
            else "Recorded: not reposted to the Company Page.")


# ---------- one-time sign-in ----------

def auth(cfg: dict) -> None:
    cid, csec = secret("linkedin-client-id"), secret("linkedin-client-secret")
    if not (cid and csec):
        raise SystemExit("save your LinkedIn app's Client ID and Secret first (see mac/LINKEDIN.md)")
    port = cfg.get("linkedin", {}).get("redirect_port", 8766)
    redirect = f"http://localhost:{port}/callback"
    state = secrets.token_urlsafe(24)
    url = "https://www.linkedin.com/oauth/v2/authorization?" + urllib.parse.urlencode(
        {"response_type": "code", "client_id": cid, "redirect_uri": redirect, "state": state,
         "scope": "openid profile w_member_social"})
    got: dict = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            got.update({k: v[0] for k, v in q.items()})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Signed in. You can close this tab and return to the terminal.")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", port), H)
    print(f"Opening LinkedIn sign-in. If no browser opens, visit:\n{url}")
    webbrowser.open(url)
    srv.handle_request()
    if got.get("state") != state:
        raise SystemExit("sign-in state mismatch; try again")
    if "code" not in got:
        raise SystemExit(f"sign-in failed: {got.get('error_description') or got}")
    tok = requests.post("https://www.linkedin.com/oauth/v2/accessToken", timeout=30, data={
        "grant_type": "authorization_code", "code": got["code"], "redirect_uri": redirect,
        "client_id": cid, "client_secret": csec}).json()
    if "access_token" not in tok:
        raise SystemExit(f"token exchange failed: {tok}")
    me = requests.get(f"{API}/v2/userinfo", headers={"Authorization": f"Bearer {tok['access_token']}"},
                      timeout=30).json()
    expires = (datetime.now(timezone.utc) + timedelta(seconds=int(tok.get("expires_in", 0)))).date().isoformat()
    save_secret("linkedin-access-token", tok["access_token"])
    save_secret("linkedin-person-urn", f"urn:li:person:{me['sub']}")
    save_secret("linkedin-token-expires", expires)
    print(f"Signed in as {me.get('name')}. Token saved to Keychain; it expires {expires}.")
    if cloud_on(cfg):
        print(cloud_token(tok["access_token"], f"urn:li:person:{me['sub']}", expires))


def cloud_token(token: str, urn: str, expires: str) -> str:
    """Give the cloud desk the renewed sign-in: the `linkedin` Environment's secrets (the only place a job can read
    them) and the expiry date the monitor warns on. Through gh, which reads each value from stdin: none is printed."""
    import shutil  # noqa: PLC0415
    if not shutil.which("gh"):
        return "gh is not installed: cloud publishing keeps the old token until you run auth again with gh signed in."
    steps = [(["gh", "secret", "set", "LINKEDIN_ACCESS_TOKEN", "--env", "linkedin", "--repo", GH_REPO], token),
             (["gh", "secret", "set", "LINKEDIN_PERSON_URN", "--env", "linkedin", "--repo", GH_REPO], urn),
             (["gh", "variable", "set", "LINKEDIN_TOKEN_EXPIRES", "--repo", GH_REPO], expires)]
    failed = [cmd[3] for cmd, value in steps
              if subprocess.run(cmd, input=value, text=True, capture_output=True, check=False).returncode != 0]
    return ("Cloud publishing has the new sign-in." if not failed else
            f"Could not update {', '.join(failed)} on GitHub (is gh signed in?): cloud posts will fail until it is fixed.")


def status() -> None:
    exp = setting("linkedin-token-expires")
    print("signed in: " + ("yes" if setting("linkedin-person-urn") else "no (run ./mac/linkedin.sh auth)"))
    if exp:
        left = (datetime.fromisoformat(exp).date() - datetime.now(timezone.utc).date()).days
        print(f"token expires {exp} ({left} days)" + ("  <- run `auth` again" if left < 7 else ""))
    print(f"drafts: {len(list(STORE.glob('*.json')))} in {STORE}")


# ---------- autopilot: Telegram approval ----------

CMD = re.compile(r"^/(post|skip)\s+([0-9]{8}-[0-9]{4}-[0-9a-f]{6})\s*$")
DRAFT_ID = r"[0-9]{8}-[0-9]{4}-[0-9a-f]{6}"
BUTTON = re.compile(rf"^(?:(p|s):({DRAFT_ID})(?::[0-9a-f]{{16}})?|(no|nd):([0-9a-f]{{12}}(?::[0-9a-f]{{16}})?))$")   # [:content hash]
PAGE_BUTTON = re.compile(rf"^(pd|px):({DRAFT_ID})$")   # Company Page repost reminder: Done / Skip
PRESS_CMD = re.compile(r"^/press\s+(export|status)(?:\s+(\S+))?\s*$")
APPROVE = re.compile(r"^(?:publish|post|yes|approve|approved|go|go ahead|ok)(?:\s+(?:it|now|it now))?\s*[.!]*$", re.I)
DROP = re.compile(r"^(?:skip|drop|no)\s*[.!]*$", re.I)
NOTE_SLUG = r"[0-9]{4}-[0-9]{2}-[0-9]{2}-(?:ai-(?:daily|spotlight|topic)|ez|press)-[a-z0-9-]{1,60}"
NOTE_CMD = re.compile(rf"^/note\s+(ok|drop)\s+({NOTE_SLUG})\s*$")


def _tg(method: str, **kw) -> dict:
    tok = os.environ.get("TELEGRAM_BOT_TOKEN") or secret("telegram-bot-token")
    if not tok:
        log.warning("telegram: no bot token (Keychain telegram-bot-token)")
        return {}
    try:
        # a long poll holds the request open for kw["timeout"] seconds: wait a little longer than that
        r = requests.post(f"https://api.telegram.org/bot{tok}/{method}", json=kw, timeout=int(kw.get("timeout") or 0) + 30)
    except requests.RequestException as e:
        # a dropped connection (4 Dec: ConnectionResetError) is retried by the caller, not a crash
        log.warning("telegram %s failed: %s", method, type(e).__name__)
        return {}
    if not r.ok:
        # Status code only: the reply is not logged (the request carried the bot token).
        _TG_STATUS[method] = r.status_code
        if not (method == "getUpdates" and r.status_code == 409):      # 409: the cloud desk's webhook is set
            log.warning("telegram %s failed: HTTP %s", method, r.status_code)
        return {}
    return r.json()


_TG_STATUS: dict[str, int] = {}


class DeskUnreachable(Exception):
    """The cloud desk is set up but its Worker did not answer."""


def _desk(path: str, payload: dict) -> dict | None:
    """A call to the cloud desk Worker with the Mac's token, or None when the cloud desk is not set up."""
    url, tok = (load_config().get("desk") or {}).get("worker_url", "").rstrip("/"), secret("desk-queue-token")
    if not (url.startswith("https://") and tok):
        return None
    try:
        r = requests.post(f"{url}{path}", json=payload, timeout=30, headers={"Authorization": f"Bearer {tok}"})
        r.raise_for_status()
        return r.json()
    except (requests.RequestException, ValueError) as e:
        log.warning("desk: the cloud desk did not answer (%s)", type(e).__name__)
        raise DeskUnreachable from None


def cloud_decide(key: str, action: str) -> dict | None:
    """Claim the one decision on a draft before the Mac acts (desk/worker.mjs /decide). None: no cloud desk."""
    return _desk("/decide", {"key": key, "action": action})


def cloud_result(decision: dict | None, status: str, note: str = "") -> None:
    if decision and decision.get("ok"):
        try:
            _desk("/result", {"id": decision["id"], "status": status, "note": note[:300]})
        except DeskUnreachable:
            pass                                  # the decision stays claimed; the record is best effort


def _updates(**kw) -> dict:
    """The owner's new taps and messages. Telegram serves them by getUpdates, except while the cloud desk's webhook is
    set (Telegram answers 409): then the Worker (desk/worker.mjs) has answered Publish and Drop itself and keeps the
    rest, which only the Mac can act on, in a queue with the same shape and offset rule. The queue does not hold a
    request open, so an empty answer waits here instead."""
    res = _tg("getUpdates", **kw)
    if res or _TG_STATUS.get("getUpdates") != 409:
        return res
    url, tok = (load_config().get("desk") or {}).get("worker_url", "").rstrip("/"), secret("desk-queue-token")
    if not (url.startswith("https://") and tok):
        log.warning("desk: the cloud desk's webhook is set, but desk.worker_url or Keychain desk-queue-token is missing")
        return {}
    try:
        r = requests.get(f"{url}/getUpdates", params={k: kw[k] for k in ("offset",) if k in kw}, timeout=30,
                         headers={"Authorization": f"Bearer {tok}"})
        res = r.json() if r.ok else {}
    except (requests.RequestException, ValueError) as e:
        log.warning("desk: the cloud desk queue did not answer (%s)", type(e).__name__)
        res = {}
    if not res.get("result"):
        time.sleep(min(int(kw.get("timeout") or 0), 15))
    return res


def _from_owner(chat_obj: dict, chat: str) -> bool:
    return str(chat_obj.get("id")) == str(chat) and chat_obj.get("type") == "private"


def owner_commands(updates: list[dict], chat: str) -> list[tuple[str, str]]:
    """Desk commands from the owner's private chat only: button taps and typed /post, /skip, /note commands.

    Note buttons carry a 12-character handle ("#<handle>") that the autopilot resolves to a waiting draft, and on
    notices sent since the cloud desk a content hash ("#<handle>:<hash>") that must match the draft's text.
    A message from the owner that is not a command comes back as ("help", "") so the bot can say what it expects
    (typing "/post" alone, e.g. by tapping the highlighted word, used to be ignored silently).
    """
    out = []
    for uid, u in enumerate(updates, 1):        # position in the batch: no value from Telegram is logged
        if (q := u.get("callback_query")):
            msg = q.get("message") or {}
            if str((q.get("from") or {}).get("id")) != str(chat) or not _from_owner(msg.get("chat") or {}, chat):
                log.info("update %d: ignored a button tap that did not come from the owner's private chat", uid)
                continue
            if (pb := PAGE_BUTTON.match(q.get("data") or "")):
                log.info("update %d: page reminder tap accepted", uid)
                out.append(("page-done" if pb.group(1) == "pd" else "page-skip", pb.group(2)))
                continue
            if not (b := BUTTON.match(q.get("data") or "")):
                log.info("update %d: button tap with data the desk does not act on", uid)
                out.append(("unknown", ""))
                continue
            log.info("update %d: button tap accepted", uid)
            if b.group(1):
                out.append(("post" if b.group(1) == "p" else "skip", b.group(2)))
            else:
                did = b.group(4)
                full = re.search(r"SHA-256: ([0-9a-f]{64})", msg.get("text") or "")
                if full and ":" in did and full[1].startswith(did.split(":")[1]):
                    did = did.split(":")[0] + ":" + full[1]          # the whole hash from the notice text
                out.append(("note-ok" if b.group(3) == "no" else "note-drop", "#" + did))
            continue
        m = u.get("message") or {}
        if not _from_owner(m.get("chat") or {}, chat):
            log.info("update %d: ignored a message that did not come from the owner's private chat with the bot", uid)
            continue
        if m.get("document"):     # never downloaded (handoff.py): the reply goes to the handoff folder instead
            log.info("update %d: a document from the owner; replying with where to save it", uid)
            out.append(("press-document", ""))
            continue
        text = (m.get("text") or "").strip()
        if (c := PRESS_CMD.match(text)):
            log.info("update %d: typed press command accepted", uid)
            out.append(("press-" + c.group(1), c.group(2) or ""))
        elif (c := CMD.match(text)):
            log.info("update %d: typed command accepted", uid)
            out.append((c.group(1), c.group(2)))
        elif (c := NOTE_CMD.match(text)):
            log.info("update %d: typed note command accepted", uid)
            out.append(("note-" + c.group(1), c.group(2)))
        elif APPROVE.match(text) or DROP.match(text):
            # "publish" typed as a reply to a draft notice acts on that draft; typed on its own it acts on the one
            # draft waiting (act() asks which, if several). No time limit: the notice can be answered any time.
            rep = m.get("reply_to_message") or {}
            rtext = f"{rep.get('text') or ''} {rep.get('caption') or ''}"
            ids = re.findall(DRAFT_ID, rtext)
            note = re.findall(rf"/note ok ({NOTE_SLUG})", rtext)   # a note notice ends with "/note ok <slug>"
            post = bool(APPROVE.match(text))
            log.info("update %d: typed %s accepted%s", uid, "approval" if post else "skip",
                     " (reply)" if ids or note else "")
            if note and not ids:
                out.append(("note-ok" if post else "note-drop", note[-1]))
            elif ids:
                out.append(("post" if post else "skip", ids[-1]))
            else:
                out.append(("post-latest" if post else "skip-latest", ""))
        else:
            log.info("update %d: a message from the owner was not a desk command", uid)
            out.append(("help", ""))
    # one help reply (and one unknown-button reply) per batch is enough
    return [c for i, c in enumerate(out) if c[0] not in ("help", "unknown") or c not in out[:i]]


UNKNOWN_BUTTON = "I don't act on that button. Publish / Drop and Post / Skip under a draft do work."
HELP = ("I act on the Post / Skip and Publish / Drop buttons under each draft, at any time. You can also reply "
        "\"publish\" or \"skip\" to a draft's message, or type \"publish\" when one draft is waiting. Typed commands also work, "
        "in full on one line: /post ID, /skip ID, /note ok ID or /note drop ID. "
        "The Architect's Perspective: /press export sends you this week's package for ChatGPT; save ChatGPT's reply "
        "as a .md file in iCloud Drive > Watchfloor Inbox; /press status ISSUE shows where an issue stands. "
        "Tapping a highlighted /post or /note in a message sends only that word, which I cannot act on.")


def report_crash(e: BaseException) -> bool:
    """Tell the owner the LinkedIn desk crashed: once per day per error, since launchd reruns it every 10 minutes."""
    from .ai_notes import telegram  # noqa: PLC0415
    key = f"{datetime.now(timezone.utc).date()} {type(e).__name__}: {str(e)[:120]}"
    mark = STORE / ".last-crash"
    try:
        if mark.read_text() == key:
            return False
    except OSError:
        pass
    sent = telegram(f"Watchfloor: the LinkedIn desk on the Mac crashed and will retry every 10 minutes.\n"
                    f"Error: {key.split(' ', 1)[1]}\nLog: ~/.watchfloor/logs/desk.log")
    if sent:
        STORE.mkdir(parents=True, exist_ok=True)
        mark.write_text(key)
    return sent


def autopilot(cfg: dict) -> None:
    """Draft new notes, then act on /post and /skip replies. /post publishes only after the judge passes."""
    STORE.mkdir(parents=True, exist_ok=True)
    import fcntl  # noqa: PLC0415
    lock = open(STORE / ".desk.lock", "w")  # noqa: SIM115  held for the whole run, released when the process exits
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        # one reader only: two readers race for the same Telegram updates (the 27 Nov - 4 Dec outage)
        log.info("the desk is already running and listening (up to 9 minutes); it handles taps within seconds")
        return
    chat = os.environ.get("TELEGRAM_CHAT_ID") or setting("telegram-chat-id")
    from . import ai_notes  # noqa: PLC0415
    ai_notes.settle_published()       # drafts the cloud desk published while the Mac was off are not offered again
    try:
        settle_cloud_posts(cfg)       # the same for LinkedIn drafts the cloud desk posted
    except Exception as e:  # noqa: BLE001  a sync fault must not stop the desk
        log.warning("cloud publishing: could not sync posted drafts (%s)", type(e).__name__)
    def say(text: str) -> None:
        """Reply to the owner in Telegram (nothing is printed: messages can quote drafts and ids)."""
        if chat:
            if _tg("sendMessage", chat_id=chat, text=text, disable_web_page_preview=True).get("ok"):
                log.info("reply to the owner: sent")          # fixed strings: nothing from the reply is logged
            else:
                log.warning("reply to the owner: NOT sent")

    # 1. every note from the last three days with no draft yet (a news note and a topic note can share a day);
    #    at most two per run so one busy day cannot flood Telegram
    drafted = {json.loads(f.read_text()).get("source", {}).get("link") for f in STORE.glob("*.json")}
    today = datetime.now(timezone.utc).date()
    todo = []
    for f in sorted((ROOT / "data" / "notes").glob("*.md"), reverse=True):
        try:
            if (today - datetime.fromisoformat(f.stem[:10]).date()).days > 3:
                break
        except ValueError:
            continue
        if not note_drafted(_site(cfg), f.stem, drafted) and not (STORE / f".skip-{f.stem}").exists():
            todo.append(f.stem)
    # Draft on the Mac's own model when there is work: it is started for the job and stopped after, so cloud
    # free quotas are left for the cloud jobs (the judge still uses a different, cloud model).
    # A Press editorial brings its own LinkedIn version (v4.8): no model call, and only once its page is live,
    # so the link you approve already works. Everything else is drafted by the model as before.
    press = {stem: press_teaser(stem) for stem in todo[:2] if is_press(stem)}
    needs_model = [stem for stem in todo[:2] if not press.get(stem)]
    local = llm.ensure_local(cfg["llm"]) if needs_model and "llm" in cfg else None
    try:
        for stem in todo[:2]:
            try:
                if press.get(stem):
                    link = note_url(_site(cfg), stem)
                    if not page_live(link):
                        log.info("press LinkedIn version waits for its page to go live")
                        continue
                    notify_draft(draft_from_text(cfg, source_from_note(cfg, stem), press[stem],
                                                 "editorial (LinkedIn version written with the article)"))
                else:
                    notify_draft(draft(cfg, source_from_note(cfg, stem)))
            except SystemExit as e:
                log.info("could not draft %s (%s)", stem, e)
    finally:
        llm.stop_local(local)

    # 1b. last month's KEV trends, on the 1st to the 3rd
    trends_step(cfg)

    # 2. token expiry
    exp = setting("linkedin-token-expires")
    if exp and (datetime.fromisoformat(exp).date() - datetime.now(timezone.utc).date()).days == 7:
        flag = STORE / f".expiry-{exp}"
        if not flag.exists():
            flag.touch()
            say(f"LinkedIn sign-in expires {exp}. On the Mac run: ./mac/linkedin.sh auth")

    # 3. replies
    if chat:
        seconds = float(os.environ.get("WF_DESK_LISTEN_S") or 0)
        listen(cfg, chat, say, seconds)
        if seconds > 0:
            heartbeat()                          # only a full listening run counts as "the desk is alive"
        # 4. The Architect's Perspective: import the ChatGPT replies the owner sent or saved (handoff.py)
        from . import handoff  # noqa: PLC0415
        try:
            handoff.process(cfg, say, handoff.sender(chat))
        except Exception as e:  # noqa: BLE001  one bad file must not stop the desk; the owner is told
            log.warning("press inbox: %s", type(e).__name__)
            say(f"The Press inbox could not be processed ({type(e).__name__}); the files stay in the inbox.")


def heartbeat() -> None:
    """Dead-man's switch for the desk (plan v4.7 P2): one ping to a Healthchecks.io check after each listening run.
    The check's own schedule decides when silence is an alert (e.g. daytime only, so a sleeping Mac is not one).
    The URL is the Keychain item healthcheck-url-desk; it is never logged. No URL, no ping, nothing else changes."""
    url = secret("healthcheck-url-desk")
    if not url:
        return
    if not url.startswith("https://"):
        log.warning("desk heartbeat: the saved URL is not https; not pinged")
        return
    try:
        ok = requests.get(url, timeout=10).ok
    except requests.RequestException:
        ok = False
    log.info("desk heartbeat: %s", "sent" if ok else "NOT sent")


LIVE = STORE / ".pending-live.json"


def watch_live(url: str) -> None:
    pending = json.loads(LIVE.read_text()) if LIVE.exists() else []
    pending.append({"url": url, "since": time.time()})
    LIVE.write_text(json.dumps(pending))


def verify_page(url: str, html_text: str) -> dict:
    """Website receipt: the live page carries the published piece's title (independent of the push)."""
    import html as _html  # noqa: PLC0415
    from . import receipts  # noqa: PLC0415
    from .ai_notes import ROOT as NROOT  # noqa: PLC0415
    slug = receipts.key_of(url)
    f = NROOT / "data" / "notes" / f"{slug}.md"
    title = ""
    if f.exists():
        try:
            title = str((yaml.safe_load(f.read_text().split("---", 2)[1]) or {}).get("title") or "")
        except (IndexError, yaml.YAMLError):
            title = ""
    ok = bool(title) and title in _html.unescape(html_text)
    return receipts.record("website", slug, "verified" if ok else "failed", url=url, http_status=200,
                           page_sha256=hashlib.sha256(html_text.encode()).hexdigest(),
                           note="title found on the live page" if ok else "the live page does not carry the title")


def check_live(say, limit_s: float = 900) -> None:
    """Receipts (plan v4.6-2): tell the owner when a published note's page actually answers, or that it did not
    within 15 minutes. A push is not a published page: on 4 Dec the link was opened before the deploy finished."""
    if not LIVE.exists():
        return
    still = []
    for p in json.loads(LIVE.read_text()):
        try:
            r = requests.get(p["url"], timeout=10)
            ok = r.status_code == 200
        except requests.RequestException:
            r, ok = None, False
        if ok:
            verify_page(p["url"], getattr(r, "text", "") or "")
            say(f"Live: {p['url']}\nThe LinkedIn draft follows within 10 minutes"
                + (", for your separate approval." if "/press/" in p["url"] else "."))
        elif time.time() - p["since"] > limit_s:
            say(f"Not live after {int(limit_s // 60)} minutes: {p['url']}\nCheck the site deploy on GitHub (Actions).")
        else:
            still.append(p)
    LIVE.write_text(json.dumps(still)) if still else LIVE.unlink(missing_ok=True)


def listen(cfg: dict, chat: str, say, seconds: float = 0) -> None:
    """Read the owner's taps and commands and act on each batch at once. With seconds > 0 (launchd sets 540) the desk
    keeps listening that long, each request held open up to 50 s by Telegram, so a tap is handled in seconds and its
    "Got it" popup still reaches the phone. An update is confirmed only by the next read, after it was acted on."""
    deadline, offset, seen = time.monotonic() + seconds, None, 0
    if seconds > 0:
        # an idle listener writes nothing else, so say when it starts and stops (4 Dec: "is it running?")
        log.info("desk: listening for taps for %d s", seconds)
    while True:
        wait = int(max(0, min(50, deadline - time.monotonic())))
        kw = {"timeout": wait, "allowed_updates": ["message", "callback_query"]}
        if offset is not None:
            kw["offset"] = offset
        res = _updates(**kw)
        updates = res.get("result") or []
        if updates or wait == 0:
            log.info("telegram: %d new message(s)", len(updates))
        if updates:
            offset = updates[-1]["update_id"] + 1
            seen += len(updates)
            act(cfg, chat, say, updates)
        elif not res.get("ok") and time.monotonic() < deadline:
            time.sleep(5)                      # Telegram unreachable: try again shortly
        check_live(say)
        if time.monotonic() >= deadline:
            break
    if offset is not None:                     # confirm the last batch; anything newer stays for the next run
        _updates(offset=offset, limit=1, timeout=0)
    if seconds > 0:
        log.info("desk: stopped listening after %d update(s); the next run starts within 10 minutes", seen)


def act(cfg: dict, chat: str, say, updates: list[dict]) -> None:
    for u in updates:  # stop the spinner on any button the owner tapped
        if (q := u.get("callback_query")) and str((q.get("from") or {}).get("id")) == str(chat):
            _tg("answerCallbackQuery", callback_query_id=q["id"], text="Got it. Working on it.")
    cmds = owner_commands(updates, chat)
    log.info("telegram: %d desk command(s) to act on", len(cmds))
    labels = {"post": "post", "skip": "skip", "note-ok": "publish note", "note-drop": "drop note", "help": "help",
              "unknown": "unknown button", "press-document": "explain the handoff folder",
              "press-export": "export a Press package", "press-status": "Press status",
              "post-latest": "post the waiting draft", "skip-latest": "skip the waiting draft",
              "page-done": "page repost done", "page-skip": "page repost skipped"}
    for cmd, did in cmds:
        log.info("acting on a '%s' command", labels.get(cmd, "unknown"))
        if cmd == "help":
            say(HELP)
            continue
        if cmd == "unknown":
            say(UNKNOWN_BUTTON)
            continue
        if cmd.startswith("page-"):
            say(page_answer(did, cmd == "page-done"))
            continue
        if cmd.startswith("press-"):
            from . import handoff  # noqa: PLC0415
            if cmd == "press-document":
                say(handoff.FOLDER_HELP)
            elif cmd == "press-export":
                handoff.export(did or None, say, handoff.sender(chat))
            else:
                handoff.status(did, say)
            continue
        if cmd.startswith("note-"):
            from . import ai_notes  # noqa: PLC0415
            if did.startswith("#"):
                handle, _, want = did[1:].partition(":")
                # a draft the cloud made while the Mac was off is fetched on first use (plan 4.3b)
                if not (slug := ai_notes.slug_for(handle)) and ai_notes.fetch_cloud_drafts():
                    slug = ai_notes.slug_for(handle)
                if not slug:
                    say("That note is no longer waiting (already published or dropped).")
                    continue
                if want and not hashlib.sha256((ai_notes.DRAFTS / f"{slug}.md").read_text().encode()).hexdigest().startswith(want):
                    say(f"Note {slug} changed after the notice you tapped, so nothing was done. Tap the newest notice.")
                    continue
                did = slug
            elif not (ai_notes.DRAFTS / f"{did}.md").exists():
                ai_notes.fetch_cloud_drafts()
            if (ai_notes.ROOT / "data" / "notes" / f"{did}.md").exists():      # the cloud desk got there first
                ai_notes.settle_published()
                say(f"Note {did} is already published, so nothing else was done.")
                continue
            try:
                decision = cloud_decide(ai_notes.key(did), "publish" if cmd == "note-ok" else "drop")
            except DeskUnreachable:
                say(f"Note {did}: the cloud desk did not answer, so nothing was done (it records who acts on each "
                    f"note, so the Mac and the cloud never both act). Try again in a few minutes.")
                continue
            if decision and not decision.get("ok"):
                d = decision.get("existing") or {}
                say(f"Note {did} was already decided: {d.get('action', 'another decision')} ({d.get('status', '?')}, "
                    f"{d.get('source', '?')}). Nothing else was done.")
                continue
            try:
                if cmd == "note-ok":
                    ai_notes.publish(did)
                    url = note_url(_site(cfg), did)              # built from config and the id, not from the push
                    say(f"Pushed: {url}\nI will confirm here when the page is live (usually 2-4 minutes).")
                    watch_live(url)
                else:
                    (ai_notes.DRAFTS / f"{did}.md").rename(ai_notes.DRAFTS / f"{did}.dropped")
                    ai_notes.drafts_store.remove(did, "dropped")
                    from . import memory  # noqa: PLC0415
                    memory.on_dropped(did)               # a proposed lesson; the owner may add the reason later
                    from . import training  # noqa: PLC0415
                    training.on_dropped(did)
                    say(f"Dropped note {did}. Nothing was published.")
                cloud_result(decision, "done")
            except (SystemExit, OSError) as e:
                cloud_result(decision, "failed", str(e))
                say(f"Note {did}: {e}")
            continue
        if cmd in ("post-latest", "skip-latest"):
            waiting = waiting_drafts()
            if len(waiting) != 1:
                say("No draft is waiting to be posted." if not waiting else
                    "Several drafts are waiting. Reply \"publish\" to the draft's own message, or send one of:\n"
                    + "\n".join(f"/post {w['id']}  ({w['source'].get('title', '')[:60]})" for w in waiting))
                continue
            cmd, did = cmd.split("-")[0], waiting[0]["id"]
        f = STORE / f"{did}.json"
        if not f.exists():
            say(f"No draft {did}.")
            continue
        if cmd == "skip":
            d = json.loads(f.read_text())
            d["status"] = "skipped"
            f.write_text(json.dumps(d, indent=1, ensure_ascii=False))
            say(f"Dropped draft {did}. Nothing was posted.")
            continue
        try:
            publish(cfg, did, yes=True)
            d = json.loads(f.read_text())
            say(f"Posted to LinkedIn: {d.get('url') or d.get('post_urn')}")
        except SystemExit as e:
            d = json.loads(f.read_text())
            if d.get("status") == "unknown":
                say(f"Uncertain ({did}): LinkedIn did not confirm the post. " + UNKNOWN_HELP.format(did=did))
                continue
            j = d.get("judge")
            say(f"Not posted ({did}):\n{e}" + (f"\n\n{post_judge.report(j)}" if j else ""))
        except Exception as e:  # noqa: BLE001
            say(f"Not posted ({did}): {str(e)[:300]}")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    if sys.argv[1:2] == ["autopilot"]:
        # a log that survives a reboot (/tmp does not): ids, types and outcomes only, never message text or keys
        from logging.handlers import RotatingFileHandler  # noqa: PLC0415
        d = STORE.parent / "logs"
        d.mkdir(parents=True, exist_ok=True)
        h = RotatingFileHandler(d / "desk.log", maxBytes=1_000_000, backupCount=3)
        h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S"))
        logging.getLogger().addHandler(h)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("draft")
    d.add_argument("--from", dest="src", choices=["note", "brief", "trends", "file"], default="note")
    d.add_argument("path", nargs="?")
    d.add_argument("--no-notify", action="store_true")
    sub.add_parser("list")
    s = sub.add_parser("show")
    s.add_argument("id")
    p = sub.add_parser("publish")
    p.add_argument("id")
    p.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    p.add_argument("--retry-unknown", action="store_true",
                   help="post again after an attempt with an unknown outcome, once you have checked it is not live")
    p.add_argument("--skip-judge", action="store_true", help="publish even if no second model is available "
                   "(a FAIL still blocks)")
    po = sub.add_parser("publish-org", help="post a published draft to the configured organization page")
    po.add_argument("id")
    po.add_argument("--yes", action="store_true")
    j = sub.add_parser("judge")
    j.add_argument("id")
    sub.add_parser("auth")
    sub.add_parser("status")
    sub.add_parser("autopilot")
    a = ap.parse_args()
    cfg = load_config()
    if a.cmd == "draft":
        src = {"note": source_from_note, "brief": source_from_brief, "trends": source_from_trends}.get(a.src)
        src = src(cfg) if src else source_from_file(cfg, a.path or sys.exit("draft --from file needs a path"))
        dr = draft(cfg, src)
        print(dr["text"] + f"\n\n[{dr['id']}] provider={dr['provider']}"
              + (f"\nNEEDS ATTENTION: {dr['problems']}" if dr["problems"] else "\nchecks passed")
              + (f"\nimage: {dr['image']}" if dr.get("image") else "") + "\n" + post_judge.report(dr["judge"]))
        if not a.no_notify:
            notify_draft(dr)
    elif a.cmd == "list":
        for f in sorted(STORE.glob("*.json")):
            x = json.loads(f.read_text())
            print(f"{x['id']}  {x['status']:<9} {x['source']['title'][:60]}")
    elif a.cmd == "show":
        print(json.loads((STORE / f"{a.id}.json").read_text())["text"])
    elif a.cmd == "publish":
        publish(cfg, a.id, a.yes, a.skip_judge, a.retry_unknown)
    elif a.cmd == "publish-org":
        publish_org(cfg, a.id, a.yes)
    elif a.cmd == "judge":
        f = STORE / f"{a.id}.json"
        d = complete_draft(json.loads(f.read_text()), cfg)
        print(post_judge.report(run_judge(cfg, d)) + (f"\nimage: {d['image']}" if d.get("image") else ""))
        f.write_text(json.dumps(d, indent=1, ensure_ascii=False))
    elif a.cmd == "auth":
        auth(cfg)
    elif a.cmd == "status":
        status()
    elif a.cmd == "autopilot":
        try:
            autopilot(cfg)
        except Exception as e:  # noqa: BLE001  a crash every 10 minutes must reach the owner once, then still fail
            report_crash(e)
            raise


if __name__ == "__main__":
    main()
