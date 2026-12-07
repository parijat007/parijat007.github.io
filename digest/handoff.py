"""Handoff for externally authored editorials (The Architect's Perspective, written by ChatGPT): the owner moves files
between ChatGPT and Watchfloor through his own Telegram chat with the desk bot, or a folder on the Mac. Nothing here
touches ChatGPT: the owner uploads the package and saves the reply himself.

    /press export [ISSUE]   the desk exports this week's package and sends package.md and prompt.txt to the owner
    (a .md document)        the owner sends ChatGPT's reply to the bot; the desk stores it in the inbox
    /press status ISSUE     the issue's state, as `press_desk status` prints it

The autopilot (launchd, every 10 minutes) imports what is in the inbox after it has listened for taps: the same
validation, independent review and decision as `press_desk import`. A passing draft is offered on Telegram with
Publish / Drop; after the page is live, its LinkedIn version comes as a separate Post / Skip (the existing desk).
Only the owner's private chat counts; only Markdown files up to the desk's size limit are accepted; file names are
rebuilt, never trusted; the bot token never appears in a log.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

EXT = (".md", ".markdown", ".txt")
ISSUE_ARG = re.compile(r"^\d{4}-W\d{2}(?:-[a-z])?$")


def inbox() -> Path:
    from . import press_desk  # noqa: PLC0415
    return press_desk.root() / "inbox"


def folders(cfg: dict) -> list[Path]:
    """The inbox, and the owner's optional handoff folder (editorial.handoff_folder) when it exists."""
    out = [inbox()]
    extra = (cfg.get("editorial") or {}).get("handoff_folder")
    if extra and Path(extra).expanduser().is_dir():
        out.append(Path(extra).expanduser())
    return out


def accept(doc: dict) -> str | None:
    """Why a Telegram document is refused (None when it is accepted)."""
    from . import press_desk  # noqa: PLC0415
    name = str(doc.get("file_name") or "")
    if not name.lower().endswith(EXT):
        return "send the reply as a Markdown file (.md)"
    if int(doc.get("file_size") or 0) > press_desk.MAX_BYTES:
        return f"the file is over {press_desk.MAX_BYTES:,} bytes"
    return None


def receive(doc: dict, tg, download) -> Path:
    """Store one document from the owner in the inbox under a name built here (never the sender's)."""
    got = tg("getFile", file_id=doc["file_id"])
    path = ((got or {}).get("result") or {}).get("file_path")
    if not path:
        raise SystemExit("Telegram did not hand over the file; send it again")
    data = download(path)
    from . import press_desk  # noqa: PLC0415
    if len(data) > press_desk.MAX_BYTES:
        raise SystemExit(f"the file is over {press_desk.MAX_BYTES:,} bytes")
    inbox().mkdir(parents=True, exist_ok=True)
    out = inbox() / f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-reply.md"
    out.write_bytes(data)
    return out


def _move(p: Path, where: str) -> None:
    d = inbox() / where
    d.mkdir(parents=True, exist_ok=True)
    shutil.move(str(p), str(d / p.name))


def process(cfg: dict, say, send_document) -> int:
    """Import every waiting reply, oldest first, and tell the owner each outcome. Returns how many were handled."""
    from . import press_desk  # noqa: PLC0415
    files = sorted(f for d in folders(cfg) for f in d.glob("*") if f.is_file() and f.suffix.lower() in EXT)
    if not files:
        return 0
    with press_desk._desk_env():
        for f in files:
            try:
                o = press_desk.import_draft(f, notify=True)
            except SystemExit as e:                     # refused before review: structure, duplicate, hold
                say(f"Press reply {f.name}: {str(e)[:3500]}")
                _move(f, "rejected")
                continue
            d = press_desk.issue_dir(o["issue"])
            if o["decision"] == "pass":
                say(f"Press {o['issue']} v{o['version']}: PASS ({o.get('reviewer')}, {o.get('score')}/100). "
                    "The draft is above, with Publish and Drop.")
            elif o["decision"] in ("fail", "held"):
                corr = d / f"correction-v{o['version']}.md"
                say(f"Press {o['issue']} v{o['version']}: {o['decision'].upper()} ({o.get('reviewer')}, "
                    f"{o.get('score')}/100). "
                    + ("Paste the attached correction request into ChatGPT and send me its reply."
                       if o["decision"] == "fail" else "The issue is held; the findings are attached."))
                if corr.exists():
                    send_document(corr, f"{o['issue']} correction-v{o['version']}")
            else:
                say(f"Press {o['issue']} v{o['version']}: {o['decision'].upper()} (no score, no round used). "
                    f"I will retry the review; /press status {o['issue']} shows why.")
            _move(f, "done")
    return len(files)


def export(issue: str | None, say, send_document) -> None:
    from . import press_desk  # noqa: PLC0415
    if issue and not ISSUE_ARG.match(issue):
        say("Use /press export or /press export 2026-W50 (add -b for a second package in a week).")
        return
    try:
        d = press_desk.export(issue)
    except SystemExit as e:
        say(f"Export: {e}")
        return
    st = press_desk._state(d.name)
    send_document(d / "package.md", f"{d.name} package")
    send_document(d / "prompt.txt", f"{d.name} prompt")
    suff = st.get("evidence_sufficiency") or {}
    say(f"Package {d.name} is attached. Upload package.md to ChatGPT with the prompt, then send me ChatGPT's reply "
        "as a .md file." + (" Evidence-led formats are not available for this issue: "
                            + "; ".join(suff.get("reasons") or []) if suff and not suff.get("sufficient") else ""))


def status(issue: str, say) -> None:
    from . import press_desk  # noqa: PLC0415
    if not ISSUE_ARG.match(issue or ""):
        say("Use /press status 2026-W50.")
        return
    try:
        say(press_desk.status_text(press_desk.status(issue))[:3900])
    except SystemExit as e:
        say(str(e))


def _token() -> str | None:
    tok = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not tok:
        from .linkedin import secret  # noqa: PLC0415
        tok = secret("telegram-bot-token")
    return tok


def sender(chat: str):
    """send_document(path, caption) to the owner's chat; True when Telegram accepted it. Never logs the URL."""
    def send(path: Path, caption: str) -> bool:
        import requests  # noqa: PLC0415
        tok = _token()
        if not (tok and chat):
            return False
        try:
            with Path(path).open("rb") as f:
                r = requests.post(f"https://api.telegram.org/bot{tok}/sendDocument", timeout=60,
                                  data={"chat_id": chat, "caption": caption[:900]},
                                  files={"document": (Path(path).name, f)})
            return r.ok
        except (OSError, requests.RequestException):
            log.warning("telegram: document not sent")
            return False
    return send


def telegram_download(path: str) -> bytes:
    """Download a file Telegram holds for the bot. The URL carries the token: it is never logged or raised."""
    import requests  # noqa: PLC0415
    tok = _token()
    try:
        r = requests.get(f"https://api.telegram.org/file/bot{tok}/{path}", timeout=60)
    except requests.RequestException as e:
        raise SystemExit(f"download failed ({type(e).__name__}); send the file again") from None
    if not r.ok:
        raise SystemExit(f"download failed (HTTP {r.status_code}); send the file again")
    return r.content
