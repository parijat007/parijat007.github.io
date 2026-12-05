"""Private draft store (plan v4.6-3): unapproved notes live in a private GitHub repository, not in public artifacts.

The Mac and the cloud both push each new draft here; the Mac's desk pulls the ones it lacks when the owner approves,
and removes a draft once it is published or dropped. Topic memory reads the waiting topics from here too, so the two
machines never draft the same topic (4 Dec: the cloud repeated a topic that was waiting on the Mac).

Access is a fine-grained token limited to that repository: DRAFTS_TOKEN in GitHub Actions, the Keychain item
drafts-token (account watchfloor) on the Mac. Every failure is logged without the token and never stops a job.
"""
from __future__ import annotations

import base64
import logging
import os
import re
import shutil
import subprocess
import sys

import requests

log = logging.getLogger("digest.drafts")
REPO = os.environ.get("WF_DRAFTS_REPO", "parijat007/watchfloor-drafts")
API = "https://api.github.com"
NAME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-(ai-(daily|spotlight|topic)|ez)-[a-z0-9-]+")


def _token() -> str:
    tok = os.environ.get("DRAFTS_TOKEN", "")
    if not tok and sys.platform == "darwin" and shutil.which("security"):
        r = subprocess.run(["security", "find-generic-password", "-a", "watchfloor", "-s", "drafts-token", "-w"],
                           capture_output=True, text=True, check=False)
        tok = r.stdout.strip() if r.returncode == 0 else ""
    return tok


def _call(method: str, path: str, raw: bool = False, **kw) -> requests.Response | None:
    tok = _token()
    if not tok:
        log.warning("drafts store: no token (DRAFTS_TOKEN or Keychain drafts-token)")
        return None
    headers = {"Authorization": f"Bearer {tok}", "X-GitHub-Api-Version": "2022-11-28",
               "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json"}
    try:
        return requests.request(method, f"{API}/repos/{REPO}/contents/{path}", headers=headers, timeout=30, **kw)
    except requests.RequestException:
        log.warning("drafts store: a %s request did not get through (network)", method)   # nothing from the request
        return None


def _sha(path: str) -> str | None:
    r = _call("GET", path)
    return r.json().get("sha") if r is not None and r.status_code == 200 else None


def push(slug: str, text: str) -> bool:
    """Store (or replace) one draft. Returns True when the store has it."""
    if not NAME.fullmatch(slug):
        return False
    body = {"message": f"draft: {slug}", "content": base64.b64encode(text.encode()).decode()}
    if (sha := _sha(f"notes/{slug}.md")):
        body["sha"] = sha
    r = _call("PUT", f"notes/{slug}.md", json=body)
    ok = r is not None and r.status_code in (200, 201)
    if not ok:
        log.warning("drafts store: could not store a draft (HTTP %s)", getattr(r, "status_code", "none"))
    return ok


def names(kind: str = "") -> list[str]:
    """Draft ids waiting in the store, optionally only one kind (daily, spotlight, topic)."""
    r = _call("GET", "notes")
    if r is None or r.status_code != 200:
        return []
    out = [f["name"][:-3] for f in r.json() if f.get("name", "").endswith(".md")]
    return [n for n in out if NAME.fullmatch(n) and (not kind or f"-ai-{kind}-" in n)]


def get(slug: str) -> str | None:
    if not NAME.fullmatch(slug):
        return None
    r = _call("GET", f"notes/{slug}.md", raw=True)
    return r.text if r is not None and r.status_code == 200 else None


def remove(slug: str, why: str) -> None:
    """Take a draft out once it is published or dropped, so neither machine offers or counts it again."""
    if not NAME.fullmatch(slug) or not (sha := _sha(f"notes/{slug}.md")):
        return
    r = _call("DELETE", f"notes/{slug}.md", json={"message": f"{why}: {slug}", "sha": sha})
    if r is None or r.status_code != 200:
        log.warning("drafts store: could not remove a draft (HTTP %s)", getattr(r, "status_code", "none"))
