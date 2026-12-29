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
NAME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}-(ai-(daily|spotlight|topic)|ez|press)-[a-z0-9-]+")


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


FILE = re.compile(r"memory/[a-z0-9-]+\.jsonl")   # private non-draft files the store may hold


def get_file(path: str) -> tuple[str, str] | None:
    """(text, sha) of a private file such as memory/records.jsonl; None if absent or unreachable."""
    if not FILE.fullmatch(path):
        return None
    r = _call("GET", path)
    if r is None or r.status_code != 200:
        return None
    j = r.json()
    return base64.b64decode(j.get("content", "")).decode(), j.get("sha", "")


def put_file(path: str, text: str, sha: str | None) -> bool | None:
    """Compare-and-swap write: succeeds only if the stored file still has `sha` (None = must not exist). Returns
    True on success, False on a conflict (someone else wrote first: re-read and merge), None when unreachable."""
    if not FILE.fullmatch(path):
        return None
    body = {"message": f"update {path}", "content": base64.b64encode(text.encode()).decode()}
    if sha:
        body["sha"] = sha
    r = _call("PUT", path, json=body)
    if r is None:
        return None
    if r.status_code in (200, 201):
        return True
    return False if r.status_code in (409, 422) else None


# LinkedIn (cloud publishing, plan PR3): the exact post the owner approves (linkedin/<id>.json and its image
# linkedin/<id>.png), and one marker per published piece (linkedin/posted/<piece>.json) that the Mac and the cloud
# both create before posting. GitHub refuses to create a file that exists, so only one of them can post a piece.
LINKEDIN = re.compile(r"linkedin/(?:[0-9]{8}-[0-9]{4}-[0-9a-f]{6}\.(?:json|png)|posted/[a-z0-9-]{1,120}\.json)")


def put_bytes(path: str, data: bytes, create_only: bool = False) -> bool | None:
    """Write a LinkedIn file. create_only: succeed only if it does not exist yet. True on success, False when it
    already exists (create_only), None when the store did not take it."""
    if not LINKEDIN.fullmatch(path):
        return None
    body = {"message": f"linkedin: {path}", "content": base64.b64encode(data).decode()}
    if not create_only and (sha := _sha(path)):
        body["sha"] = sha
    r = _call("PUT", path, json=body)
    if r is not None and r.status_code in (200, 201):
        return True
    if create_only and r is not None and r.status_code == 422:
        return False
    log.warning("drafts store: could not store %s (HTTP %s)", path.split("/")[0], getattr(r, "status_code", "none"))
    return None


def get_bytes(path: str) -> bytes | None:
    if not LINKEDIN.fullmatch(path):
        return None
    r = _call("GET", path, raw=True)
    return r.content if r is not None and r.status_code == 200 else None


def remove_path(path: str, why: str) -> None:
    if not LINKEDIN.fullmatch(path) or not (sha := _sha(path)):
        return
    _call("DELETE", path, json={"message": f"{why}: {path}", "sha": sha})


SMOKE_DIR = "selftest"          # outside notes/: the smoke test never touches drafts or topic memory


def smoke(tag: str = "") -> list[tuple[str, bool, str]]:
    """Prove the token can write, read back and delete in the private store (plan v4.7 P4).

    Writes one synthetic file under selftest/, reads it back and compares SHA-256, then deletes it. Returns
    (step, ok, detail) rows with HTTP statuses only: never the token or the response body."""
    import hashlib  # noqa: PLC0415
    import secrets  # noqa: PLC0415
    path = f"{SMOKE_DIR}/smoke-{re.sub(r'[^a-z0-9-]', '', tag.lower())[:40] or 'run'}.txt"
    text = f"watchfloor drafts-store smoke test {secrets.token_hex(8)}\n"
    want = hashlib.sha256(text.encode()).hexdigest()
    rows = []
    if not _token():
        return [("token", False, "no DRAFTS_TOKEN in the environment")]
    if (old := _sha(path)):                       # a leftover from an interrupted run
        _call("DELETE", path, json={"message": "smoke: clear leftover", "sha": old})
    r = _call("PUT", path, json={"message": "smoke: write", "content": base64.b64encode(text.encode()).decode()})
    st = getattr(r, "status_code", None)
    rows.append(("write", st in (200, 201), f"HTTP {st}"))
    if not rows[-1][1]:
        return rows
    r = _call("GET", path, raw=True)
    st = getattr(r, "status_code", None)
    got = hashlib.sha256(r.text.encode()).hexdigest() if r is not None and st == 200 else ""
    rows.append(("read back", got == want, f"HTTP {st}, checksum {'matches' if got == want else 'differs'}"))
    sha = _sha(path)
    r = _call("DELETE", path, json={"message": "smoke: clean up", "sha": sha}) if sha else None
    st = getattr(r, "status_code", None)
    rows.append(("delete", st == 200, f"HTTP {st}"))
    rows.append(("gone", _sha(path) is None, "file no longer listed"))
    return rows


def main() -> int:
    """python -m digest.drafts_store smoke [TAG]: prints one line per step; exit 1 if any step failed."""
    if sys.argv[1:2] != ["smoke"]:
        print("usage: python -m digest.drafts_store smoke [TAG]")
        return 2
    rows = smoke(sys.argv[2] if len(sys.argv) > 2 else "")
    for step, ok, detail in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {step}: {detail}")
    return 0 if rows and all(ok for _, ok, _ in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
