"""Which Mac is on duty: the one that runs the scheduled brief, the hourly watch backstop and the Telegram desk.

Either Mac can be used for interactive work; only the duty Mac installs the scheduled jobs, so nothing runs twice
(two desks polling Telegram lose or double taps; two ledgers each think they have the whole budget). The record
lives in the private store (ops/duty.json) and is changed by compare-and-swap, so two Macs cannot both claim it.
Fails closed: if the store cannot be read, no Mac claims duty.

    python -m digest.duty status | claim [--force] | release
"""
from __future__ import annotations

import datetime as dt
import json
import socket
import subprocess
import sys

from . import drafts_store

PATH = "ops/duty.json"


def this_host() -> str:
    name = ""
    if sys.platform == "darwin":
        r = subprocess.run(["/usr/sbin/scutil", "--get", "LocalHostName"], capture_output=True, text=True, check=False)
        name = r.stdout.strip() if r.returncode == 0 else ""
    return (name or socket.gethostname()).lower().removesuffix(".local")


def read() -> tuple[dict | None, str | None, bool]:
    """(record, sha, reachable). record None with reachable True means no Mac has ever held duty."""
    got = drafts_store.get_file(PATH)
    if got is None:
        r = drafts_store._call("GET", "")             # does the store answer at all, or is the file just absent?
        reachable = r is not None and r.status_code == 200
        return None, None, reachable
    try:
        return json.loads(got[0]), got[1], True
    except ValueError:
        return None, got[1], True


def _write(rec: dict, sha: str | None) -> bool | None:
    rec["at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    return drafts_store.put_file(PATH, json.dumps(rec, indent=2) + "\n", sha)


def claim(force: bool = False, host: str | None = None) -> tuple[bool, str]:
    me = host or this_host()
    rec, sha, reachable = read()
    if not reachable:
        return False, "the private store did not answer, so duty was not claimed (fails closed); try again later"
    if rec is None and not force:
        return False, ("no duty record exists yet; run `zsh mac/duty.sh on --force` on the Mac that should hold duty "
                       "(a fresh Mac never takes duty by itself)")
    holder = (rec or {}).get("host")
    if holder == me:
        return True, f"{me} already holds duty"
    if holder and not force:
        return False, (f"{holder} holds duty. Run `zsh mac/duty.sh off` on {holder} first, or "
                       f"`zsh mac/duty.sh on --force` here if {holder} is lost or wiped")
    ok = _write({"host": me, "previous": holder, "forced": bool(holder and force)}, sha)
    if ok:
        return True, f"{me} now holds duty" + (f" (taken from {holder}: turn its jobs off when you can)" if holder else "")
    return False, "another Mac changed the duty record at the same moment; run status and try again" if ok is False \
        else "the private store did not accept the change; duty not claimed"


def release(host: str | None = None) -> tuple[bool, str]:
    me = host or this_host()
    rec, sha, reachable = read()
    if not reachable:
        return False, "the private store did not answer; jobs here are off, but the record still names this Mac"
    holder = (rec or {}).get("host")
    if holder != me:
        return True, f"{me} did not hold duty (holder: {holder or 'none'}); nothing to release"
    ok = _write({"host": None, "previous": me, "forced": False}, sha)
    return (True, f"{me} released duty; no Mac holds it now") if ok else \
        (False, "the duty record could not be updated; run status and try again")


def main(argv: list[str] | None = None) -> int:
    a = (argv if argv is not None else sys.argv[1:]) or ["status"]
    if a[0] == "status":
        rec, _, reachable = read()
        holder = (rec or {}).get("host") if reachable else "unknown (store did not answer)"
        print(f"this Mac: {this_host()}\non duty: {holder or 'none'}" + (f" (since {rec.get('at')})" if rec else ""))
        return 0
    if a[0] == "claim":
        ok, msg = claim(force="--force" in a)
    elif a[0] == "release":
        ok, msg = release()
    else:
        print(__doc__)
        return 2
    print(msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
