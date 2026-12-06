"""Pre-flight checks for the Mac's jobs: `python -m digest.run doctor [--notify]`.

Checks presence, never validity, and never prints a value. Each line is OK, WARN or FAIL. With --notify,
FAIL lines go to Telegram (the morning run calls it that way, so a launchd run that cannot read the
Keychain or runs old code shows up); WARN lines stay in the log. Exit code 1 when anything FAILs.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from . import llm
from .config import load_config
from .run import JOBS, REPO, keys_for, load_keys

MIN_FREE_GB = 10        # a 35B model file plus logs and the repo; below this, downloads and runs start failing


def _git(*args: str) -> tuple[int, str]:
    r = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, check=False, timeout=60)
    return r.returncode, r.stdout.strip()


def checks() -> list[tuple[str, str, str]]:
    """(level, what, detail) for every check."""
    out = []
    cfg = load_config()

    env_file = REPO / "mac" / "brief.env"
    out.append(("OK" if env_file.exists() else "FAIL", "settings file", str(env_file.relative_to(REPO))))
    model = os.environ.get("MODEL_PATH", "")
    out.append(("OK" if model and Path(model).is_file() else "FAIL", "model file", Path(model).name or "MODEL_PATH not set"))
    server = os.environ.get("LLAMA_SERVER", "")
    out.append(("OK" if server and os.access(server, os.X_OK) else "FAIL", "llama-server", server or "LLAMA_SERVER not set"))
    up = llm.local_up(cfg["llm"])
    out.append(("OK", "model port", "a model is serving" if up else "free (the model starts per job)"))

    missing: dict[str, list[str]] = {}
    for job, spec in JOBS.items():
        os.environ["WF_JOB"] = spec["wf_job"]
        for var in load_keys(keys_for(cfg["llm"], cfg.get("verify", {}).get("chain", []))):
            missing.setdefault(var, []).append(job)
    if load_keys(["HC_URL_BRIEF"]):
        out.append(("WARN", "dead-man's switch", "healthcheck-url-brief not in the Keychain: a Mac that never "
                    "wakes is caught only by the cloud watchdog"))
    os.environ.pop("HC_URL_BRIEF", None)                # checked for presence only; jobs never need it
    if load_keys(["HC_URL_DESK"]):
        out.append(("WARN", "desk heartbeat", "healthcheck-url-desk not in the Keychain: a desk that stops "
                    "listening (Mac off, crash loop) goes unnoticed; see mac/LINKEDIN.md"))
    os.environ.pop("HC_URL_DESK", None)
    from .registry import check as skills_check  # noqa: PLC0415
    bad = skills_check()
    out.append(("FAIL", "skills", "; ".join(bad)[:300] + " (editorial jobs will HOLD)") if bad
               else ("OK", "skills", "every editorial role loads its versioned skills"))
    if not missing:
        out.append(("OK", "keys", "every key the jobs use is present"))
    for var, jobs in missing.items():
        if var.startswith("TELEGRAM"):                  # without Telegram nobody hears about failures
            out.append(("FAIL", "key missing", f"{var}: drafts and failure alerts cannot reach you"))
        else:
            out.append(("WARN", "key missing", f"{var} (used by {', '.join(jobs)}; that provider is skipped)"))

    if _git("fetch", "--quiet", "origin", "main")[0] != 0:
        out.append(("WARN", "repository", "could not fetch main from GitHub"))
    else:
        behind = _git("rev-list", "--count", "HEAD..origin/main")[1]
        out.append(("OK" if behind == "0" else "FAIL", "repository",
                    "up to date with main" if behind == "0" else f"{behind} commit(s) behind main: run git pull"))

    if shutil.which("gh"):
        r = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, check=False, timeout=30)
        out.append(("OK" if r.returncode == 0 else "WARN", "GitHub CLI", "signed in" if r.returncode == 0 else "not signed in"))
    else:
        out.append(("WARN", "GitHub CLI", "gh not installed (the watch trigger needs it)"))

    free = shutil.disk_usage(Path.home()).free / 1e9
    out.append(("OK" if free >= MIN_FREE_GB else "FAIL", "disk", f"{free:.0f} GB free"))
    return out


def main(argv: list[str]) -> int:
    rows = checks()
    for level, what, detail in rows:
        print(f"{level:4}  {what}: {detail}")
    bad = [r for r in rows if r[0] == "FAIL"]          # WARN stays in the log: no daily nagging about known gaps
    if "--notify" in argv and bad:
        from .ai_notes import telegram  # noqa: PLC0415
        telegram("Watchfloor doctor on the Mac:\n" + "\n".join(f"{lv} {w}: {d}" for lv, w, d in bad))
    return 1 if any(r[0] == "FAIL" for r in rows) else 0
