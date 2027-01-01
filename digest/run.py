"""One entry point for the Mac's jobs, so a hand run behaves exactly like the scheduled one.

    python -m digest.run note [auto|daily|weekly|publish ID]   # AI Security note (default: auto)
    python -m digest.run topic [--topic ID]                      # AI Topic explainer
    python -m digest.run editorial draft --series NAME [--query RE] [--position "..."]   # Press editorial (v4.8)
    python -m digest.run linkedin <args>                         # LinkedIn agent: autopilot, draft, publish, ...
    python -m digest.run linkedin-mcp                            # LinkedIn MCP server (stdio; logs go to stderr)
    python -m digest.run doctor [--notify]                       # pre-flight checks (digest/doctor.py)
    python -m digest.run model up|down                           # the local model (digest/localmodel.py)
    python -m digest.run sentinel                                # Sentinel Researcher, shadow (plan item 8a)
    python -m digest.run fence                                   # before publishing: is today's brief still ours to publish?
    python -m digest.run trace-report                            # Monday: skipped and timed-out model calls per job

It reads mac/brief.env (without overriding what is already set), loads from the Keychain only the keys the job's
models need (never printed or written anywhere), sets the job's model order (WF_JOB), and for drafting jobs starts
the Mac's local model and stops it afterwards. A model that is already running is left alone.
"""
from __future__ import annotations

import json
import logging
import os
import runpy
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import llm, localmodel
from .config import load_config

log = logging.getLogger("digest.run")
REPO = Path(__file__).resolve().parent.parent

# job: module, model order (config llm.jobs), whether to start the local model, extra keys, default arguments
JOBS = {
    "note": {"module": "digest.ai_notes", "wf_job": "notes", "model": True, "args": ["auto"]},
    "topic": {"module": "digest.ai_topics", "wf_job": "notes", "model": True, "args": []},
    "editorial": {"module": "digest.editorial", "wf_job": "editorial", "model": True, "args": []},
    "sentinel": {"module": "digest.sentinel", "wf_job": "sentinel", "model": True, "args": ["research"],
                 "background": True},
    "linkedin": {"module": "digest.linkedin", "wf_job": "linkedin", "model": False, "args": [], "background": True},
    "linkedin-mcp": {"module": "digest.linkedin_mcp", "wf_job": "linkedin", "model": False, "args": [],
                     "background": True},
}
TELEGRAM = ["TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"]
# environment variable -> Keychain item (account "watchfloor"), where the names differ from the variable
KEYCHAIN = {
    "TELEGRAM_BOT_TOKEN": "telegram-bot-token", "TELEGRAM_CHAT_ID": "telegram-chat-id",
    "GEMINI_API_KEY": "gemini-apikey", "GROQ_API_KEY": "groq-apikey", "OPENROUTER_API_KEY": "openrouter-apikey",
    "CLOUDFLARE_ACCOUNT_ID": "cloudflare-account", "CLOUDFLARE_API_TOKEN": "cloudflare-token",
    "ZAI_API_KEY": "zai-apikey", "NVIDIA_API_KEY": "nvidia-apikey",
    "HC_URL_BRIEF": "healthcheck-url-brief",      # the morning run's dead-man's switch (doctor checks it)
    "OPENAI_API_KEY": "openai-apikey",            # paid, capped executive reviewer (editorial job only)
    "HC_URL_DESK": "healthcheck-url-desk",        # the Telegram desk's dead-man's switch (v4.7 P2)
}


def load_env_file(path: Path) -> None:
    """KEY=value lines (optionally `export`), with $HOME and ~ expanded. Never overrides what is already set."""
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.removeprefix("export ").split("=", 1)
        key, val = key.strip(), os.path.expanduser(os.path.expandvars(val.strip().strip("'\"")))
        if key.isidentifier() and key not in os.environ:
            os.environ[key] = val


def keys_for(llm_cfg: dict, verify_chain: list[str]) -> list[str]:
    """The environment variables the job's models need: each provider's api_key_env and {VARS} in its base_url."""
    import re  # noqa: PLC0415
    need = list(TELEGRAM)
    for name in dict.fromkeys([*llm.chain(llm_cfg), *verify_chain]):
        pc = llm_cfg["providers"].get(name, {})
        need += list(pc.get("api_key_env", [])) + re.findall(r"\{([A-Z0-9_]+)\}", pc.get("base_url", ""))
    return list(dict.fromkeys(need))


def load_keys(names: list[str]) -> list[str]:
    """Fill missing variables from the Keychain. Returns the names still missing (names only, never values)."""
    have_security = sys.platform == "darwin" and shutil.which("security")
    missing = []
    for var in names:
        if os.environ.get(var):
            continue
        item = KEYCHAIN.get(var)
        if have_security and item:
            r = subprocess.run(["security", "find-generic-password", "-a", "watchfloor", "-s", item, "-w"],
                               capture_output=True, text=True, check=False)
            if r.returncode == 0 and r.stdout.strip():
                os.environ[var] = r.stdout.strip()
                continue
        missing.append(var)
    return missing


def prepare(wf_job: str, providers: list[str] | None = None, extra: list[str] | None = None) -> dict:
    """The environment every Mac model job needs: brief.env, the job name, the local model's address and the
    Keychain keys for its providers (names only are ever logged). Returns the config. Used by run() and by
    commands that are not launched through it (the Press desk: 6 Dec, its import ran with no keys and no model)."""
    os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")
    load_env_file(REPO / "mac" / "brief.env")
    os.environ["WF_JOB"] = wf_job
    if os.environ.get("LLAMA_PORT"):
        os.environ.setdefault("WF_LOCAL_BASE_URL", f"http://127.0.0.1:{os.environ['LLAMA_PORT']}/v1")
    cfg = load_config()
    names = keys_for(cfg["llm"], providers if providers is not None else cfg.get("verify", {}).get("chain", []))
    missing = load_keys(list(dict.fromkeys(names + (extra or []))))
    if missing:
        log.info("%s: not set: %s (those providers are skipped)", wf_job, ", ".join(missing))
    return cfg


def run(job: str, args: list[str]) -> None:
    spec = JOBS[job]
    os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")
    load_env_file(REPO / "mac" / "brief.env")
    os.environ["WF_JOB"] = spec["wf_job"]
    if spec.get("background"):
        os.environ["WF_JOB_PRIORITY"] = "background"      # drafts and the judge leave Gemini for the brief
    if os.environ.get("LLAMA_PORT"):
        os.environ.setdefault("WF_LOCAL_BASE_URL", f"http://127.0.0.1:{os.environ['LLAMA_PORT']}/v1")
    cfg = load_config()
    missing = load_keys(keys_for(cfg["llm"], cfg.get("verify", {}).get("chain", [])))
    if job == "editorial" and "openai" in cfg["llm"]["providers"]:
        load_keys(["OPENAI_API_KEY"])   # optional: without it, Press drafts wait for the executive review
    if missing:
        log.info("run %s: not set: %s (those providers are skipped)", job, ", ".join(missing))
    sys.argv = [spec["module"], *(args or spec["args"])]
    if not spec["model"] or "local" in os.environ.get("WF_SKIP_PROVIDERS", ""):
        runpy.run_module(spec["module"], run_name="__main__", alter_sys=True)
        return
    with localmodel.lease(cfg["llm"]) as state:
        if state != "ready":
            log.info("run %s: local model %s; using the job's other providers", job, state)
            llm.skip_local()
        runpy.run_module(spec["module"], run_name="__main__", alter_sys=True)


def fence() -> tuple[bool, str]:
    """Right before the Mac publishes: (publish?, reason). Skips when GitHub already has a different analyst brief
    for today (e.g. the cloud wrote it while a slow Mac run was still working), so two briefs never mix."""
    import json  # noqa: PLC0415
    from datetime import datetime, timezone  # noqa: PLC0415
    from .main import brief_window, mode_of  # noqa: PLC0415
    day = datetime.now(timezone.utc).date().isoformat()
    path = f"data/briefs/{day}.json"
    git = ["git", "-C", str(REPO)]
    if subprocess.run([*git, "fetch", "-q", "origin", "main"], capture_output=True, check=False).returncode != 0:
        return True, "could not check GitHub; publishing (a conflict keeps the published copy)"
    r = subprocess.run([*git, "show", f"origin/main:{path}"], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        return True, "no brief on GitHub yet"
    theirs = mode_of(r.stdout, brief_window())
    if theirs != "analyst":
        return True, f"GitHub has a {theirs} brief; ours replaces it"
    try:
        ours = (REPO / path).read_text()
    except OSError:
        return False, "GitHub has today's brief and this run wrote none"
    gen = lambda t: (json.loads(t).get("meta") or {}).get("generated_at")  # noqa: E731
    try:
        if gen(ours) == gen(r.stdout):
            return True, "GitHub has this run's own brief"
    except ValueError:
        pass
    return False, "GitHub already has today's analyst brief (written while this run was working)"


def brief_runner(day: str | None = None) -> str | None:
    """Who wrote the day's brief: "github" (the cloud), "mac", or None when there is none yet."""
    day = day or datetime.now(timezone.utc).date().isoformat()
    path = f"data/briefs/{day}.json"
    # GitHub's copy first: after a fenced run the Mac's own checkout still holds its unpublished brief (4 Dec)
    shown = subprocess.run(["git", "-C", str(REPO), "show", f"origin/main:{path}"], capture_output=True, text=True,
                           check=False)
    try:
        raw = shown.stdout if shown.returncode == 0 else (REPO / path).read_text()
        meta = json.loads(raw).get("meta", {})
    except (OSError, ValueError):
        return None
    return (meta.get("perf") or {}).get("runner") or "mac"


def status(step: str, outcome: str) -> None:
    """One line per morning step in ~/.watchfloor/runs/<date>.jsonl: when, what and how it ended (plan 4.3a).
    The brief line also names its writer and model, so a slow or odd morning can be read back later."""
    from .llm import _state_dir  # noqa: PLC0415
    rec = {"t": datetime.now(timezone.utc).isoformat(timespec="seconds"), "step": step, "outcome": outcome}
    if step == "brief":
        try:
            meta = json.loads((REPO / "data" / "briefs" / f"{datetime.now(timezone.utc).date()}.json").read_text())["meta"]
            rec.update(writer=brief_runner(), mode=meta.get("mode"), model=meta.get("model"),
                       llm_s=(meta.get("perf") or {}).get("llm_s"))
        except (OSError, ValueError, KeyError):
            pass
    d = _state_dir() / "runs"
    d.mkdir(parents=True, exist_ok=True)
    with open(d / f"{datetime.now().date()}.jsonl", "a") as f:
        f.write(json.dumps(rec) + "\n")


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")   # stderr: stdout stays clean for the MCP server
    if len(sys.argv) >= 3 and sys.argv[1] == "model" and sys.argv[2] in ("up", "down"):
        os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")
        load_env_file(REPO / "mac" / "brief.env")
        if os.environ.get("LLAMA_PORT"):
            os.environ.setdefault("WF_LOCAL_BASE_URL", f"http://127.0.0.1:{os.environ['LLAMA_PORT']}/v1")
        llm_cfg = load_config()["llm"]
        if sys.argv[2] == "up":
            print(localmodel.up(llm_cfg))          # the one stdout line run_brief.sh reads
        else:
            localmodel.down()
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "fence":
        ok, why = fence()
        print("publish" if ok else "skip", "-", why)
        sys.exit(0 if ok else 3)
    if len(sys.argv) >= 4 and sys.argv[1] == "status":
        status(sys.argv[2], sys.argv[3])
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "cloud-covered":
        sys.exit(0 if brief_runner() == "github" else 1)
    if len(sys.argv) >= 2 and sys.argv[1] == "trace-report":
        from . import trace_report  # noqa: PLC0415
        load_env_file(REPO / "mac" / "brief.env")
        load_keys(TELEGRAM)
        trace_report.main()
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "doctor":
        from . import doctor  # noqa: PLC0415
        os.environ["PATH"] = "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")
        load_env_file(REPO / "mac" / "brief.env")
        sys.exit(doctor.main(sys.argv[2:]))
    if len(sys.argv) < 2 or sys.argv[1] not in JOBS:
        sys.exit(f"usage: python -m digest.run {{{'|'.join([*JOBS, 'doctor'])}}} [args...]")
    run(sys.argv[1], sys.argv[2:])


if __name__ == "__main__":
    main()
