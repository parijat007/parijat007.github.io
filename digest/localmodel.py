"""The one way Watchfloor starts, shares and stops the Mac's local model (llama-server).

    python -m digest.run model up     # prints ready | busy | unavailable; leaves the model running
    python -m digest.run model down   # stops it, only if Watchfloor started it

- A model already serving the expected file is used and never stopped by a job that did not start it.
- Another model on the port, or another llama-server anywhere (e.g. a SEC545 batch), means "busy": the job skips
  the local model. Watchfloor never stops a process it did not start (it checks the recorded PID is llama-server).
- Jobs hold a shared lock while they use the model; stopping takes the exclusive lock, so a stop waits for jobs in
  flight (up to WAIT_S) and two jobs cannot start two copies.
- A failed start logs the end of the model's own log, so the reason is in the job log.
"""
from __future__ import annotations

import fcntl
import logging
import os
import shutil
import signal
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import requests

log = logging.getLogger("digest.localmodel")
WAIT_S = 600            # how long a stop waits for jobs still using the model
START_S = 180           # how long a start waits for the model to answer
LLAMA_LOG = Path("~/Library/Logs/watchfloor-llama.log").expanduser()


def _state_dir() -> Path:
    d = Path(os.environ.get("WF_STATE_DIR", "~/.watchfloor")).expanduser()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _base(cfg: dict) -> str:
    pc = cfg.get("providers", {}).get("local", {})
    return os.environ.get("WF_LOCAL_BASE_URL", pc.get("base_url", "http://127.0.0.1:8080/v1")).rstrip("/")


def _healthy(cfg: dict) -> bool:
    try:
        return requests.get(_base(cfg).removesuffix("/v1") + "/health", timeout=3).status_code == 200
    except requests.RequestException:
        return False


def _ours(cfg: dict) -> bool:
    """The served model is the file in MODEL_PATH (llama-server reports the file name in /v1/models)."""
    stem = Path(os.path.expanduser(os.environ.get("MODEL_PATH", ""))).stem.lower()
    if not stem:
        return True
    try:
        ids = [m.get("id", "") for m in requests.get(_base(cfg) + "/models", timeout=5).json().get("data", [])]
    except (requests.RequestException, ValueError, AttributeError):
        return False
    return any(stem in i.lower() for i in ids)


def _other_server_running() -> bool:
    return bool(shutil.which("pgrep")) and subprocess.run(["pgrep", "-x", "llama-server"],
                                                          capture_output=True, check=False).returncode == 0


def _log_tail(n: int = 8) -> str:
    try:
        return "\n".join(LLAMA_LOG.read_text(errors="replace").splitlines()[-n:])
    except OSError:
        return "(no model log)"


@contextmanager
def _lock(kind: int, wait_s: float = WAIT_S):
    f = open(_state_dir() / "model.lock", "a+")  # noqa: SIM115
    deadline = time.monotonic() + wait_s
    while True:
        try:
            fcntl.flock(f, kind | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() > deadline:
                f.close()
                raise TimeoutError("the local model is still in use") from None
            time.sleep(2)
    try:
        yield
    finally:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()


def up(cfg: dict) -> str:
    """ready | busy | unavailable. Starts the model (detached) when nothing is serving and records its PID."""
    if os.environ.get("WF_LOCAL_ONDEMAND", "1") == "0":
        return "ready" if _healthy(cfg) and _ours(cfg) else "unavailable"
    if _healthy(cfg):                                   # already serving: no lock needed to use it
        return "ready" if _ours(cfg) else "busy"
    try:
        return _start(cfg)
    except TimeoutError:                                # another job holds the model: treat as busy
        return "busy"


def _start(cfg: dict) -> str:
    with _lock(fcntl.LOCK_EX, wait_s=60):
        if _healthy(cfg):                               # another job started it while we waited
            return "ready" if _ours(cfg) else "busy"
        if _other_server_running():
            log.info("local model: another llama-server is running; leaving the memory to it")
            return "busy"
        server, model = os.environ.get("LLAMA_SERVER", ""), os.path.expanduser(os.environ.get("MODEL_PATH", ""))
        if not (server and model and os.path.exists(server) and os.path.exists(model)):
            log.warning("local model: LLAMA_SERVER or MODEL_PATH missing (see mac/brief.env)")
            return "unavailable"
        port, ctx = os.environ.get("LLAMA_PORT", "8080"), os.environ.get("LLAMA_CTX", "32768")
        LLAMA_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(LLAMA_LOG, "ab") as logf:
            proc = subprocess.Popen([server, "-m", model, "--port", port, "-c", ctx, "-ngl", "99", "-fa", "on",
                                     "-ctk", "q8_0", "-ctv", "q8_0", "--jinja", "--host", "127.0.0.1"],
                                    stdout=logf, stderr=logf, start_new_session=True)
        deadline = time.monotonic() + START_S
        while time.monotonic() < deadline and proc.poll() is None and not _healthy(cfg):
            time.sleep(2)
        if proc.poll() is None and _healthy(cfg) and _ours(cfg):
            (_state_dir() / "model.pid").write_text(str(proc.pid))
            log.info("local model: started (pid %d)", proc.pid)
            return "ready"
        why = "exited" if proc.poll() is not None else "did not answer in time"
        log.warning("local model: start failed (%s); end of the model log:\n%s", why, _log_tail())
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(10)
            except subprocess.TimeoutExpired:
                proc.kill()                             # a model that will not stop still holds the memory
        return "unavailable"


def down() -> bool:
    """Stop the model only if Watchfloor started it, after jobs still using it finish. Returns True if stopped."""
    pid_file = _state_dir() / "model.pid"
    try:
        with _lock(fcntl.LOCK_EX):
            try:
                pid = int(pid_file.read_text().strip())
            except (OSError, ValueError):
                return False
            pid_file.unlink(missing_ok=True)
            comm = subprocess.run(["ps", "-p", str(pid), "-o", "comm="], capture_output=True, text=True,
                                  check=False).stdout.strip()
            if not comm.endswith("llama-server"):
                log.info("local model: recorded pid %d is not llama-server any more; nothing stopped", pid)
                return False
            os.kill(pid, signal.SIGTERM)
            for _ in range(30):
                if subprocess.run(["ps", "-p", str(pid)], capture_output=True, check=False).returncode != 0:
                    break
                time.sleep(1)
            log.info("local model: stopped (pid %d)", pid)
            return True
    except TimeoutError:
        log.warning("local model: still in use after %d s; left running", WAIT_S)
        return False


@contextmanager
def lease(cfg: dict):
    """Use the local model for one job: yields ready | busy | unavailable. Starts it if needed and stops it
    afterwards only if this lease started it. Holds a shared lock while the job runs."""
    was_running = _healthy(cfg)
    state = up(cfg)
    started_here = state == "ready" and not was_running
    try:
        if state == "ready":
            with _lock(fcntl.LOCK_SH):
                yield state
        else:
            yield state
    finally:
        if started_here:
            down()
