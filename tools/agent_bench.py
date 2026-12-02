"""Score a model as a local coding and diagnosis assistant on real Watchfloor bugs (plan 6.2).

Each case in evals/agent_cases.json is a bug this repo actually had. The bug is put back into a scratch copy of
the repo (a git worktree, so your checkout is never touched), its test is run to show it fails, and the model gets
what a developer would: the failing test output and the code around the bug. It answers with one exact
replacement; the replacement is applied and the test runs again. Pass means the test passes.

    # any OpenAI-compatible server: start the model yourself, outside 05:15-07:30 ET
    llama-server -m ~/models/Inkling-2-Mini-UD-Q4_K_XL.gguf --port 8091 -c 16384 --jinja
    python tools/agent_bench.py --base-url http://127.0.0.1:8091/v1 --label inkling-2-mini
    python tools/agent_bench.py --base-url http://127.0.0.1:8080/v1 --label qwen3.6-35b --no-think
    python tools/agent_bench.py --list                     # show the cases, run nothing

Results go to ~/.watchfloor/bench/<label>-<time>.json (never committed). Nothing leaves the machine except
the calls to --base-url.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from digest.render import parse_json  # noqa: E402

CASES = ROOT / "evals" / "agent_cases.json"
WINDOW = 60          # lines of code shown on each side of the bug: fits a 16K context with the test output
SYSTEM = """You fix one bug in a Python and shell repository. You get a failing test's output, the test, and the
code around the bug. Reply with JSON only: {"old": "...", "new": "..."}. "old" must be text copied exactly from the
code shown (whitespace included) and must appear once; "new" replaces it. Change as little as possible."""


def sh(cmd: list[str], cwd: Path, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, check=False)


def run_test(wt: Path, test: str) -> tuple[bool, str]:
    # no bytecode cache: a one-character bug written in the same second as the fix would reuse the fixed .pyc
    r = subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "-x", test], cwd=wt,
                       capture_output=True, text=True, timeout=300, check=False,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    return r.returncode == 0, (r.stdout + r.stderr)[-3000:]


def test_source(wt: Path, test: str) -> str:
    path, name = test.split("::")
    lines = (wt / path).read_text().splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith(f"def {name}("))
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith(("def ", "@pytest"))), len(lines))
    return "\n".join(lines[max(0, start - 8):end])        # a parametrize decorator above it is part of the test


def window(text: str, snippet: str) -> str:
    lines = text.splitlines()
    at = text[:text.index(snippet)].count("\n")
    return "\n".join(lines[max(0, at - WINDOW):at + WINDOW])


def ask(base_url: str, model: str, user: str, no_think: bool, timeout: int,
        max_tokens: int) -> tuple[str, dict, float]:
    body = {"model": model, "temperature": 0.2, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]}
    if no_think:
        body["chat_template_kwargs"] = {"enable_thinking": False}
    t0 = time.monotonic()
    r = requests.post(base_url.rstrip("/") + "/chat/completions", json=body, timeout=timeout)
    r.raise_for_status()
    data = r.json()
    choice = data["choices"][0]
    text = choice["message"].get("content") or ""
    if not text.strip() and choice.get("finish_reason") == "length":
        # a thinking model can spend the whole budget reasoning (2 Dec: Inkling 2 Mini at 4,096)
        raise ValueError(f"ran out of tokens ({max_tokens}) before answering; try --max-tokens higher")
    return text, data.get("usage", {}), time.monotonic() - t0


def bench(a: argparse.Namespace) -> list[dict]:
    cases = json.loads(CASES.read_text())["cases"]
    if a.cases:
        cases = [c for c in cases if c["id"] in a.cases.split(",")]
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        wt = Path(tmp) / "wt"
        sh(["git", "worktree", "add", "--detach", str(wt), "HEAD"], ROOT)
        try:
            # every test must pass on today's code first, or a "failing" bug proves nothing
            # (2 Dec: the Mac's .venv had no pytest, so every test "failed")
            for t in sorted({c["test"] for c in cases}):
                ok, out = run_test(wt, t)
                if not ok:
                    hint = (" Install it: .venv/bin/pip install --require-hashes -r requirements-tools.lock"
                            if "No module named pytest" in out else "")
                    sys.exit(f"stopped: {t} fails on unchanged code, so the cases can't be scored.{hint}\n{out[-600:]}")
            for c in cases:
                f = wt / c["file"]
                orig = f.read_text()
                f.write_text(orig.replace(c["fixed"], c["buggy"], 1))
                failing, out = run_test(wt, c["test"])
                rec = {"id": c["id"], "title": c["title"], "pass": False}
                if failing:                                  # the bug must make its test fail, or the case is void
                    rec["error"] = "case is void: the test passes with the bug in"
                else:
                    user = (f"Failing test output:\n{out}\n\nThe test:\n{test_source(wt, c['test'])}\n\n"
                            f"Code around the bug, from {c['file']}:\n{window(f.read_text(), c['buggy'])}")
                    try:
                        text, usage, secs = ask(a.base_url, a.model, user, a.no_think, a.timeout, a.max_tokens)
                        rec.update(seconds=round(secs, 1), tokens_in=usage.get("prompt_tokens"),
                                   tokens_out=usage.get("completion_tokens"))
                        edit = parse_json(text)
                        cur = f.read_text()
                        if not isinstance(edit, dict) or cur.count(edit.get("old") or "\0") != 1:
                            rec["error"] = "answer was not one exact replacement"
                        else:
                            f.write_text(cur.replace(edit["old"], edit["new"], 1))
                            rec["pass"], out = run_test(wt, c["test"])
                            if not rec["pass"]:
                                rec["error"] = "test still fails: " + out[-300:]
                    except (requests.RequestException, ValueError, KeyError) as e:
                        rec["error"] = f"{type(e).__name__}: {str(e)[:200]}"
                f.write_text(orig)
                results.append(rec)
                print(f"{c['id']} {'PASS' if rec['pass'] else 'fail'} {rec.get('seconds', '-')}s  {c['title']}"
                      + (f"\n    {rec['error'][:160]}" if rec.get("error") else ""), flush=True)
        finally:
            sh(["git", "worktree", "remove", "--force", str(wt)], ROOT)
    return results


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", help="OpenAI-compatible endpoint, e.g. http://127.0.0.1:8091/v1")
    ap.add_argument("--model", default="local", help="model name the server expects (llama-server ignores it)")
    ap.add_argument("--label", default="model", help="name for the results file")
    ap.add_argument("--cases", help="comma-separated case ids, e.g. B1,B3")
    ap.add_argument("--no-think", action="store_true", help="turn thinking off (Qwen3 family)")
    ap.add_argument("--timeout", type=int, default=900, help="seconds per model call")
    ap.add_argument("--max-tokens", type=int, default=12000,
                    help="answer budget, thinking included (fits -c 16384 with a ~3K prompt)")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if a.list:
        for c in json.loads(CASES.read_text())["cases"]:
            print(f"{c['id']}  {c['title']}  ({c['file']})")
        return
    if not a.base_url:
        ap.error("--base-url is required")
    results = bench(a)
    passed = sum(r["pass"] for r in results)
    secs = [r["seconds"] for r in results if "seconds" in r]
    print(f"\n{a.label}: {passed}/{len(results)} fixed; median {sorted(secs)[len(secs) // 2] if secs else '-'} s per answer")
    out = Path(os.environ.get("WF_STATE_DIR", "~/.watchfloor")).expanduser() / "bench"
    out.mkdir(parents=True, exist_ok=True)
    f = out / f"{a.label}-{datetime.now(timezone.utc):%Y%m%dT%H%M}.json"
    f.write_text(json.dumps({"label": a.label, "base_url": a.base_url, "passed": passed, "cases": results}, indent=1))
    print(f"saved {f}")


if __name__ == "__main__":
    main()
