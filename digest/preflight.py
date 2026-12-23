"""Preflight: everything that can be checked before a model is called is checked first (7 Dec standard).

Order, for every job that calls a model: inputs (required files exist, their format and fingerprints match,
configuration is present) -> providers (configured, credentials loaded, the local model up, quota left after
counting every attempt including fallbacks, the per-provider budget, the aggregate monthly and per-workflow
spending caps) -> only then the call. A failed preflight names every problem at once and calls nothing.

Completed answers are kept (digest/responses.py), so a failure after a good answer never repeats the call; a
re-run with unchanged inputs resumes from the stored answer. Quality gates, approvals and spending limits are
untouched: preflight only refuses earlier, never allows more.

    python -m digest.preflight                # provider status: attempts left today, budgets
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path

from . import llm


class Preflight:
    def __init__(self, what: str):
        self.what, self.problems = what, []

    def file(self, path: str | Path, label: str, sha256: str | None = None, starts: str | None = None) -> str | None:
        """The file exists, and when given: its SHA-256 matches, it starts with `starts`. Returns its text."""
        p = Path(path).expanduser()
        if not p.is_file():
            self.problems.append(f"{label}: no file at {p}")
            return None
        data = p.read_bytes()
        if sha256 and hashlib.sha256(data).hexdigest() != sha256:
            self.problems.append(f"{label}: fingerprint does not match ({p.name} changed)")
        text = data.decode(errors="replace")
        if starts and not text.lstrip().startswith(starts):
            self.problems.append(f"{label}: must start with {starts!r}")
        return text

    def fields(self, text: str | None, label: str, names: list[str]) -> None:
        for n in names:
            if text is not None and not re.search(rf"(?im)^\s*{re.escape(n)}\s*:\s*\S", text):
                self.problems.append(f"{label}: missing a '{n}:' line")

    def config(self, cfg: dict, dotted: list[str]) -> None:
        for d in dotted:
            node = cfg
            for part in d.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if node in (None, "", []):
                self.problems.append(f"configuration: {d} is not set")

    def provider(self, cfg: dict, name: str, attempts: int = 1, workflow: str | None = None) -> None:
        """The provider can take `attempts` more requests now, within quota and every spending cap."""
        lc = cfg["llm"]
        pc = lc["providers"].get(name)
        if not pc:
            self.problems.append(f"{name}: not configured")
            return
        need = list(pc.get("api_key_env") or []) + re.findall(r"\{([A-Z0-9_]+)\}", pc.get("base_url", ""))
        if not all(os.environ.get(n) for n in need):
            self.problems.append(f"{name}: credentials not loaded")
        if name == "local" and not llm.local_up(lc):
            self.problems.append("local: the model is not running")
        if pc.get("daily_cap"):
            used = llm.used_today(name, pc)[0]
            if used + attempts > pc["daily_cap"]:
                self.problems.append(f"{name}: {used} of {pc['daily_cap']} attempts used today; {attempts} needed")
        elif (cap := llm.over_cap(name, pc)):
            self.problems.append(f"{name}: daily cap: {cap}")
        if (spent := llm.over_budget(name, pc)):
            self.problems.append(f"{name}: monthly budget reached ({spent})")
        if workflow:
            os.environ["WF_WORKFLOW"] = workflow
        if (agg := llm.over_aggregate(name, lc)):
            self.problems.append(f"{name}: spending limit reached ({agg})")

    def check(self) -> None:
        if self.problems:
            raise SystemExit(f"PREFLIGHT FAILED ({self.what}); nothing was fetched or called:\n- "
                             + "\n- ".join(self.problems))


def status(cfg: dict) -> str:
    out = []
    for name, pc in cfg["llm"]["providers"].items():
        used, tokens = llm.used_today(name, pc)
        cap = f"{used}/{pc['daily_cap']} attempts" if pc.get("daily_cap") else f"{used} attempts"
        tok = f", {tokens:,}/{pc['daily_token_cap']:,} tokens" if pc.get("daily_token_cap") else ""
        money = (f", ${llm.spent_this_month(name, pc):.2f}/${pc['monthly_budget_usd']:.2f} this month"
                 if pc.get("monthly_budget_usd") is not None else "")
        out.append(f"{name:12} {cap}{tok}{money}")
    return "\n".join(out)


if __name__ == "__main__":
    from .config import load_config
    print(status(load_config()))
