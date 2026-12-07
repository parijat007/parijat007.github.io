"""Budget preflight and metering for the read-only reviewer evaluations (review_bench.py, calibrate.py).

preflight(): before any call, the planned calls per provider are checked against the same limits production uses
(llm.daily_cap from this machine's usage log, the OpenAI monthly budget and per-run cap) and against a reserve kept
for scheduled jobs (by default 2 Gemini calls: the 05:45 brief falls in the same UTC quota day). Calls beyond what
is allowed are trimmed and reported, never sent. A cloud provider with no cap in config (Cloudflare) gets at most
EVAL_MAX calls a run.

Meter: records latency and the token counts the private trace already captures for every model call, and prices
paid calls with config price_per_mtok. Text never reaches the meter.
"""
from __future__ import annotations

import statistics
import time

from digest import editorial as E
from digest import llm
from digest import registry as R

RESERVE = {"gemini": 2}
EVAL_MAX = 6          # a cloud provider with no cap in config (Cloudflare) gets at most this many calls a run


def allowance(name: str, pc: dict, reserve: dict[str, int], cfg_llm: dict | None = None) -> tuple[int | None, str]:
    """Calls this run may send to a provider (None = no limit) and why."""
    if pc.get("monthly_budget_usd") is not None:
        left = pc["monthly_budget_usd"] - llm.spent_this_month(name, pc)
        sp = (cfg_llm or {}).get("spend") or {}
        if sp.get("monthly_usd") is not None and hasattr(llm, "spent_total"):      # aggregate cap (#124)
            left = min(left, sp["monthly_usd"] - llm.spent_total(cfg_llm))
        per = pc.get("per_run_usd") or left
        n = max(0, int(left // per)) if per else 0
        return n, f"${llm.spent_this_month(name, pc):.2f} of ${pc['monthly_budget_usd']:.2f} spent; at most " \
                  f"${per:.2f} a call"
    if pc.get("daily_cap"):
        used = llm.used_today(name, pc)[0]
        n = max(0, pc["daily_cap"] - used - reserve.get(name, 0))
        return n, f"{used} of {pc['daily_cap']} daily calls used; {reserve.get(name, 0)} kept for scheduled jobs"
    if name == "local":
        return None, "local model: no API cost"
    return EVAL_MAX, f"no cap in config; evaluation limit {EVAL_MAX} a run"


def preflight(plan: dict[str, int], cfg: dict, reserve: dict[str, int] | None = None,
              workflow: str = "eval") -> dict[str, dict]:
    """{provider: {planned, allowed, note}}; allowed <= planned. Sets WF_WORKFLOW so the aggregate spending
    limits (llm.spend, #124) count this run as one workflow."""
    import os  # noqa: PLC0415
    os.environ["WF_WORKFLOW"] = workflow
    reserve = RESERVE if reserve is None else reserve
    out = {}
    for name, n in plan.items():
        pc = cfg["llm"]["providers"].get(name) or {}
        cap, note = allowance(name, pc, reserve, cfg["llm"])
        out[name] = {"planned": n, "allowed": n if cap is None else min(n, cap), "note": note}
    return out


def print_preflight(pf: dict[str, dict]) -> None:
    print("Budget preflight (calls this run):")
    for name, r in pf.items():
        trim = "" if r["allowed"] == r["planned"] else f"  -> {r['planned'] - r['allowed']} trimmed, not sent"
        print(f"  {name:12} planned {r['planned']:3}  allowed {r['allowed']:3}  ({r['note']}){trim}")


class Meter:
    """Latency, tokens and cost per reviewer label, from the trace rows E._call writes (no text)."""

    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.rows: list[dict] = []
        self._trace, self._call = R.trace, E._call
        self._last: dict = {}

    def __enter__(self):
        def trace(row):
            self._last = dict(row)
            self._trace(row)

        def call(*a, **k):
            t0 = time.time()
            try:
                return self._call(*a, **k)
            finally:
                self.rows.append({k2: self._last.get(k2) for k2 in ("provider", "model", "outcome", "tokens_in",
                                                                     "tokens_out", "role")}
                                 | {"seconds": round(time.time() - t0, 2)})
        R.trace, E._call = trace, call
        return self

    def __exit__(self, *exc):
        R.trace, E._call = self._trace, self._call
        return False

    def mark(self) -> int:
        return len(self.rows)

    def since(self, i: int) -> list[dict]:
        return self.rows[i:]

    def cost(self, row: dict) -> float:
        pc = self.cfg["llm"]["providers"].get(row.get("provider") or "") or {}
        price = pc.get("price_per_mtok") or {}
        return ((row.get("tokens_in") or 0) * price.get("in", 0) + (row.get("tokens_out") or 0) * price.get("out", 0)) \
            / 1_000_000


def summarise(rows: list[dict], meter: Meter) -> dict:
    secs = [r["seconds"] for r in rows]
    return {"calls": len(rows), "ok": sum(1 for r in rows if r.get("outcome") == "ok"),
            "latency_s_mean": round(statistics.mean(secs), 1) if secs else None,
            "latency_s_median": round(statistics.median(secs), 1) if secs else None,
            "tokens_in": sum(r.get("tokens_in") or 0 for r in rows),
            "tokens_out": sum(r.get("tokens_out") or 0 for r in rows),
            "cost_usd": round(sum(meter.cost(r) for r in rows), 4)}
