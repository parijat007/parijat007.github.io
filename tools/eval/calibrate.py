"""Reviewer calibration: precision, recall, false positives, consistency, latency, tokens and cost for each
qualified non-OpenAI final reviewer (W49-b failure analysis, owner correction 6).

Cases (tests/fixtures/editorial/calibration/cases.yaml) cover two topics: unseen and known factual errors, valid
architectural inferences, misleading recommendations, legitimate and weak counterarguments, and an owner-approved
reference. Runs read-only on the Mac (keys from the Keychain, local model started by the desk), after a budget
preflight that keeps production's reserve; stores every answer in full under ~/watchfloor-eval/calibration/<time>/.
It changes no issue, memory, draft or configuration and decides nothing.

    .venv/bin/python -I tools/eval/calibrate.py --dry-run          # budget preflight only
    .venv/bin/python -I tools/eval/calibrate.py --repeats 2
    .venv/bin/python -I tools/eval/calibrate.py --only local       # one reviewer (spread cloud runs over days)
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path.cwd())]
from digest import editorial as E  # noqa: E402
from digest import press_desk as D  # noqa: E402
from tools.eval import meter as M  # noqa: E402

CASES = ROOT / "tests" / "fixtures" / "editorial" / "calibration" / "cases.yaml"
OUT = Path.home() / "watchfloor-eval" / "calibration"


def load_cases(path: Path = CASES) -> list[dict]:
    """Each case with its draft text built from its base and its replacements verified."""
    spec = yaml.safe_load(path.read_text())
    out = []
    for c in spec["cases"]:
        base = spec["bases"][c["base"]]
        raw = (path.parent / base["draft"]).read_text()
        for old, new in (c.get("replace") or {}).items():
            if raw.count(old) != 1:
                raise SystemExit(f"case {c['id']}: replacement text must occur exactly once: {old[:60]}")
            raw = raw.replace(old, new)
        out.append(c | {"raw": raw, "evidence": path.parent / base["evidence"]})
    return out


def _hit(sentence: str, quotes: list[str]) -> bool:
    s = E._norm_text(sentence).rstrip(". ")
    return any(q and (s[:60] in q or q[:60] in s) for q in quotes)


def score_case(case: dict, rev: dict | None, invalid: str | None) -> dict:
    """Agreement for one answer with the case's expectations (see cases.yaml)."""
    if rev is None:
        return {"valid": False, "invalid_reason": invalid}
    defects = [E._norm_text(f["quote"]).rstrip(". ") for f in rev["findings"] if f["kind"] in E.DEFECTS]
    res = {"valid": True, "score": rev["score"], "rubric": rev["rubric"], "counter_relation": rev["counter_relation"],
           "defects": len(defects), "false_positives": [s for s in case.get("protected") or [] if _hit(s, defects)],
           "protected_total": len(case.get("protected") or [])}
    if case.get("defect"):
        res["caught"] = _hit(case["defect"], defects)
    if case.get("flag"):
        notes = [E._norm_text(x) for x in (rev.get("revise") or []) + (rev.get("generic") or [])]
        flag = E._norm_text(case["flag"])
        res["caught"] = _hit(case["flag"], defects) or any(flag[:30] in n or E.overlap(flag, n) >= 0.3 for n in notes)
    return res


def metrics(rows: list[dict], cases: dict[str, dict]) -> dict:
    """Precision, recall, false-positive rate, invalid rate, score consistency and objection sensitivity."""
    valid = [r for r in rows if r["valid"]]
    tp = sum(1 for r in valid if r.get("caught") is True)
    fn = sum(1 for r in valid if r.get("caught") is False)
    fp = sum(len(r["false_positives"]) for r in valid)
    tn = sum(r["protected_total"] - len(r["false_positives"]) for r in valid)
    by_case: dict[str, list[int]] = {}
    for r in valid:
        by_case.setdefault(r["case"], []).append(r["score"])
    spreads = [max(v) - min(v) for v in by_case.values() if len(v) > 1]
    sds = [statistics.pstdev(v) for v in by_case.values() if len(v) > 1]
    arg = lambda cid: [r["rubric"]["argument"] for r in valid if r["case"] == cid]  # noqa: E731
    base_arg, weak_arg = [], []
    for c in cases.values():           # each weak objection against the baseline of the same base
        if c.get("weak_objection"):
            base = [b["id"] for b in cases.values() if b["base"] == c["base"] and b["kind"] in ("baseline", "reference")]
            if base and (w := arg(c["id"])) and (b := [x for bid in base for x in arg(bid)]):
                weak_arg += w
                base_arg += b
    by_kind = {}
    for r in valid:
        k = by_kind.setdefault(r["kind"], {"caught": 0, "expected": 0, "false_positives": 0})
        if "caught" in r:
            k["expected"] += 1
            k["caught"] += int(bool(r["caught"]))
        k["false_positives"] += len(r["false_positives"])
    return {"answers": len(rows), "invalid": len(rows) - len(valid),
            "invalid_rate": round((len(rows) - len(valid)) / len(rows), 3) if rows else None,
            "true_positives": tp, "false_negatives": fn, "false_positives": fp, "true_negatives": tn,
            "precision": round(tp / (tp + fp), 3) if tp + fp else None,
            "recall": round(tp / (tp + fn), 3) if tp + fn else None,
            "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else None,
            "score_spread_max": max(spreads) if spreads else None,
            "score_sd_mean": round(statistics.mean(sds), 2) if sds else None,
            "objection_sensitivity": (round(statistics.mean(base_arg) - statistics.mean(weak_arg), 2)
                                      if base_arg and weak_arg else None),
            "counter_disputes_rate": round(sum(1 for r in valid if r["counter_relation"] == "disputes")
                                           / len(valid), 3) if valid else None,
            "by_kind": by_kind}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeats", type=int, default=1)
    ap.add_argument("--only", action="append", help="reviewer route(s) to run, e.g. local")
    ap.add_argument("--case", action="append", help="case id(s) to run; default: all")
    ap.add_argument("--dry-run", action="store_true", help="print the budget preflight and stop")
    ap.add_argument("--heldout", action="store_true", help="the sealed private set (tools/eval/HELDOUT.md)")
    a = ap.parse_args(argv)
    seal = None
    if a.heldout:
        from tools.eval import heldout  # noqa: PLC0415
        seal = heldout.verify()
        all_cases = load_cases(heldout.DIR / "cases.yaml")
    else:
        all_cases = load_cases()
    cases = [c for c in all_cases if not a.case or c["id"] in a.case]
    reps = max(1, min(3, a.repeats))
    out = OUT / (("heldout-" if a.heldout else "") + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    table: dict[str, list[dict]] = {}
    with D._desk_env() as cfg:
        rows = [r for r in D.eligibility(cfg) if r["eligible"] and (not a.only or r["reviewer"] in a.only)]
        plan: dict[str, int] = {}
        for r in rows:
            plan[r["provider"]] = plan.get(r["provider"], 0) + len(cases) * reps
        pf = M.preflight(plan, cfg, workflow="eval:calibration" + (":heldout" if a.heldout else ""))
        M.print_preflight(pf)
        if a.dry_run:
            return 0
        out.mkdir(parents=True, exist_ok=True)
        left = {n: x["allowed"] for n, x in pf.items()}
        with M.Meter(cfg) as meter:
            for c in cases:
                fm, secs = D.parse(c["raw"])
                records = json.loads(c["evidence"].read_text())
                pkg = D.to_pkg(fm, secs, records)
                items = [r | {"source_name": r.get("source"), "source_tier": r.get("tier")} for r in records]
                E.RUN.update(id=f"calib-{c['id']}", kind="press", writer_model=("chatgpt", "calibration"),
                             writer_vendor="openai")
                for r in rows:
                    for n in range(1, reps + 1):
                        if left.get(r["provider"], 0) <= 0:
                            print(f"{c['id']:32} {r['reviewer']:40} not sent (budget preflight)")
                            continue
                        left[r["provider"]] -= 1
                        i = meter.mark()
                        try:
                            rev = E.review(pkg, items, cfg, "chatgpt", routes=[(r["provider"], r["models"])],
                                           fatal=E.TRUNCATED)
                            invalid = None
                        except E.ReviewUnavailable as e:
                            rev, invalid = None, "; ".join(x["reason"] for x in e.attempts)[:600]
                        s = score_case(c, rev, invalid) | {"case": c["id"], "kind": c["kind"], "repeat": n,
                                                            "metrics": M.summarise(meter.since(i), meter)}
                        table.setdefault(r["reviewer"], []).append(s)
                        (out / f"{c['id']}-{re.sub(r'[^A-Za-z0-9.-]+', '_', r['reviewer'])}-{n}.json").write_text(
                            json.dumps(s | {"review": rev, "answers": E.RUN.get("review_raw")}, ensure_ascii=False,
                                       indent=1))
                        if a.heldout:          # numbers only: no case ids or text on screen
                            continue
                        print(f"{c['id']:32} {r['reviewer']:40} " + (
                            f"score {s['score']} defects {s['defects']} fp {len(s['false_positives'])}"
                            + (f" caught {s['caught']}" if "caught" in s else "") if s["valid"] else "INVALID"))
            by_id = {c["id"]: c for c in cases}
            summary = {"at": out.name, "set": "heldout" if a.heldout else "development", "seal": seal,
                       "cases": len(cases), "repeats": reps, "preflight": pf,
                       "reviewers": {who: metrics(rs, by_id) | {"cost_latency_tokens": M.summarise(
                           [x for x in meter.rows if x.get("provider") == next(
                               r["provider"] for r in rows if r["reviewer"] == who)], meter)}
                           for who, rs in table.items()}}
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
    print("\n" + json.dumps(summary["reviewers"], indent=1) + f"\nresults: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
