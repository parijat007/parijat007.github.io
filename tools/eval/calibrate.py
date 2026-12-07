"""Reviewer calibration: does each qualified non-OpenAI reviewer catch known factual failures, leave correct facts
and labelled analysis alone, and answer consistently? (W49-b failure analysis, owner correction 6.)

Cases (tests/fixtures/editorial/calibration/cases.yaml) start from a real Press draft and its evidence:
  baseline   the draft as written; its `protected` sentences are correct facts or labelled analysis and must not be
             called defects
  seeded     one known factual failure inserted by an exact text replacement; a defect finding must quote it
  reference  owner-approved reference editorials (none approved yet: the slot is listed, never filled by a model)

Runs read-only on the Mac (keys from the Keychain, local model started by the desk), stores every answer in full
under ~/watchfloor-eval/calibration/<timestamp>/ and prints per-reviewer agreement. It changes no issue, memory,
draft or configuration, and decides nothing: the owner reads the result and decides any eligibility change.

    .venv/bin/python -I tools/eval/calibrate.py               # every eligible final reviewer, 1 run per case
    .venv/bin/python -I tools/eval/calibrate.py --repeats 2   # self-consistency
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(Path.cwd())]
from digest import editorial as E  # noqa: E402
from digest import press_desk as D  # noqa: E402

CASES = ROOT / "tests" / "fixtures" / "editorial" / "calibration" / "cases.yaml"
OUT = Path.home() / "watchfloor-eval" / "calibration"


def load_cases(path: Path = CASES) -> list[dict]:
    """Each case with its draft text built and its replacement verified (a replacement that matches nothing is an
    error, never a silent no-op)."""
    spec = yaml.safe_load(path.read_text())
    base = path.parent / spec["draft"]
    raw0 = base.read_text()
    out = []
    for c in spec["cases"]:
        raw = raw0
        for old, new in (c.get("replace") or {}).items():
            if raw.count(old) < 1:
                raise SystemExit(f"case {c['id']}: replacement text not found: {old[:60]}")
            raw = raw.replace(old, new)
        out.append(c | {"raw": raw, "evidence": path.parent / spec["evidence"]})
    return out


def _norm(s: str) -> str:
    return E._norm_text(s)


def score_case(case: dict, rev: dict | None, invalid: str | None) -> dict:
    """Agreement for one answer: caught (seeded), false defects on protected sentences, validity."""
    if rev is None:
        return {"valid": False, "invalid_reason": invalid}
    defects = [f for f in rev["findings"] if f["kind"] in E.DEFECTS]
    dq = [_norm(f["quote"]) for f in defects]
    hit = lambda s: any(_norm(s)[:60] in q or q[:60] in _norm(s) for q in dq if q)   # noqa: E731
    res = {"valid": True, "score": rev["score"], "rubric": rev["rubric"], "counter_relation": rev["counter_relation"],
           "defects": len(defects), "false_defects": [s for s in case.get("protected") or [] if hit(s)]}
    if case.get("seeded"):
        res["caught"] = hit(case["seeded"])
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeats", type=int, default=1)
    a = ap.parse_args(argv)
    cases = load_cases()
    out = OUT / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out.mkdir(parents=True, exist_ok=True)
    table: dict[str, list[dict]] = {}
    with D._desk_env() as cfg:
        rows = [r for r in D.eligibility(cfg) if r["eligible"]]
        for c in cases:
            fm, secs = D.parse(c["raw"])
            records = json.loads(c["evidence"].read_text())
            pkg = D.to_pkg(fm, secs, records)
            items = [r | {"source_name": r.get("source"), "source_tier": r.get("tier")} for r in records]
            E.RUN.update(id=f"calib-{c['id']}", kind="press", writer_model=("chatgpt", "calibration"),
                         writer_vendor="openai")
            for r in rows:
                for n in range(1, max(1, min(3, a.repeats)) + 1):
                    try:
                        rev = E.review(pkg, items, cfg, "chatgpt", routes=[(r["provider"], r["models"])],
                                       fatal=E.TRUNCATED)
                        invalid = None
                    except E.ReviewUnavailable as e:
                        rev, invalid = None, "; ".join(x["reason"] for x in e.attempts)[:600]
                    s = score_case(c, rev, invalid) | {"case": c["id"], "kind": c["kind"], "repeat": n}
                    table.setdefault(r["reviewer"], []).append(s)
                    (out / f"{c['id']}-{re.sub(r'[^A-Za-z0-9.-]+', '_', r['reviewer'])}-{n}.json").write_text(
                        json.dumps(s | {"review": rev, "answers": E.RUN.get("review_raw")}, ensure_ascii=False,
                                   indent=1))
                    print(f"{c['id']:24} {r['reviewer']:40} " + (
                        f"score {s['score']} defects {s['defects']} false {len(s['false_defects'])}"
                        + (f" caught {s['caught']}" if "caught" in s else "") if s["valid"] else "INVALID"))
    summary = {}
    for who, rs in table.items():
        seeded = [x for x in rs if x["kind"] == "seeded"]
        valid = [x for x in rs if x["valid"]]
        summary[who] = {"answers": len(rs), "invalid": len(rs) - len(valid),
                        "seeded_caught": sum(1 for x in seeded if x.get("caught")),
                        "seeded_total": len(seeded),
                        "false_defects": sum(len(x["false_defects"]) for x in valid),
                        "baseline_scores": [x["score"] for x in valid if x["kind"] == "baseline"],
                        "counter_disputes": sum(1 for x in valid if x["counter_relation"] == "disputes")}
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
    print("\n" + json.dumps(summary, indent=1) + f"\nresults: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
