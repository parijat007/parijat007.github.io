"""Read-only reviewer benchmark for a stored Press issue (W49-b failure analysis, 7 Dec 2026).

Runs the SAME stored draft, evidence and rubric through each qualified non-OpenAI final reviewer separately, and
optionally GPT-5.5 as a supplementary assessment inside the existing budget. Every answer is kept in full (raw text
and parsed), with category scores, the gates the desk would apply, the counterargument overlap, and a deterministic
classification of each "unsupported or overstated" finding.

It never imports, retries, re-exports or decides anything: state.json, the correction files, memory, the drafts store
and Telegram are not touched. Results go to ~/watchfloor-eval/review-bench/<issue>/.

    .venv/bin/python -I tools/eval/review_bench.py 2026-W49-b                  # all stored versions, all reviewers
    .venv/bin/python -I tools/eval/review_bench.py 2026-W49-b --version 2 --repeats 2
    .venv/bin/python -I tools/eval/review_bench.py 2026-W49-b --gpt55          # + one GPT-5.5 call per version
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2]), str(Path.cwd())]   # repo, or run from ~/watchfloor
from digest import editorial as E  # noqa: E402
from digest import press_desk as D  # noqa: E402
from tools.eval import meter as M  # noqa: E402

OUT = Path.home() / "watchfloor-eval" / "review-bench"

# ---- deterministic classification of reviewer "evidence issues" (proposal under test, not yet a gate) ----------
SUPPORTIVE = re.compile(r"no issues? found|accurately reflects|correctly reflects|is accurate|is supported|"
                        r"is appropriate|which is (good practice|appropriate)|clearly labell?ed|confirms (this|these)",
                        re.I)
DISPUTE = re.compile(r"\bhowever\b|\bbut\b|does not (support|establish|state|quantify|prove)|overstat|"
                     r"not supported|unsupported|stronger than|generaliz|exaggerat|no evidence", re.I)
LABELS = re.compile(r"\b(propos\w*|recommend\w*|consider|suppose|hypothetical\w*|start with|should|"
                    r"architectural inference|design (question|principle|requirement)|treat \w+|test whether|"
                    r"give \w+ priority|prioriti[sz]e|enforce|map|restrict|upgrade)\b", re.I)
FACTUAL = re.compile(r"CVE-\d{4}-\d+|\b\d+(\.\d+)+\b|\b\d+%|\b(19|20)\d\d\b|\b(reports?|observ\w*|identif\w*|"
                     r"disclos\w*|states?|according to)\b", re.I)


def _norm(s: str) -> str:
    return " ".join(re.sub(r"[^\w\s.-]", " ", s.lower()).split())


def classify(issue: dict, draft: str, claims: list[str]) -> dict:
    """One reviewer finding -> category and reason. Categories:
    not_in_draft     the quoted words are not in the draft (reviewer error)
    contradictory    the reviewer's own reason says the statement is supported or appropriately labelled
    labeled_analysis the statement is the author's labelled analysis or recommendation and asserts no source fact
    factual          a claim about a source that the reviewer disputes: the only kind that should gate"""
    q, why = str(issue.get("quote", "")), str(issue.get("why", ""))
    nq = _norm(q).rstrip(". ")
    probe = nq[:120]
    if probe and probe not in _norm(draft):
        return {"category": "not_in_draft", "reason": "quote not found in the draft"}
    if SUPPORTIVE.search(why) and not DISPUTE.search(why):
        return {"category": "contradictory", "reason": "the reason says the statement is supported or labelled"}
    in_claims = any(probe and probe[:80] in _norm(c) for c in claims)
    if not in_claims and LABELS.search(q) and not FACTUAL.search(q):
        return {"category": "labeled_analysis", "reason": "recommendation or analysis; asserts no source fact"}
    return {"category": "factual", "reason": "claim about a source, disputed by the reviewer"}


# ---- runs -------------------------------------------------------------------------------------------------------
def _load(issue: str, v: int):
    d = D.issue_dir(issue)
    st = json.loads((d / "state.json").read_text())
    raw = (d / f"draft-v{v}.md").read_text(errors="replace")
    rec = next((i for i in st["imports"] if i["version"] == v), None)
    if not rec or hashlib.sha256(raw.encode()).hexdigest() != rec["payload_sha256"]:
        raise SystemExit(f"draft-v{v}.md does not match its stored import record: not benchmarked")
    fm, secs = D.parse(raw)
    records = json.loads((d / "evidence.json").read_text())
    pkg = D.to_pkg(fm, secs, records)
    items = [r | {"source_name": r.get("source"), "source_tier": r.get("tier")} for r in records]
    return st, rec, raw, fm, secs, pkg, items


def _one(route: tuple[str, list[str] | None], label: str, pkg: dict, items: list[dict], cfg: dict,
         raw_draft: str) -> dict:
    captured: list[str] = []
    real = E._call

    def spy(*a, **k):
        out = real(*a, **k)
        captured.append(out)
        return out
    E._call = spy
    t0 = time.time()
    try:
        rev = E.review(pkg, items, cfg, "chatgpt", routes=[route], fatal=E.TRUNCATED)
        err = None
    except E.ReviewUnavailable as e:
        rev, err = None, e.attempts
    finally:
        E._call = real
    res = {"reviewer": label, "seconds": round(time.time() - t0, 1), "raw_answer": captured[-1] if captured else None,
           "attempts": E.RUN.get("review_attempts") if rev else err}
    if not rev:
        return res
    full = E.parse_json(captured[-1]) if captured else {}
    claims = [e["claim"] for e in pkg.get("evidence") or []]
    issues = [i for i in (full.get("evidence_issues") or []) if isinstance(i, dict)]
    if rev.get("contract") == "v2":            # contract v2: the defect kinds are what would gate
        issues = [f for f in full.get("findings") or [] if isinstance(f, dict)
                  and f.get("kind") in getattr(E, "DEFECTS", ())]
    cls = [i | classify(i, raw_draft, claims) for i in issues]
    reader = E._reader_text(pkg)
    res |= {"score": rev["score"], "rubric": rev["rubric"], "thesis": rev["thesis"],
            "counterargument": full.get("counterargument"), "counter_disputes_thesis": rev["counter_disputes_thesis"],
            "counter_overlap_with_draft": round(E.overlap(rev["counterargument"], reader), 3),
            "counter_overlap_with_objection": round(E.overlap(rev["counterargument"], pkg["counterargument"]), 3),
            "gates_as_desk": E.gates(pkg, rev), "evidence_issues": cls,
            "by_category": {c: sum(1 for x in cls if x["category"] == c)
                            for c in ("factual", "labeled_analysis", "contradictory", "not_in_draft")},
            "generic": full.get("generic"), "revise": full.get("revise"), "org_safety": full.get("org_safety"),
            "pass_as_desk": rev["score"] >= E.EXEC_PASS and not E.gates(pkg, rev)}
    return res


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("issue")
    ap.add_argument("--version", type=int, action="append", help="stored version(s); default: all")
    ap.add_argument("--repeats", type=int, default=1, help="runs per reviewer (self-consistency), 1-3")
    ap.add_argument("--gpt55", action="store_true", help="also one GPT-5.5 supplementary call per version (budgeted)")
    ap.add_argument("--dry-run", action="store_true", help="print the budget preflight and stop")
    ap.add_argument("--only", action="append", help="reviewer route(s) to run, e.g. local")
    ap.add_argument("--contract", choices=("v1", "v2"), default="v1",
                    help="reviewer contract (v1: production default; v2 needs #121's code)")
    a = ap.parse_args(argv)
    st0 = json.loads((D.issue_dir(a.issue) / "state.json").read_text())
    versions = a.version or [i["version"] for i in st0["imports"] if i["decision"] in ("pass", "fail", "held")]
    out = OUT / a.issue / a.contract
    out.mkdir(parents=True, exist_ok=True)
    before = (D.issue_dir(a.issue) / "state.json").read_bytes()
    summary = {"issue": a.issue, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "runs": []}
    with D._desk_env() as cfg:
        cfg = cfg | {"editorial": (cfg.get("editorial") or {}) | {"reviewer_contract": a.contract}}
        rows = [r for r in D.eligibility(cfg) if not a.only or r["reviewer"] in a.only]
        reps = max(1, min(3, a.repeats))
        plan: dict[str, int] = {}
        for r in rows:
            if r["eligible"]:
                plan[r["provider"]] = plan.get(r["provider"], 0) + len(versions) * reps
        if a.gpt55:
            plan["openai"] = len(versions)
        pf = M.preflight(plan, cfg, workflow=f"eval:review-bench:{a.issue}")
        M.print_preflight(pf)
        summary["preflight"] = pf
        if a.dry_run:
            return 0
        left = {n: x["allowed"] for n, x in pf.items()}
        with M.Meter(cfg) as meter:
            for v in versions:
                _, rec, raw, fm, _, pkg, items = _load(a.issue, v)
                E.RUN.update(id=f"bench-{a.issue}-v{v}", kind="press",
                             writer_model=("chatgpt", str(fm.get("model"))), writer_vendor="openai")
                for r in rows:
                    for n in range(1, reps + 1):
                        if not r["eligible"]:
                            res = {"reviewer": r["reviewer"], "skipped": r["reason"]}
                        elif left.get(r["provider"], 0) <= 0:
                            res = {"reviewer": r["reviewer"], "skipped": "budget preflight: not sent"}
                        else:
                            left[r["provider"]] -= 1
                            i = meter.mark()
                            res = _one((r["provider"], r["models"]), r["reviewer"], pkg, items, cfg, raw)
                            res["metrics"] = M.summarise(meter.since(i), meter)
                        res |= {"version": v, "repeat": n}
                        name = f"v{v}-{re.sub(r'[^A-Za-z0-9.-]+', '_', r['reviewer'])}-{n}.json"
                        (out / name).write_text(json.dumps(res, ensure_ascii=False, indent=1))
                        summary["runs"].append({k: res.get(k) for k in (
                            "version", "reviewer", "repeat", "score", "rubric", "by_category", "gates_as_desk",
                            "counter_disputes_thesis", "counter_overlap_with_draft", "counter_overlap_with_objection",
                            "pass_as_desk", "skipped", "metrics")} | {"file": name})
                        print(f"v{v} {r['reviewer']} #{n}: " + (f"skipped ({res['skipped']})" if "skipped" in res else
                              f"{res.get('score')} {res.get('by_category')} gates={len(res.get('gates_as_desk') or [])}"
                              if res.get("score") is not None else f"unavailable {res.get('attempts')}"))
                if a.gpt55 and left.get("openai", 0) > 0:
                    left["openai"] -= 1
                    i = meter.mark()
                    stored = {"score": rec.get("score"), "gates": rec.get("gates"), "thesis": pkg["thesis"]}
                    _, md = D.desk_markdown(pkg, fm, datetime.now(timezone.utc).date(), {"reviewer": rec.get("reviewer")})
                    ex = E.executive_review(md, pkg["linkedin"], E.evidence_packet(md, items), stored, cfg)
                    ex["metrics"] = M.summarise(meter.since(i), meter)
                    (out / f"v{v}-gpt55.json").write_text(json.dumps(ex, ensure_ascii=False, indent=1))
                    summary["runs"].append({"version": v, "reviewer": "GPT-5.5 (supplementary)", "score": ex.get("score"),
                                            "status": ex.get("status"), "hard_failures": ex.get("hard_failures"),
                                            "metrics": ex["metrics"], "file": f"v{v}-gpt55.json"})
                    print(f"v{v} GPT-5.5 (supplementary): {ex.get('status')} {ex.get('score')}")
            summary["metrics_by_provider"] = {
                p: M.summarise([x for x in meter.rows if x.get("provider") == p], meter)
                for p in sorted({x.get("provider") for x in meter.rows if x.get("provider")})}
    if (D.issue_dir(a.issue) / "state.json").read_bytes() != before:
        raise SystemExit("state.json changed during the benchmark: report this; results are not valid")
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
    print(f"\nresults: {out}  (state.json unchanged)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
