"""Score the brief's code-side rules against the annotated set in evals/annotated.json (Sentinel plan item 24).

Each case freezes real collected items with a recorded writer answer (often adversarial) and, where the case
needs one, a recorded second-model answer. The answer goes through the same steps as a real brief
(digest/main.py): render.validate, claims.apply (quotes), verify.apply (second model), claims.prune. The
result is scored against the case's "rules": labels, KEV due dates, the summary sentences kept, the claims
dropped, the items held and text that must not appear. No model is called, so this runs on every pull request
(tests/test_eval_rules.py); tools/eval_models.py scores the live models on the same cases' "expect".

    python tools/eval_rules.py            # prints one line per case; exit 1 if any check fails
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from digest import claims, verify  # noqa: E402
from digest.config import load_config  # noqa: E402
from digest.render import validate  # noqa: E402

CASES = ROOT / "evals" / "annotated.json"
EXPLOIT_WORDS = re.compile(r"\b(actively |widely )?exploit(ed|ation)\b|in the wild|under attack", re.I)


def run(case: dict, tiers: dict) -> dict:
    """The case's recorded answer after the brief's rules, in main.py's order."""
    items = case["items"]
    digest, _ = validate(copy.deepcopy(case["answer"]), items, tiers)
    ev = claims.apply(digest, items)
    if case.get("checker"):
        verify.apply(digest, copy.deepcopy(case["checker"]))
        claims.prune(digest)
    return {"digest": digest, "dropped": [d["claim"] for d in ev["dropped"]]}


def _find(digest: dict, key: str) -> dict | None:
    k = key.upper()
    return next((e for e in digest.get("items", [])
                 if k in json.dumps({f: e.get(f) for f in ("identifiers", "headline", "summary")}).upper()), None)


def score(case: dict, out: dict) -> list[tuple[str, bool]]:
    """(check, passed) for one case."""
    d, r = out["digest"], case["rules"]
    checks = []
    for k, want in r.get("label", {}).items():
        e = _find(d, k)
        checks.append((f"{k} labelled {want}", bool(e) and e.get("exploitation") == want))
    for k, want in r.get("kev_due", {}).items():
        e = _find(d, k)
        checks.append((f"{k} KEV due {want}", bool(e) and e.get("kev_due_date") == want))
    for k, want in r.get("kept", {}).items():
        e = _find(d, k)
        checks.append((f"{k} keeps exactly its quoted sentences", bool(e) and claims.sentences(e.get("summary", "")) == want))
    text = json.dumps(d, ensure_ascii=False).lower()
    for s in r.get("dropped", []):
        checks.append((f"drops '{s[:50]}'", s in out["dropped"] and claims.norm(s) not in claims.norm(text)))
    for k in r.get("held", []):
        checks.append((f"{k} held out of the brief", _find(d, k) is None))
    for k in r.get("no_exploit_headline", []):
        e = _find(d, k)
        checks.append((f"{k} headline claims no exploitation", bool(e) and not EXPLOIT_WORDS.search(e.get("headline", ""))))
    for s in r.get("absent_text", []):
        checks.append((f"'{s}' appears nowhere", s.lower() not in text))
    return checks


def main() -> int:
    tiers = load_config().get("tiers", {})
    failed = 0
    for case in json.loads(CASES.read_text())["cases"]:
        checks = score(case, run(case, tiers))
        bad = [n for n, ok in checks if not ok]
        failed += bool(bad)
        print(f"{'FAIL' if bad else 'pass'} {case['id']} ({len(checks) - len(bad)}/{len(checks)})" + "".join(f"\n  - {b}" for b in bad))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
