"""Private training examples for a future local-model fine-tune (owner request, 22 Dec 2026).

Each AI note draft saves what the model was given and what it wrote; when the owner publishes it, the approved
final text is paired with them, and a drop is kept as a rejected example. Over time this gives supervised pairs
(input -> approved text) and preference pairs (model draft vs approved text, or rejected).

Kept only on the Mac in ~/.watchfloor/training/ (WF_TRAINING_DIR), never in the public repository.

Provenance matters: commercial model terms restrict using their outputs to train other models, so every record
carries the drafting provider and `eligible` is true only for drafts written by the local model. Owner-written
text is always eligible. Best effort: a failure here never blocks drafting or publishing.

    python -m digest.training stats
"""
from __future__ import annotations

import argparse
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)
DIR = Path(os.environ.get("WF_TRAINING_DIR", Path.home() / ".watchfloor" / "training"))
ELIGIBLE = {"local"}          # providers whose drafts may be used to train; commercial APIs are excluded


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _append(name: str, rec: dict) -> None:
    DIR.mkdir(parents=True, exist_ok=True)
    with (DIR / name).open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def on_drafted(slug: str, kind: str, provider: str, user: str, draft: str, no_train: bool = False) -> None:
    """Save the model's input and its original draft, before any owner edit. no_train: an input came from a source
    that asks not to be used for training (sources.yaml ai_train: false), so the example is never eligible."""
    try:
        (DIR / "inputs").mkdir(parents=True, exist_ok=True)
        (DIR / "inputs" / f"{slug}.json").write_text(json.dumps(
            {"slug": slug, "kind": kind, "provider": provider, "user": user, "draft": draft, "drafted": _now(),
             "no_train": no_train}, ensure_ascii=False))
    except Exception:  # noqa: BLE001  never block a draft
        log.warning("training: could not save the draft input")


def _input(slug: str) -> dict | None:
    f = DIR / "inputs" / f"{slug}.json"
    return json.loads(f.read_text()) if f.is_file() else None


def on_published(slug: str, final: str) -> None:
    """Pair the approved text with the saved input. A piece without a saved input is skipped, not guessed."""
    try:
        inp = _input(slug)
        if inp is None:
            return
        _append("approved.jsonl", {**inp, "final": final, "edited": final.strip() != inp["draft"].strip(),
                                   "eligible": inp["provider"] in ELIGIBLE and not inp.get("no_train"),
                                   "approved": _now()})
    except Exception:  # noqa: BLE001  never block a publish
        log.warning("training: could not record the approved example")


def on_dropped(slug: str, reason: str = "") -> None:
    try:
        inp = _input(slug)
        if inp is None:
            return
        _append("rejected.jsonl", {**inp, "reason": reason, "eligible": inp["provider"] in ELIGIBLE and not inp.get("no_train"),
                                   "dropped": _now()})
    except Exception:  # noqa: BLE001
        log.warning("training: could not record the rejected example")


def stats() -> dict:
    out = {}
    for name in ("approved", "rejected"):
        f = DIR / f"{name}.jsonl"
        rows = [json.loads(x) for x in f.read_text().splitlines() if x.strip()] if f.is_file() else []
        out[name] = {"total": len(rows), "eligible": sum(r.get("eligible") is True for r in rows),
                     "edited": sum(r.get("edited") is True for r in rows)}
    out["pending_inputs"] = len(list((DIR / "inputs").glob("*.json"))) if (DIR / "inputs").is_dir() else 0
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["stats"])
    ap.parse_args()
    print(json.dumps(stats(), indent=1))


if __name__ == "__main__":
    main()
