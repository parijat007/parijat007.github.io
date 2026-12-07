"""Unseen (held-out) reviewer evaluation set: kept private on the Mac, sealed by hash, never committed.

The development set in tests/fixtures/editorial/calibration is visible to whoever edits the reviewer prompt, so a
reviewer can be tuned to it. The held-out set measures the reviewer on cases nobody tuned it on. Its rules
(tools/eval/HELDOUT.md): cases are written by the owner or come from real pilot findings he labels; the person or
agent changing reviewer instructions never reads them; they are sealed before a reviewer contract is evaluated and
refreshed after it changes; results are reported apart from the development set, as numbers only.

    python -I tools/eval/heldout.py seal      # hash ~/.watchfloor/eval/heldout and record it in the manifest
    python -I tools/eval/heldout.py verify    # refuse if the set changed since its last seal
    python -I tools/eval/calibrate.py --heldout --repeats 2
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
DIR = Path.home() / ".watchfloor" / "eval" / "heldout"
MANIFEST = ROOT / "tests" / "fixtures" / "editorial" / "heldout-manifest.json"


def digest(d: Path = DIR) -> tuple[str, dict]:
    """SHA-256 over every file (name and bytes, sorted), and the case count by kind. Never the text."""
    h = hashlib.sha256()
    files = sorted(p for p in d.rglob("*") if p.is_file())
    for p in files:
        h.update(p.relative_to(d).as_posix().encode() + b"\0" + p.read_bytes() + b"\0")
    spec = yaml.safe_load((d / "cases.yaml").read_text()) if (d / "cases.yaml").exists() else {"cases": []}
    kinds: dict[str, int] = {}
    for c in spec.get("cases") or []:
        kinds[c.get("kind", "?")] = kinds.get(c.get("kind", "?"), 0) + 1
    return h.hexdigest(), {"files": len(files), "cases": sum(kinds.values()), "by_kind": kinds}


def seal(d: Path = DIR, manifest: Path = MANIFEST) -> dict:
    if not (d / "cases.yaml").exists():
        raise SystemExit(f"no held-out set at {d} (cases.yaml missing): see tools/eval/HELDOUT.md")
    sha, info = digest(d)
    rows = json.loads(manifest.read_text()) if manifest.exists() else []
    rec = {"sealed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "sha256": sha} | info
    manifest.write_text(json.dumps(rows + [rec], indent=1) + "\n")
    return rec


def verify(d: Path = DIR, manifest: Path = MANIFEST) -> dict:
    rows = json.loads(manifest.read_text()) if manifest.exists() else []
    if not rows:
        raise SystemExit("the held-out set has never been sealed: run heldout.py seal and commit the manifest")
    sha, _ = digest(d)
    if sha != rows[-1]["sha256"]:
        raise SystemExit("the held-out set changed since its last seal: results would not be comparable "
                         "(re-seal only for a new evaluation round, and say so in the report)")
    return rows[-1]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=("seal", "verify"))
    a = ap.parse_args(argv)
    print(json.dumps(seal() if a.action == "seal" else verify(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
