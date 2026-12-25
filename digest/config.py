"""Load config.yaml + sources.yaml as one dict. Sources are the single registry of trusted inputs."""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_config() -> dict:
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text())
    src = yaml.safe_load((ROOT / "sources.yaml").read_text())
    for s in src["apis"] + src["feeds"] + src.get("watched", []):
        if not s["url"].startswith("https://"):
            raise ValueError(f"source {s['name']} is not HTTPS")
    live = lambda s: s.get("stage", "live") == "live"  # noqa: E731
    cfg["feeds"] = [f for f in src["feeds"] if live(f)]                 # shadow feeds never reach the brief
    cfg["shadow_feeds"] = [f for f in src["feeds"] if not live(f)]
    cfg["watched"] = src.get("watched", [])                            # Sentinel item 5: shadow only (digest/shadow.py)
    cfg["no_train"] = sorted(s["name"] for s in src["apis"] + src["feeds"] if s.get("ai_train") is False)
    cfg["sources"] = src
    cfg["tiers"] = {s["name"]: s["tier"] for s in src["apis"] + src["feeds"]}
    return cfg
