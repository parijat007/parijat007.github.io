"""Benchmark OpenGrammar's local rule engine (no API key, nothing leaves the Mac) on Watchfloor drafts.

    zsh tools/eval/setup.sh
    (cd ~/watchfloor-eval/opengrammar/opengrammar/backend && PORT=8787 npx tsx server-node.ts) &
    python3 -I tools/eval/og_bench.py DRAFT.md [DRAFT.md ...] > og_results.json

Only 127.0.0.1 is called: never OpenGrammar's public endpoints. Output: per draft, words, latency (median of 3),
issue counts by OpenGrammar type and by rule family, and every issue for manual precision labelling.
"""
import collections
import json
import re
import sys
import time
import urllib.request

URL = "http://127.0.0.1:8787/analyze"
FAMILIES = [("Double negative", "double negative"), ("Comma splice", "comma splice"), ("Use 'it's'", "its/it's"),
            ('Use "a" before', "a/an"), ("sentence has", "long sentence"), ("Long strings of nouns", "noun stack"),
            ("Passive voice", "passive voice"), ("simplified", "plain-word swap"), ("space", "spacing")]


def clean(md: str) -> str:
    md = re.sub(r"^---\n.*?\n---\n", "", md, flags=re.S)
    md = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1", md)
    md = re.sub(r"^#+ .*$", "", md, flags=re.M)
    return re.sub(r"\n{2,}", "\n\n", md).strip()


def family(i: dict) -> str:
    if i["type"] == "spelling":
        return "spelling"
    r = i.get("reason") or ""
    return next((f for k, f in FAMILIES if k in r), "other")


def main(paths: list[str]) -> None:
    out = {}
    for p in paths:
        text = clean(open(p).read())
        times, res = [], None
        for _ in range(3):
            t0 = time.perf_counter()
            req = urllib.request.Request(URL, data=json.dumps({"text": text}).encode(),
                                         headers={"Content-Type": "application/json"})
            res = json.load(urllib.request.urlopen(req, timeout=60))
            times.append((time.perf_counter() - t0) * 1000)
        iss = res["issues"]
        out[p] = {"words": len(text.split()), "ms_median": round(sorted(times)[1]), "issues": len(iss),
                  "by_type": dict(collections.Counter(i["type"] for i in iss)),
                  "by_family": dict(collections.Counter(family(i) for i in iss)),
                  "issues_detail": [{k: i.get(k) for k in ("type", "original", "suggestion", "reason")} | {
                      "family": family(i), "label": ""} for i in iss]}
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
