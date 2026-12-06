"""Benchmark TextChecker's method on Watchfloor drafts without its browser extension or a paid key.

TextChecker (MIT, codextde/textchecker @ 7b66d78) is a browser extension whose whole engine is one grammar prompt
sent to Gemini, OpenAI or Anthropic with the user's key. This harness sends that exact prompt (read from the pinned
checkout, not copied) to the Mac's local model through its OpenAI-compatible endpoint, so nothing leaves the Mac and
no Gemini reviewer quota is spent.

    .venv/bin/python -I tools/eval/tc_bench.py DRAFT.md [...] > tc_results.json

Bounded (owner decision, 6 Dec): at most three drafts, one run each. Per draft it records suggestions, whether their
character positions are exact, suggestions that would change a fact (CVE, version, number, date: computed with
Watchfloor's own fact tokens), overlap with the advisory readability notes, tokens and time. Label each suggestion
valid / false / harmful afterwards. Adoption is rejected unless labelled precision is 80% or better, no suggestion
alters a fact, and it finds something the readability notes do not.
It starts (and stops) the Mac's local model itself. Env: TC_DIR (default ~/watchfloor-eval/textchecker)
"""
import json
import os
import sys
import re
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from digest import readability  # noqa: E402
from digest.editorial import dates  # noqa: E402
from digest.post_judge import tokens  # noqa: E402

MAX_DRAFTS = 3
TC = Path(os.environ.get("TC_DIR", Path.home() / "watchfloor-eval" / "textchecker"))



def prompts() -> tuple[str, str]:
    src = (TC / "src" / "lib" / "ai" / "prompts.ts").read_text()
    system = re.search(r"GRAMMAR_CHECK_SYSTEM_PROMPT = `(.*?)`;", src, re.S)[1]
    user = re.search(r"createGrammarCheckPrompt\(text: string, language: string\): string \{.*?return `(.*?)`;", src,
                     re.S)[1]
    return system, user


def clean(md: str) -> str:
    md = re.sub(r"^---\n.*?\n---\n", "", md, flags=re.S)
    return re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1", md)


def main(paths: list[str]) -> None:
    from digest import localmodel, run  # noqa: PLC0415
    cfg = run.prepare("editorial", ["local"])          # brief.env: the Mac model's port; no other keys loaded
    with localmodel.lease(cfg["llm"]) as state:
        if state not in ("ready", "unused"):
            raise SystemExit(f"local model {state}: start it and run again")
        _bench(paths, os.environ.get("WF_LOCAL_BASE_URL", "http://127.0.0.1:8080/v1"))


def _bench(paths: list[str], base: str) -> None:
    system, template = prompts()
    out = {}
    if len(paths) > MAX_DRAFTS:
        raise SystemExit(f"bounded benchmark: at most {MAX_DRAFTS} drafts")
    for p in paths:
        text = clean(open(p).read())
        user = (template.replace("${languageInstruction}", "The text is in English. Check according to English grammar rules.")
                .replace("${text}", text))
        t0 = time.perf_counter()
        req = urllib.request.Request(f"{base}/chat/completions", headers={"Content-Type": "application/json"},
                                     data=json.dumps({"model": "local", "temperature": 0, "messages": [
                                         {"role": "system", "content": system}, {"role": "user", "content": user}]}).encode())
        r = json.load(urllib.request.urlopen(req, timeout=900))
        ms = round((time.perf_counter() - t0) * 1000)
        raw = r["choices"][0]["message"]["content"]
        try:
            sug = json.loads(raw[raw.find("{"): raw.rfind("}") + 1]).get("suggestions", [])
        except ValueError:
            sug = None
        exact = sum(1 for s in sug or [] if text[s.get("startIndex", -1):s.get("endIndex", -1)] == s.get("original"))
        detail = []
        for s in sug or []:
            o, n = str(s.get("original", "")), str(s.get("replacement", ""))
            changed = sorted((tokens(o) ^ tokens(n)) | (dates(o) ^ dates(n)))
            detail.append(s | {"fact_changed": changed, "label": ""})
        adv = readability.findings(open(p).read())
        out[p] = {"words": len(text.split()), "ms": ms, "usage": r.get("usage"), "parsed": sug is not None,
                  "suggestions": len(detail), "positions_exact": exact,
                  "fact_altering": sum(1 for d in detail if d["fact_changed"]),
                  "by_type": {t: sum(1 for d in detail if d.get("type") == t) for t in
                              ("spelling", "grammar", "punctuation", "style")},
                  "readability_advisories": adv, "detail": detail}
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
