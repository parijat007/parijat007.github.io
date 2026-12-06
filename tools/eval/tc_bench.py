"""Benchmark TextChecker's method on Watchfloor drafts without its browser extension or a paid key.

TextChecker (MIT, codextde/textchecker @ 7b66d78) is a browser extension whose whole engine is one grammar prompt
sent to Gemini, OpenAI or Anthropic with the user's key. This harness sends that exact prompt (read from the pinned
checkout, not copied) to the Mac's local model through its OpenAI-compatible endpoint, so nothing leaves the Mac and
no Gemini reviewer quota is spent.

    python3 -I tools/eval/tc_bench.py DRAFT.md [...] > tc_results.json      # local model must be running
Env: WF_LOCAL_BASE_URL (default http://127.0.0.1:8096/v1), TC_DIR (default ~/watchfloor-eval/textchecker)
"""
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

TC = Path(os.environ.get("TC_DIR", Path.home() / "watchfloor-eval" / "textchecker"))
BASE = os.environ.get("WF_LOCAL_BASE_URL", "http://127.0.0.1:8096/v1")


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
    system, template = prompts()
    out = {}
    for p in paths:
        text = clean(open(p).read())
        user = (template.replace("${languageInstruction}", "The text is in English. Check according to English grammar rules.")
                .replace("${text}", text))
        t0 = time.perf_counter()
        req = urllib.request.Request(f"{BASE}/chat/completions", headers={"Content-Type": "application/json"},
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
        out[p] = {"words": len(text.split()), "ms": ms, "usage": r.get("usage"), "parsed": sug is not None,
                  "suggestions": len(sug or []), "positions_exact": exact,
                  "detail": [s | {"label": ""} for s in sug or []]}
    json.dump(out, sys.stdout, indent=1)


if __name__ == "__main__":
    main(sys.argv[1:])
