---
name: editorial-desk
version: 1
description: "Instructions handed to the weekly Press author (ChatGPT, run by the owner) with each evidence package, and the exact return format Watchfloor imports."
prompts: {author: prompts/chatgpt-author.md}
---
# Editorial desk (ChatGPT-led Press)

`python -m digest.press_desk export` writes the evidence package with the charter, the Press and LinkedIn profiles
and this author brief, all from versioned skills, plus their combined hash. The author returns the hash; an import
written under other instructions is rejected as stale. Watchfloor then verifies the exact text, reviews it with a
non-OpenAI reviewer (GPT-5.5 supplementary), and either asks for corrections or offers it for approval.
