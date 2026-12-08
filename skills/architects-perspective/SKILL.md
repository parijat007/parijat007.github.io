---
name: architects-perspective
version: 1
description: "The Architect's Perspective (weekly, ChatGPT-authored): the writing, editing and independent-review method that produced Issue 001, the golden benchmark. Added after the existing editorial skills, which it does not change."
prompts: {method: prompts/method.md, editing: prompts/editing.md, ledger: prompts/ledger.md, review: prompts/review.md}
---
# The Architect's Perspective

Recorded from Issue 001, "An AI Agent's Identity Is Not Its Authority" (7 Dec 2026), the series' golden
benchmark (`tests/fixtures/editorial/golden/ap-001/`). Every rule here is visible in that issue or in its release
notes; nothing is added from outside it.

- `method`: the structure and argument of an issue.
- `editing`: humanization, copyediting and proofreading.
- `ledger`: the source ledger, release notes and LinkedIn companion the author returns.
- `review`: the independent review protocol, and how its advice is adopted or refused.

Role `architects_desk` (the package ChatGPT receives) loads the existing charter, Press profile, LinkedIn,
craft method and desk instructions first, then `method`, `editing` and `ledger`. Role `architects_review` is the
prompt the owner gives the independent reviewer (Gemini) outside Watchfloor. Watchfloor's own review keeps its
existing reviewer role; adoption (`digest/adopt.py`) runs the same code checks as any desk import.
