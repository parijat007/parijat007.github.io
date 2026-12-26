---
name: sentinel-research
version: 2
description: "Sentinel Researcher and Writer (plan items 8a, 8b): claims and indicators from one primary report, then a story page draft from them."
prompts: {researcher: prompts/researcher.md, writer: prompts/writer.md}
---
# Sentinel research

Loaded by `digest/registry.py` for the `researcher` role (`digest/sentinel.py`). The Researcher reads one primary
report and returns what it states, each claim with a quote copied from the report. Code then drops every claim whose
quote and every indicator whose value is not in the report text. Nothing it returns is published: in shadow, the
result goes to the owner on Telegram as a research card.

The Writer (item 8b, `sentinel_writer` role) turns one grounded research record and its report into a story page
draft: summary, body, actions, an In simple words box, an Am I affected checklist and a LinkedIn opening. Code checks
it with the same rules as the AI notes (sources, reported vs confirmed, figures not in the report, plain words) and
removes what still fails. In shadow, the draft goes to the owner on Telegram; nothing is published.
