---
name: sentinel-research
version: 1
description: "Sentinel Researcher (plan item 8a): extract claims and indicators from one primary report, with exact quotes."
prompts: {researcher: prompts/researcher.md}
---
# Sentinel research

Loaded by `digest/registry.py` for the `researcher` role (`digest/sentinel.py`). The Researcher reads one primary
report and returns what it states, each claim with a quote copied from the report. Code then drops every claim whose
quote and every indicator whose value is not in the report text. Nothing it returns is published: in shadow, the
result goes to the owner on Telegram as a research card.
