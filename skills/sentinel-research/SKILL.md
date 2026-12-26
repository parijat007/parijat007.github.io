---
name: sentinel-research
version: 3
description: "Sentinel Researcher, Writer and Checker (plan items 8a-8c): claims and indicators from one primary report, a story page draft from them, and an independent check of the draft."
prompts: {researcher: prompts/researcher.md, writer: prompts/writer.md, checker: prompts/checker.md}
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

The Checker (item 8c, `sentinel_checker` role) reads the report and the finished draft and lists the statements the
report does not support. It always runs on a free cloud provider from `verify.chain` other than the one that wrote
the draft, never the local model. A statement it names that is not in the draft is ignored. Its verdict is shown on
the draft card; in shadow it changes nothing else.
