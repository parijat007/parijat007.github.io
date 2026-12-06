---
name: editorial-strategist
version: 1
description: "Angle-first planning: research question, competing explanations, editorial format and an evidence-bound outline the writer must follow."
prompts: {strategist: prompts/strategist.md}
formats: formats.yaml
---
# Editorial strategist

Runs before any drafting (Editorial Press Standard, capabilities 2 and 3). It reads the anchor source and up to four
supporting sources (`digest/evidence.py`), asks what is actually in question, weighs competing explanations, picks
the format that fits the evidence, and returns an outline whose every argument beat names the evidence IDs it rests
on. The code accepts the outline (`editorial.outline_problems`) before the writer may start; the writer then argues
from the outline instead of summarising the sources.
