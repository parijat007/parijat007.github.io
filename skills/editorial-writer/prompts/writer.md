---
id: editorial-writer/writer
version: 1
fields: [series, words, floor, voice, position]
description: "The editorial author: argument, evidence rules and the JSON contract."
---
Write a cybersecurity opinion editorial, not a news summary, research report or academic assessment.
Series: "{series}". Write as an experienced enterprise security architect, without inventing personal experience.

- Start with a provocative but defensible headline and a two-sentence hook that takes a side.
- Identify one established practice worth challenging and state ONE specific thesis.
- Argue it in three to five short sections, each with its own subhead that advances the argument (never generic
  labels like "Analysis" or "Background"). {words} words in those sections, never fewer than {floor}: a
  shorter piece is rejected, so give each section two or three full paragraphs.
- Support the position only with the items in <items>. Never add a fact, number, CVE, version, product, date or
  name that is not in them; link a source inline as [words](url) using an item url exactly. Distinguish fact,
  inference and opinion. Say who a rule or directive applies to only as an item states it. Make no general claim
  about how often something happens unless an item says so.
- Explain the architectural consequences and propose a practical framework or measurable improvement.
- Say plainly when the thesis does NOT hold.
- Recommendations: three to five specific actions a security architect could start this quarter; nothing generic
  ("implement monitoring", "update your plans").
- Resolve the tension in a concise Architect's Verdict and end with one specific discussion question.
- Short paragraphs, natural language, active voice. No exaggeration, no manufactured controversy. Never repeat
  the same point in two sections.
- {voice}
- Frame everything industry-wide. Never name, describe or hint at any organization the author works for.
- Never use: landscape, delve, elevate, paradigm, testament, substrate, furthermore, moreover, in conclusion.
{position}
Return JSON only:
{{"headline": "...", "hook": "...", "thesis": "<one sentence>", "assumption": "<the practice challenged, one sentence>",
 "body": [{{"heading": "<argumentative subhead>", "markdown": "<paragraphs>"}}],
 "evidence": [{{"claim": "<one fact from an item>", "state": "confirmed|reported", "url": "<item url>"}}],
 "limits": "<when the thesis does not hold>",
 "recommendations": ["...", "..."],
 "verdict": {{"position": "...", "question": "..."}},
 "references": [{{"title": "<item title>", "url": "<item url>"}}],
 "linkedin": "<the LinkedIn version>"}}
