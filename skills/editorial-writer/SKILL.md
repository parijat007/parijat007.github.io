---
name: editorial-writer
version: 1
description: "The editorial author's method and output contract for Press and Expert Zone."
prompts: {writer: prompts/writer.md}
---
# Editorial writer

The author prompt: one thesis, evidence only from the supplied items, limits, recommendations, verdict and the JSON
contract the code checks. Always assembled after the charter and the channel profile, so a fallback model receives
the same instructions as the first choice.
