---
name: editorial-humanize
version: 1
description: "Signs of AI writing (after Wikipedia's WP:AISIGNS guide): a review checklist for the reviewer and an avoid-list for the writer."
prompts: {review: prompts/review.md, avoid: prompts/avoid.md}
---
# Editorial humanize

Condensed from the owner's ai-writing-tells skill, which follows Wikipedia's "Signs of AI writing" guide
(WP:AISIGNS, WikiProject AI Cleanup) as it stood on 21 December 2026.

- `review` is loaded by the reviewer role after the craft checklist. It changes no output fields: hits are quoted
  in `generic`, fixes go in `revise`, and density lowers the `writing` score.
- `avoid` is loaded by the writer role, so drafts leave the tells out in the first place.

A tell signals a possible problem; it does not prove machine authorship. Judge clusters, never single hits, and
never trade a fact, caveat or technical term for style. Precise security vocabulary is not a tell.
