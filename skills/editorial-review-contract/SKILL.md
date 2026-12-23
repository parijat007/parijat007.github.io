---
name: editorial-review-contract
version: 1
description: "Reviewer contract v2 for the Press desk: every finding has a kind; only factual defects and unjustified inferences gate; inputs are data. Off unless editorial.reviewer_contract is v2."
prompts: {reviewer: prompts/reviewer.md}
---
# Reviewer contract v2

A separate skill so the existing reviewer (editorial-qa/reviewer) stays unchanged and both can be benchmarked
side by side. The role `reviewer_v2` uses the same charter and craft checklist as `reviewer`, then this prompt.
Selected only when `editorial.reviewer_contract: v2` (default v1). Activation is the owner's decision after the
benchmark and calibration results.
