# Editorial Press Standard: requirement traceability

The six capabilities of the Watchfloor v5.0 Editorial Press Standard, with where each is built and what proves it.
Updated with every PR and pilot bundle.

Status levels: **Not started**; **In progress** (PR open); **Built** (code and tests merged); **Verified** (real
dry-run editorial outputs pass the acceptance tests); **Accepted** (owner sign-off). A requirement that exists only in
a prompt stays Not started.

| # | Capability | PRs | Changed files (actual so far) | Acceptance criteria | Test results | Status |
|---|---|---|---|---|---|---|
| 1 | Professional editorial voice | 1, 2 | PR 1: `skills/editorial-voice/` (charter, Press / Expert Zone / LinkedIn profiles), `skills/manifest.yaml`, `digest/registry.py`, `digest/editorial.py` | Blind owner review of three AI-security columns finds a coherent practitioner voice; a correct but generic roundup is rejected; no template headings (S1) | PR 1: charter loaded first on every writer, reviewer and executive call on every route (unit tests). Editorial acceptance: not run | In progress (PR 1) |
| 2 | Investigative journalism methodology | 2, 5 | - | HealthOmics range, conflicting advisories and unsupported exploitation replays fail; exact source-to-claim mapping; limitations stated; zero unresolved factual hard failures | Not run | Not started |
| 3 | Editorial diversity | 2 | - | Three formats from distinct AI-security topics, each with its own narrative, fitting evidence and a concrete takeaway; repetitive headings, thesis labels and recycled conclusions rejected | Not run | Not started |
| 4 | Editorial calendar and series continuity | 2, 8 | - | Repeated topic, conflicting prior position, breaking news and empty evidence queue handled; duplicates rejected or advanced with new evidence; calendar survives restarts, owner-editable | Not run | Not started |
| 5 | Reader engagement and feedback | 2, 6, 8 | - | A rejected generic post creates a scoped lesson the next relevant draft applies; engagement cannot weaken factual gates; unknown metrics stay unknown; no self-modified prompts | Not run | Not started |
| 6 | Professional editorial benchmarking | 2, 6 | - | Three original reference editorials (different formats) approved by the owner; blinded comparison of current vs proposed pipeline and retrieval off vs on; recall, citation correctness, originality, voice, first-pass acceptance, tokens, latency, cost per accepted piece recorded | Not run | Not started |

## Cross-cutting requirements (v5.0 plan)

| Requirement | PR | Evidence | Status |
|---|---|---|---|
| Instructions identical across models, sessions, revisions and fallbacks | 1 | `test_every_route_and_fallback_carries_identical_instructions_and_is_traced`: Groq fails, local writes and revises, one system hash | In progress (PR 1) |
| Missing or mismatched instructions hold the job | 1 | `test_registry_holds_on_missing_or_mismatched_assets` (5 cases), `test_editorial_run_holds_when_a_mandatory_asset_is_missing` | In progress (PR 1) |
| Context overflow never truncates policy | 1 | `test_a_request_that_does_not_fit_skips_the_provider_and_never_cuts_the_policy` | In progress (PR 1) |
| Private per-call trace, no prompt text | 1 | Trace tests assert no charter, instruction or source text in the file | In progress (PR 1) |
| Persistent editorial memory and lightweight retrieval | 2 | - | Not started |
| Retrieval benchmark before any vector database | 6 | - | Not started |
| Budgets, approvals and daily brief unchanged | all | Full unit suite and site e2e on every PR | Ongoing |
