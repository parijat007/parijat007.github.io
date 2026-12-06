# Editorial Press Standard: requirement traceability

The six capabilities of the Watchfloor v5.0 Editorial Press Standard, with where each is built and what proves it.
Updated with every PR and pilot bundle.

Status levels: **Not started**; **In progress** (PR open); **Built** (code and tests merged); **Verified** (real
dry-run editorial outputs pass the acceptance tests); **Accepted** (owner sign-off). A requirement that exists only in
a prompt stays Not started.

| # | Capability | PRs | Changed files (actual so far) | Acceptance criteria | Test results | Status |
|---|---|---|---|---|---|---|
| 1 | Professional editorial voice | 1, 2 | PR 2a: writer v2 argues from the accepted outline; roundup and copied-sentence gates. PR 1: `skills/editorial-voice/` (charter, Press / Expert Zone / LinkedIn profiles), `skills/manifest.yaml`, `digest/registry.py`, `digest/editorial.py` | Blind owner review of three AI-security columns finds a coherent practitioner voice; a correct but generic roundup is rejected; no template headings (S1) | PR 1: charter loaded first on every writer, reviewer and executive call on every route (unit tests). Editorial acceptance: not run | Built (PR 1, #111) |
| 2 | Investigative journalism methodology | 2, 5 | PR 2a: `skills/editorial-strategist/` (research question, competing explanations, evidence-bound beats), `digest/evidence.py` (anchor E1 + up to four supporting), `digest/factcheck.py` (version intervals), `digest/editorial.py` (outline acceptance) | HealthOmics range, conflicting advisories and unsupported exploitation replays fail; exact source-to-claim mapping; limitations stated; zero unresolved factual hard failures | PR 2a: HealthOmics replay fails (5 cases), outline must cite evidence IDs per beat, two competing explanations required. Conflicting-advisory and exploitation replays: PR 5. Editorial outputs: not run | Built (PR 2a, #112) |
| 3 | Editorial diversity | 2 | PR 2a: `skills/editorial-strategist/formats.yaml` (eight formats), strategist picks one; writer v2 chooses natural headings; LinkedIn template labels rejected | Three formats from distinct AI-security topics, each with its own narrative, fitting evidence and a concrete takeaway; repetitive headings, thesis labels and recycled conclusions rejected | PR 2a: format must be one of the eight; "Thesis:"/"Framework:" labels rejected (unit tests). Three-format outputs: not run | Built (PR 2a, #112) |
| 4 | Editorial calendar and series continuity | 2, 8 | PR 2b: export lists recent pieces not to repeat; imports whose headline and thesis repeat a recent piece are rejected. Rolling calendar: PR 2c | Repeated topic, conflicting prior position, breaking news and empty evidence queue handled; duplicates rejected or advanced with new evidence; calendar survives restarts, owner-editable | PR 2b: duplicate-argument check (unit test). Calendar: not built | In progress (PR 2b) |
| 5 | Reader engagement and feedback | 2, 6, 8 | PR 2b: `digest/memory.py` (private records, compare-and-swap in the drafts store), capture in `ai_notes.publish`, the Telegram drop, and Press imports | A rejected generic post creates a scoped lesson the next relevant draft applies; engagement cannot weaken factual gates; unknown metrics stay unknown; no self-modified prompts | PR 2b: approvals, drops and failed imports recorded; only approved records retrieved; promotion is a skill PR; recorded lessons block repeats (unit tests). Engagement metrics: not built (unknown by default, S2). Outputs: not run | In progress (PR 2b) |
| 6 | Professional editorial benchmarking | 2, 6 | PR 2b: approved pieces become examples (max two per package); `press_desk bundle` for independent assessment. Reference editorials: PR 2c | Three original reference editorials (different formats) approved by the owner; blinded comparison of current vs proposed pipeline and retrieval off vs on; recall, citation correctness, originality, voice, first-pass acceptance, tokens, latency, cost per accepted piece recorded | Not run | Not started |

## Cross-cutting requirements (v5.0 plan)

| Requirement | PR | Evidence | Status |
|---|---|---|---|
| Instructions identical across models, sessions, revisions and fallbacks | 1 | `test_every_route_and_fallback_carries_identical_instructions_and_is_traced`: Groq fails, local writes and revises, one system hash | Built (PR 1, #111) |
| Missing or mismatched instructions hold the job | 1 | `test_registry_holds_on_missing_or_mismatched_assets` (5 cases), `test_editorial_run_holds_when_a_mandatory_asset_is_missing` | Built (PR 1, #111) |
| Context overflow never truncates policy | 1 | `test_a_request_that_does_not_fit_skips_the_provider_and_never_cuts_the_policy` | Built (PR 1, #111) |
| Private per-call trace, no prompt text | 1 | Trace tests assert no charter, instruction or source text in the file | Built (PR 1, #111) |
| Angle-first workflow: accepted outline before drafting | 2a | `test_plan_retries_a_rejected_outline_once_then_stops_before_drafting`, `test_writer_argues_from_the_accepted_outline_and_evidence_ids` | Built (PR 2a, #112) |
| A correct but flat roundup fails | 2a | `test_replay_the_58_point_draft_fails_as_a_roundup_with_copied_sentences` (5 Dec 58/100 draft) | Built (PR 2a, #112) |
| Revisions stay on the writer's model; reviews never use it (same weights on another provider count as the same model) | 2a | `test_revision_stays_on_the_writers_model_across_providers`, `test_reviewer_never_uses_the_writers_model_even_on_another_provider`, `test_a_request_over_the_tokens_a_minute_limit_is_skipped_not_sent` (5 Dec Mac run) | Built (PR 2a, #112) |
| Rubric minimums 16/12/8/8 enforced | 2a | `test_rubric_minimums_are_hard_gates` | Built (PR 2a, #112) |
| A/B strategist with the two-paid-call cap (C1) | 2a | `test_arm_b_uses_the_paid_strategist_and_leaves_room_for_one_executive_review` | Built (PR 2a, #112) |
| ChatGPT-led Press: Markdown export/import, versioned instructions with hash, claim-to-source map, correction round then hold | 2b | `test_desk_*` (export, pass with exact-text approval, 8 rejection cases, correction then hold, qualified reviewer, lessons and duplicates, pilot bundle) | In progress (PR 2b) |
| Final decision by a qualified non-OpenAI reviewer; GPT-5.5 supplementary (option b) | 2b | `test_review_of_a_chatgpt_draft_skips_every_openai_model`, `test_desk_final_decision_needs_a_qualified_non_openai_reviewer` | In progress (PR 2b) |
| Persistent editorial memory and lightweight retrieval (SQLite FTS5, no service) | 2b | `test_memory_retrieves_only_approved_records_and_merges_with_compare_and_swap`, `test_publishing_records_an_approved_example` | In progress (PR 2b) |
| Structured verdict, objection and recommendations instead of fixed headings (S1) | 2b | Press imports: front matter fields, "What to do" box on the page; `test_desk_import_passes_...` asserts no fixed headings | In progress (PR 2b) |
| Retrieval benchmark before any vector database | 6 | - | Not started |
| Budgets, approvals and daily brief unchanged | all | Full unit suite and site e2e on every PR | Ongoing |
