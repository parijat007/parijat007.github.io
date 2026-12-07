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
| 4 | Editorial calendar and series continuity | 2, 8 | PR 2b: export lists recent pieces not to repeat; imports whose headline and thesis repeat a recent piece are rejected. Rolling calendar: PR 2c | Repeated topic, conflicting prior position, breaking news and empty evidence queue handled; duplicates rejected or advanced with new evidence; calendar survives restarts, owner-editable | PR 2b: duplicate-argument check (unit test). Calendar: not built | Built (PR 2b, #113) |
| 5 | Reader engagement and feedback | 2, 6, 8 | PR 2b: `digest/memory.py` (private records, compare-and-swap in the drafts store), capture in `ai_notes.publish`, the Telegram drop, and Press imports | A rejected generic post creates a scoped lesson the next relevant draft applies; engagement cannot weaken factual gates; unknown metrics stay unknown; no self-modified prompts | PR 2b: approvals, drops and failed imports recorded; only approved records retrieved; promotion is a skill PR; recorded lessons block repeats (unit tests). Engagement metrics: not built (unknown by default, S2). Outputs: not run | Built (PR 2b, #113) |
| 6 | Professional editorial benchmarking | 2, 6 | PR 2b: approved pieces become examples (max two per package); `press_desk bundle` for independent assessment. Reference editorials: PR 2c | Three original reference editorials (different formats) approved by the owner; blinded comparison of current vs proposed pipeline and retrieval off vs on; recall, citation correctness, originality, voice, first-pass acceptance, tokens, latency, cost per accepted piece recorded | Not run | Not started |

PR 2c (6 Dec): the native `editorial-craft` skill (investigation, originality, fact and inference kept apart,
architectural reasoning, counterarguments, LinkedIn thought leadership) is loaded for the Press author (desk
package), the internal writer and the reviewer. It supports capabilities 1-3 and 5; their status changes only when
real pilot outputs pass.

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
| ChatGPT-led Press: Markdown export/import, versioned instructions with hash, claim-to-source map, correction round then hold | 2b | `test_desk_*` (export, pass with exact-text approval, 8 rejection cases, correction then hold, qualified reviewer, lessons and duplicates, pilot bundle) | Built (PR 2b, #113) |
| Final decision by a qualified non-OpenAI reviewer; GPT-5.5 supplementary (option b) | 2b | `test_review_of_a_chatgpt_draft_skips_every_openai_model`, `test_desk_final_decision_needs_a_qualified_non_openai_reviewer` | Built (PR 2b, #113) |
| Reviewer outages are HOLD - REVIEW_UNAVAILABLE (no score, no correction, no round); retry-review from the stored draft; eligible non-OpenAI fallbacks (local, Gemini, Llama 3.3 70B on Cloudflare; Qwen3 30B dropped after a 410 on 6 Dec); the desk loads keys and starts the local model | 2b fix | `test_reviewer_outage_holds_review_unavailable_...`, `test_no_eligible_reviewer_reports_why_...`, `test_quota_exhaustion_falls_back_...`, `test_an_unusable_review_is_an_outage_...`, `test_retry_review_recovers_...`, `test_retry_review_refuses_...`, `test_retry_review_repairs_the_first_pilot_record_...`, `test_the_local_model_is_an_eligible_independent_reviewer_...` | Built (#114) |
| Persistent editorial memory and lightweight retrieval (SQLite FTS5, no service) | 2b | `test_memory_retrieves_only_approved_records_and_merges_with_compare_and_swap`, `test_publishing_records_an_approved_example` | Built (PR 2b, #113) |
| Structured verdict, objection and recommendations instead of fixed headings (S1) | 2b | Press imports: front matter fields, "What to do" box on the page; `test_desk_import_passes_...` asserts no fixed headings | Built (PR 2b, #113) |
| Retrieval benchmark before any vector database | 6 | - | Not started |
| Advisory readability notes (sentence length, passive voice, plain words, unhedged certainty); never part of a decision | 2c | `test_readability_findings_are_advisory_...`, `test_readability_never_changes_the_desk_decision` | In progress (PR 2c) |
| Every failed pilot is a permanent regression test | 2c | `tests/fixtures/editorial/PILOTS.md`; `test_pilot_sandbox_mirage_...`, `test_every_failed_pilot_fixture_still_fails`, `press_desk regress` | In progress (PR 2c) |
| An issue in flight keeps the instructions its package carried | 2c | `test_desk_import_rejects_...` (instructions case) | In progress (PR 2c) |
| Reviewer contract v2 (W49-b): every finding has a kind (supported, unsupported or overstated fact; justified or unjustified inference; opinion; recommendation; uncertainty); only factual defects and unjustified inference gate; a self-contradictory review is HOLD - REVIEW_INVALID (no decision, no round); counterargument accepted on the reviewer's semantic judgement, not text overlap; complete private review record per version | 2c | `test_w49b_*` (replay of the W49-b v1 draft and findings), `test_desk_records_an_invalid_review_...`, `test_desk_keeps_category_scores_and_untruncated_findings`, `test_editorial_rejects_a_counterargument_that_agrees` | In progress (PR 2c) |
| No imported plugin or skill can become an editorial instruction | 2c (#115) | `test_editorial_instructions_load_only_from_the_repository_skills` | Built (#115) |
| Budgets, approvals and daily brief unchanged | all | Full unit suite and site e2e on every PR | Ongoing |
