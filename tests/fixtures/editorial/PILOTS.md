# Failed Press pilots kept as regression tests

Every failure found in a Press pilot becomes a test, so it can never pass again unnoticed.

| Date | Pilot | What failed | Test |
|---|---|---|---|
| 3 Dec | HealthOmics note | "anything above 0.0.9" called affected versions safe | `test_replay_the_healthomics_version_range_error` |
| 5 Dec | Press dry run (KEV) | invented due date, version, CVSS; unbacked "confirmed" | `test_press_failed_kev_transcript_is_caught_by_code` |
| 5 Dec | Press dry run, 58/100 | news roundup, copied sentences, LinkedIn "Thesis:" labels | `test_replay_the_58_point_draft_fails_as_a_roundup_with_copied_sentences` |
| 5 Dec | "The Sandbox Mirage" | 568 words, sources cited as bare URLs | `test_pilot_sandbox_mirage_is_short_and_cites_bare_urls` |
| 5 Dec | Groq revision | revision fell to a weaker model and dropped recommendations | `test_revision_stays_on_the_writers_model_across_providers` |
| 5 Dec | Reviewer = writer weights | Cloudflare gpt-oss-120b reviewed Groq gpt-oss-120b | `test_reviewer_never_uses_the_writers_model_even_on_another_provider` |
| 6 Dec | ChatGPT pilot W49 v1 | reviewer outage recorded as an editorial failure | `test_retry_review_repairs_the_first_pilot_record_that_counted_an_outage_as_a_failure` |

New failures: `python -m digest.press_desk regress <issue> --version N` writes `pilots/<issue>-vN.json` (the stored
draft, its evidence and the deterministic findings); `test_every_failed_pilot_fixture_still_fails` replays them all.
