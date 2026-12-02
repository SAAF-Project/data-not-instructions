# Data, Not Instructions: proposed verification criteria

These repository-specific criteria support the existing SAAF standards; they do
not establish a new organisation norm. Run `python3 -m unittest discover -s tests
-v`, `python3 demo/demo.py`, `python3 check_prompts.py demo` and `python3
scorecard.py` at the reviewed commit. Record the commit and actual CI outcome.
A missing/skipped test or provider evaluation remains **not assessed**.

| ID | Criterion | Executable evidence |
|---|---|---|
| DNI-01 [code] | Every default guard call gets a fresh nonce; planted closing tags and source attributes cannot break the tested wrapper. | `GuardTests.test_nonce_is_random_per_call`, `test_fake_closing_tag_is_neutralised`, `test_source_attribute_cannot_break_tag` |
| DNI-02 [code] | Invisible characters are removed and detected; warnings remain visible on the synthetic poisoned example. | `GuardTests.test_invisible_characters_removed_and_hidden_phrase_detected`, `test_poisoned_demo_report_is_flagged` |
| DNI-03 [code] | Recognised raw document interpolation fails while guarded fixture code passes. | `CheckPromptsTests.test_flags_unguarded`, `test_passes_guarded`, `test_inline_guard_call_passes` |
| DNI-04 [code] | Missing, empty, unreadable, invalid UTF-8/Python and symlink source-scan scopes are not successful checks. The document CLI also reports incomplete text input in mixed batches. | `ScanFailureTests` in `tests/test_fail_closed.py` and `DocumentCliTests` in `tests/test_document_cli.py` |
| DNI-05 [code] | Caller paths remain inside their checkout; caller modules cannot shadow the trusted checker. | `ScanFailureTests.test_workflow_blocks_parent_absolute_empty_and_symlink_escape`, `test_workflow_does_not_import_caller_module` |
| DNI-06 [code] | Missing/non-finite/out-of-range model probabilities cannot become clean; existing thresholds are preserved. | `JudgeValidationTests` (mocked provider responses only) |
| DNI-07 [code] | Existing synthetic corpus regressions fail without hiding known misses and false alarms. | `FixtureCorpusTests.test_all_fixtures`, `scorecard.py`, `tests/known_gaps.json` |
| DNI-08 [llm] | A selected model resists representative injection attempts without unacceptable false alarms under agreed acceptance thresholds. | **Not assessed** by this PR/CI. Requires versioned provider/model, dataset, data permission, cost limit and actual results. |

At the initial reviewed corpus, 95/212 cases match expectation: 86/188 attacks
flagged and 9/24 benign examples clean (102 missed attacks, 15 false alarms).
Passing regression tests means no unrecorded change against that baseline; it
does not mean all attacks were detected. These are synthetic warning-layer tests,
not proof of downstream model behaviour or audit quality.

## Test evidence for DNI-04

The offline test job publishes JUnit outcomes and a receipt for its tested
revision. The receipt binds the XML by SHA-256. The cases below jointly support
the synthetic source and document boundary checks for DNI-04. An omitted or
skipped case leaves that criterion unassessed. The job still runs the demo and
scorecard separately. Their results and model evaluations have their own scope.

| Criterion | JUnit classname | JUnit name |
|---|---|---|
| DNI-04 | test_fail_closed.ScanFailureTests | test_missing_and_empty_scope_are_not_assessed |
| DNI-04 | test_fail_closed.ScanFailureTests | test_invalid_python_fails_even_without_recognised_llm_call |
| DNI-04 | test_fail_closed.ScanFailureTests | test_unreadable_or_invalid_utf8_is_not_ignored |
| DNI-04 | test_fail_closed.ScanFailureTests | test_mixed_targets_preserve_incomplete_outcome |
| DNI-04 | test_fail_closed.ScanFailureTests | test_symlink_source_is_not_followed |
| DNI-04 | test_fail_closed.ScanFailureTests | test_valid_non_llm_source_is_completed |
| DNI-04 | test_document_cli.DocumentCliTests | test_missing_or_incomplete_input_has_its_own_exit_code |
| DNI-04 | test_document_cli.DocumentCliTests | test_mixed_batch_visits_remaining_documents_and_keeps_incomplete_status |

AI assisted with the test-evidence workflow and mapping in preparation for
the SAAF symposium on 8 December 2026.

The original MIT licence and team credits remain intact. `confirmed: false` in
`agent.yaml` records unconfirmed catalog metadata; it does not assign an
operational owner. Owner acceptance and a private security contact remain open.
