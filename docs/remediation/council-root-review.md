# Independent council review of root-owned remediation

Reviewer: quarantine implementation agent, reviewing **other authors' code only**. This is an independent agent review using the same model family, not independent multi-model consensus. The reviewer does not approve its own A03 implementation here.

Scope: ArchiveInspector/Engines archive changes, ArchiveCoverageRegressionTests, baseline replay scripts/parser/tests, and the read-only release verification script. Reviewed content hashes are retained in `evidence/council-root/source-manifest.json`; source revision before changes is `8f4bd00a9b476e432235f266b81bd1f9c459f6c2`.

## Findings and dispositions

| ID | Severity | Finding | Author response / disposition |
|---|---|---|---|
| CR01 | High evidence-integrity | Baseline replay reused an output directory and could consume an old XML report after a new compile/setup failure. The checker accepted an expected assertion marker without tying report freshness to the invocation. | Fixed in reviewed source: every invocation uses a new mktemp output directory; the checker refuses a report older than its manifest; `test_rejects_stale_report_after_setup_failure` passes. This closes the observed stale-file path; actual Swift replay still needs CI. |
| CR02 | Medium correctness | Recognized truncated ZIP files (local ZIP header but no usable end record) still became `notIdentified`, which did not count as incomplete coverage. | Fixed in reviewed source: initial ZIP local/end/ZIP64 signatures are recognized; unavailable/truncated directory paths for those return incomplete. Added baseline-compatible regression coverage. Swift execution pending; no claim that every archive format or nested/lying directory case is solved. |
| CR03 | Release gate remains unverified | A correct code-signing team/identifier does not prove the embedded helper's `OpenScoutTeamID` setting is present and correct. A signed helper built with an absent/wrong setting may deny the legitimate app. | Retained as an explicit native XPC/release metadata gate. The script only claims artifact identity/hardened-runtime/Gatekeeper/ticket checks and explicitly leaves native XPC separate. Must not be presented as complete release readiness. |

An initial suspicion about `codesign -R="..."` syntax was checked against Apple's TN2206 and withdrawn: the equals sign denotes inline requirement text and the syntax is documented. No unnecessary change was requested on that basis.

## Checks performed

- Ran `python3 -m unittest discover -s tests/python -v`: **7 tests passed**, covering successful assertion-before/same-cases-after evidence, missing reports, stale reports, zero tests, unrelated failures, candidate skips and a changed testcase set. Log retained at `evidence/council-root/python-test-review.txt`.
- Ran `bash -n scripts/verify-baseline-regressions.sh scripts/verify-release.sh`: passed.
- Inspected marker derivation and immutable test-copy behavior. Baseline must fail for the marked assertion, not a compiler error; candidate must execute exactly the same testcase identities. The real Swift XML producer remains a CI validation dependency.
- Inspected archive bound arithmetic and positive small-archive control. No native or Swift runtime was available in this workspace, so these are source conclusions pending executable CI.
- Checked the release script is read-only: it does not sign, submit to Apple, register a helper, install software or publish a release. The valid team parameter and independent helper identity check are useful but not a native authorization test.

## Recommendation

Proceed with the isolated candidate branch for compiler/test execution. **Do not merge or release on this review alone.** CR01 has executable parser-level retest evidence; CR02 awaits Swift CI; CR03 remains a required native release gate. Signed runtime/XPC tests, complete archive coverage and independent platform behavior remain unverified.

Primary syntax reference: https://developer.apple.com/library/archive/technotes/tn2206/_index.html (Code Requirements section).

## Follow-up: real SwiftPM evidence parser and macOS job scheduling

This follow-up reviews ci_smoke's parser correction and root's narrow workflow change. It supersedes the earlier parser-only seven-test result above. It does not approve the reviewer's own quarantine implementation.

The first candidate baseline artifact contained 12 executed cases, 11 failed cases and 14 marked assertion lines. SwiftPM emitted generic `<failure message="failure">` XML without assertion text. The previous checker therefore rejected actual regression failures. Accepting generic XML alone would be equally wrong: the corrected checker correlates XML identity/outcome with the corresponding terminal XCTest outcome and marked assertion.

| ID | Finding | Disposition |
|---|---|---|
| CR04 | Global marker presence and equal before/after testcase sets could accept an omitted positive control in both phases, or a marker assigned to the wrong testcase. Independently reproduced with a one-case synthetic report. | Fixed: manifest now derives all expected testcase identities and per-case markers from the exact copied source, including the unmarked archive control. Both phases require that exact set; terminal markers must belong to their case. |
| CR05 | Rich XML failures still accepted another case's marker while the matching terminal case carried the correct marker. Independently reproduced by modifying the real fixture's stale-finding XML to contain the record-ID marker. | Fixed: non-generic XML markers must belong to the corresponding case and appear in that case's terminal assertions. The real generic SwiftPM format remains supported. |

Independent retest:

- `python3 -m unittest discover -s tests/python -v`: **21 tests passed**. Full output: `evidence/council-root/python-parser-retest.txt`.
- `python3 docs/remediation/evidence/council-root/parser-mutation-review.py`: authentic captured 12-case baseline accepted; seven invalid mutations rejected (omitted control, swapped terminal markers, compile error with valid XML, terminal-only skip, mismatched rich XML marker, stale XML, stale log). Replayable review script and result JSON are alongside this report's evidence. This is parser testing against a fixture, not new Swift execution.
- All three copied test source SHA-256 values match the captured fixture manifest. The corrected `expected_cases` contract is an explicitly documented augmentation; original XML and extracted terminal assertion/outcome lines are not represented as a new CI run.
- Shell syntax checks for baseline replay and release verifier passed. Source review finds no remaining blocker to rerunning the candidate CI. Actual candidate before/after execution and native gates still require their own successful evidence.

The workflow change adds only `core-macos: needs: real-tools`, `app: needs: core-macos`, and `if: ${{ !cancelled() }}` on those downstream jobs. The aggregate still requires all six jobs to succeed and retains `always()`. Ordinary predecessor failure can therefore continue collecting independent evidence, while a canceled/superseded workflow stops acquiring additional macOS runners. No verification gate was removed.

Tournament: serialization wins this candidate's narrow change scope over consolidation because it preserves job isolation and existing evidence names. It reduces simultaneous macOS acquisition requests from three to one, **not total allocations**; the longer critical path and a blocked first acquisition can delay all macOS checks. Consolidating on one runner would reduce allocations but also change toolchain/state isolation and increase rewrite scope. Treat serialization as a scheduling experiment, not a proven capacity fix. GitHub documents the relevant status-function behavior at https://docs.github.com/en/actions/reference/workflows-and-actions/expressions and job dependency behavior at https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-jobs .
