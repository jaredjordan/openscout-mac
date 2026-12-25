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
