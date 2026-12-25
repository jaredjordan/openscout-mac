# Independent review: incremental CI command output

Reviewer: quarantine agent, reviewing root-owned evidence capture and regression test. No implementation changes were made by the reviewer. This is independent-agent review within the same model family, not multi-model consensus.

**Verdict: no source-review blocker to executing candidate 6.** The change repairs an independently reproduced buffering defect; it does not relax process success or any required CI gate.

## Exact change and limits

`capture` replaces buffered `read(65536)` with `read1(65536)` and flushes the log after each available chunk. The command's argument vector, merged stderr, `process.wait()`, recorded exit status and returned failure code are unchanged. A short flushed child message can now be observed in the evidence file while the child remains running, rather than waiting for a full buffer or EOF.

This establishes incremental visibility to readers. It does not add `fsync`, power-loss durability, process-group cancellation to the production helper, or a guarantee that GitHub uploads artifacts after every cancellation. A previously empty interrupted install log is not by itself proof that the underlying installer failed or produced no output.

## Independent before/after execution

Baseline helper extracted from exact candidate 5 commit `92408d6cf9b696817f28edde27c0c044b69f8da1`. The reviewer copied the final test bytes unchanged into two isolated temporary directory trees, one with that baseline helper and one with the revised helper. The working helper was never reverted.

- Before: one actual assertion failure, marker `AUDIT_CI_STREAM`, with the fixture still running. No setup error was accepted as evidence.
- After: the identical test passed and checked the final command exit status, logged marker and emitted marker.
- The full 18 CI/smoke tests and 21 baseline-parser tests passed independently. The existing capture test still verifies that a child exiting 7 leaves status 7 in both the wrapper return and JSON evidence.

The reviewer identified an initially unbounded cleanup call after killing only the wrapper. Root corrected the test to create a new process session, kill the entire process group on timeout, and use a second bounded `communicate(timeout=5)`. Setup polling is bounded at five seconds, evidence polling at two seconds, cleanup at five plus five seconds, and the child also has a fifteen-second deadline. The paired replay above uses these final cleanup bytes in both phases. This POSIX process-group fixture targets the Linux/macOS CI platforms.

Evidence under `evidence/ci-stream/`:

- `council-before.txt` and refreshed `before.log`: final-test baseline assertion failure.
- `council-after.txt`: the same final test against the repaired helper.
- `council-paired-receipt.json`: exact baseline revision, identical test digests, helper and output digests.
- `council-script-tests.txt` and `council-parser-tests.txt`: independent complete Python test results.

Reviewed SHA-256 values:

| Source | SHA-256 |
|---|---|
| Baseline `scripts/ci-evidence.py` | `aa57a3de37361ad20a7eefeb00da9f0187c685782b54afaa2849f5174581af01` |
| Revised `scripts/ci-evidence.py` | `4f8765d4942f6a8e819652ff401c2a3df922b836595f88365b5a9a593c2648f6` |
| Final `tests/ScriptTests/test_live_capture.py` | `d86938fea174ce3df4615f9072f5b4ed1e46a18b63fbd72c07fc7e21fc6e1d3d` |

No workflow or app code changed in this fix. Exact candidate CI still determines the final runtime verdict; local Python evidence is not macOS app or release verification.
