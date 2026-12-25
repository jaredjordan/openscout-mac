# Coverage, liveness and durable allow decisions

Scope: A04 and focused A05/A09 repairs on the PR #39 audit baseline `8f4bd00a9b476e432235f266b81bd1f9c459f6c2`. The implementer is one council member; this file is not independent approval.

## Implemented

- `ScanReport.isClean` requires complete coverage; skipped inputs cannot mean clean. Attempted and conservatively completed counts are distinct.
- `ScanFileEnumerator` retains path/reason evidence for failed roots, traversal and property reads. Intentional exclusions and absent optional account folders are recorded separately. Cancellation cannot become an empty successful enumeration.
- The helper stores `lastScanCoverage`, counts, exclusions and per-path gaps. A skipped/error/canceled run does not advance successful scan timestamps or clear earlier coverage failures. A later clean download does not erase an earlier failure.
- Unknown Full Disk Access remains `nil` in status, with an explanatory problem and an unprotected mark. Unknown is not rewritten to denied.
- Startup directory-read failures are retained separately from malformed plists; inaccessible roots do not clear missed-event health or erase that root's baseline. Only explicitly optional absent standard roots are excluded.
- Startup checks and download scans use separate bounded, coalescing workers. Pending-path overflow becomes an immediate degraded-health signal and a full Downloads rescan, rather than unbounded queuing or silent loss.
- FSEvents creation/start failures are surfaced. Dropped/wrapped/rescan events trigger rechecks. A changed watched root remains degraded until monitoring is restarted.
- Recovery captures each channel's problem generation before scanning. A later event loss, even with identical message text, survives completion of the older scan; only a subsequent complete scan can clear it. Monitor failures use separate keys and are not cleared by scan recovery.
- Download scan failures publish a persisted optional generation alongside their problems in one StateStore update. Full/download recovery compares and clears at that same state boundary, so a failure arriving between scan completion and its state write cannot be erased by a stale timestamp snapshot.
- Status reads a short cached definitions view, not `DefinitionStore.heldInstall` under the StateStore queue. Long definition validation no longer enters that direct lock dependency from status.
- Allow/revoke publish in-memory changes only after their atomic file write succeeds.
- Additive saved-state fields decode with defaults; unreadable/malformed original state is preserved rather than automatically overwritten. Persistence failures stay visible in protection problems. Encoder/decoder instances are no longer shared across call threads.

## Decision comparison

Same criteria as the parent tournament: security/correctness 30%, evidence 25%, delivery 20%, operations 15%, reversibility 10%. Ordinal 1–5 scores are judgments, not measured performance.

| Choice | Security | Evidence | Delivery | Operations | Reversibility | Weighted /100 | Decision |
|---|---:|---:|---:|---:|---:|---:|---|
| Log skip counts only | 1 | 2 | 5 | 5 | 5 | 61 | Reject: does not repair reassuring status |
| Persist coverage, fail incomplete status, focused workers/snapshots | 4 | 4 | 4 | 4 | 5 | 82 | Select for bounded remediation |
| Rewrite helper as actors plus immutable generations now | 5 | 3 | 1 | 2 | 2 | 59 | Defer larger change until native integration tests exist |

Winner challenge: retained gaps can keep the mark degraded until complete recovery; this is intentional, but native UX needs validation. Separate queues prevent a long download directly serializing startup work; they do not prove a 10-second startup latency under all loads. The cache removes a direct definitions-lock wait, not every filesystem or state-write source of latency.

## Before/after evidence

`CoverageRegressionTests` uses only the baseline API. The exact same tests are intended for baseline and repaired source:

| Test | Expected baseline failure marker | Expected fixed result |
|---|---|---|
| testSkippedFilesCannotBeReportedClean | AUDIT_A04_SKIPPED | Pass |
| testUnknownDiskAccessCannotClaimAllClear | AUDIT_A04_FDA_UNKNOWN | Pass, with FDA still nil |
| testFailedAllowWriteDoesNotAuthorizeInMemory | AUDIT_A09_ALLOW_WRITE | Pass, no in-memory authorization |
| testFailedRevokeWritePreservesPreviouslySavedAllow | AUDIT_A09_REVOKE_WRITE | Pass, saved authorization retained after failed revoke |

`ScanCoverageTests` adds missing required root, explicit exclusion, absent optional root, interrupted coverage and enumeration cancellation checks. `CoalescingWorkTests` blocks a download worker while verifying an independent startup worker runs, and saturates a pending queue to verify one rescan plus an immediate health callback.

`RecoveryProblemsTests` deterministically interleaves a scan-generation capture, a newer loss, and the older completion for both channels. It also checks a loss during an initially healthy scan and isolation of monitor/other-channel errors. These tests do not replace native FSEvents callback integration evidence.

`DownloadRecoveryGenerationTests` publishes a newer download failure between scan start and its completion mutation, then verifies that the original recovery token cannot clear that failure. It covers complete/incomplete scans and optional-generation migration decisions; native persisted-state migration remains a separate gate.

Local `git diff --check` passed. This workspace has no Swift compiler or macOS runtime, so **Swift and native behavioral verification are BLOCKED locally**. The root task's CI replay must establish the actual failing-before/passing-after result; this file deliberately does not claim it has run. Native helper state migration/write-failure and FSEvents tests remain required even after core unit tests pass.

## Remaining gates and limitations

- Immutable definition generation per scan and matching evidence version are not implemented in this focused change. Scans still use the mutable current-directory path; A09 remains open for that subfinding.
- The definition store still holds a lock during corpus validation; the status path avoids it through a cache. Other definition-store consumers can still wait.
- Saved-state changes are not covered by a package test target for the helper yet. Require older-state fixtures, malformed state preservation, write failure and restart tests on macOS.
- Monitoring startup failures require a restart, with a persistent visible problem. Automated restart/backoff is not implemented.
- Startup signature checks themselves can be slow; separated/coalesced queues are not measured latency certification. Full native slow-engine, event-overflow, FDA, stop/pause and XPC polling recordings remain release gates.
- Same-user tampering, engine identity, cryptographic state authentication and privileged ownership remain under issue #40; no closure is claimed.
