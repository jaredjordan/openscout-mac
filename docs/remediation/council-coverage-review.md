# Independent council review of coverage and liveness

Reviewer: CI/smoke implementation agent, reviewing the coverage author's changes. This is independent agent review within the same model family, not multi-model consensus. This document does not approve the reviewer's own CI or smoke implementation. Reviewed source hashes are recorded in `evidence/council-coverage/source-manifest.json`.

## Finding and disposition

**CC01 — High: startup directory failures were silently treated as recovery. Fixed in reviewed source; native execution pending.** The initial implementation cleared `startup-gap` after `StartupItemScanner.scan`, while that scanner silently skipped a failed directory listing. A permissions failure could therefore erase a prior monitoring gap and replace the baseline with a partial result.

The revised scanner explicitly records failed directory reads and non-directory roots in `directoryProblems`. Optional absence is narrowly limited to known absent-file Cocoa errors and only for explicitly optional roots. The helper retains baseline entries under failed roots and for unreadable plists, and clears the directory gap only when all required directory reads complete. Path retention uses component-boundary matching, so `/Library/LaunchAgents-other` is not accidentally retained for `/Library/LaunchAgents`. Initial startup scanning also exposes directory problems.

The three new `StartupCoverageTests` cover missing required roots, explicitly optional absence, and optional roots that are files. They are useful source-level regression cases, but have not been run in this Linux workspace because no Swift compiler is available. A native permission-denied case and helper-level baseline-retention/recovery case remain required verification evidence.

**CC02 — New loss during recovery could be erased by the older scan. Fixed in revised source; new Swift tests pending CI.** `RecoveryProblems` assigns a fresh UUID on every recorded problem, including repeated identical messages. Both startup and download checks capture the corresponding generation before enumeration, and successful recovery clears that key only if its generation is unchanged. The compare-and-clear occurs under one lock. An event arriving after capture cannot be removed by the older scan; an event arriving after a successful clear records a new visible entry. A startup recovery cannot remove download or monitor failures. Three deterministic `RecoveryProblemsTests` exercise these sequences, including an initially healthy scan receiving a loss event. Download recovery remains conditional on a full rescan with complete engine and enumeration coverage.

**CC03 — Download failure publication could race a scan's recovery commit. Fixed in revised source; new Swift tests pending CI.** The final patch replaces the separately locked failure timestamp with `PersistedState.downloadFailureGeneration`. Every new download failure advances that generation in the same `StateStore.update` that publishes its problems. A scheduled/manual scan captures the generation before enumeration; its completion compares against the current generation and clears problems within one serialized state mutation. The full Downloads rescan uses the same atomic boundary. There is no intervening snapshot-to-mutation window in which a newer published failure can be erased. Missing generations decode as nil for older state, and the first new failure invalidates an older nil capture. `DownloadRecoveryGenerationTests` exercises the intervening-publication sequence and rejects incomplete/error recovery. The older timestamp helper remains for existing API tests but is no longer used for production recovery.

## Wider review

- Separate bounded startup and download workers remove download scanning from the startup work queue. Overflow requests a complete rescan; execution occurs outside the queue-state lock. Initialization precedes watcher callbacks. This supports the design but does not prove the ten-second startup latency target under load.
- FSEvents dropped-event flags request rescans. Creation/start/root-change failures remain distinct persistent monitor problems; a successful directory scan does not remove those monitor failures.
- Download failures persist across a later successful individual-file scan. Only a successful complete rescan clears their accumulated problems. Scheduled scan timestamps advance only after complete coverage; incomplete enumeration, engine failures, skips and interruption remain visible.
- Status reads a cached definition summary instead of holding the state lock while waiting on definition validation. Unknown Full Disk Access and persistence failures prevent a healthy status.
- Individual unreadable startup plists retain baseline entries and continue through the existing finding/explicit-Allow policy. `directoriesComplete` deliberately means directory enumeration completeness, not that every plist has been verified. Product claims must preserve that distinction.

## Verification and remaining gates

After the root author's dependency-manifest change, reran `tests/ScriptTests`: **17 passed**; `tests/python`: **7 passed**. Syntax checks passed for smoke, baseline replay and release verification scripts. These are script-level results, not Swift or macOS runtime evidence. The later CI baseline-parser correction is this reviewer's implementation and requires a different council reviewer; it is not approved by this document.

No additional source blocker was identified in this review. Proceed with compilation and tests on the isolated branch. Before merge/release consideration, require exact-revision successful Linux/macOS test evidence, permission-denied and recovered startup enumeration evidence, retained baseline validation, dropped-event recovery, status responsiveness during definition updates, and startup detection latency under a blocked download scan. CC02 closes the identified source race; native status sampling still needs to verify integration with actual event loss.

**Disposition: conditional source approval for CI execution only. No merge or deployment approval.**
