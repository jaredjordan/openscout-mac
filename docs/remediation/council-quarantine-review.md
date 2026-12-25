# Independent council review: A03 quarantine safety

Reviewer: coverage/liveness agent, reviewing the quarantine agent's implementation. This is an independent source review, not self-approval of the reviewer's coverage changes. Reviewed on December 25, 2026. No Swift compiler is available in this local executor; compilation and runtime results are deliberately not claimed.

## Disposition

Three concrete correctness blockers were raised and corrected in the reviewed source. The revised patch is ready for CI verification; this does not establish release approval or resolve issue #40's same-user trust boundary. Linux core tests, macOS core tests, and native fault/race checks remain required evidence.

| Finding | Original failure | Revised behavior and test | Review result |
| --- | --- | --- | --- |
| QR1, high | A crash after source chmod but before quarantine rename left the original file at mode 0400 with a journal hidden from the record list. A rollback chmod failure was ignored. | `recoverInterruptedQuarantines` restores permissions only for the recorded device/inode, matching bytes, a single link, and a verified original name. Incomplete valid journals stay visible; explicit restore can recover the same state. Rollback chmod errors are explicit. `testReopenRecoversCrashBeforeQuarantineRename` constructs the interrupted state and checks bytes, permissions, and journal cleanup. | Corrected in source; runtime proof pending. |
| QR2, high | Journal writing had no size limit, while reading rejected records over 1 MiB. A large finding could move a user file into a record that could no longer be listed/restored. | `writeNew` rejects metadata over the reader's 1 MiB bound before source chmod/rename. `testOversizedRecordIsRejectedBeforeMovingSource` checks the file and mode remain unchanged. An empty item directory may remain, which does not lose user bytes. | Corrected in source; runtime proof pending. |
| QR3, high | Interrupted-restore recovery omitted the ordinary restore path's hard-link check, so retry could change permissions on another name linked after the interrupted rename. | Recovery now requires `st_nlink == 1`; constructor recovery also applies this check. `testRecoveryRefusesNewHardLinkWithoutChangingPermissions` checks both names remain at mode 0400. | Corrected in source; runtime proof pending. |

## Reviewed safeguards

`Quarantine.swift` binds findings with supplied SHA-256 evidence to the actual pinned source bytes, checks inode/name identity, validates record IDs, bounds ordinary permission bits, rejects symlink traversal, and uses descriptor-relative exclusive rename. Restore refuses occupied and dangling-link destinations. Errors retain payloads/journals rather than recursively deleting a potentially unique user copy. Cross-volume moves fail explicitly. The tests also cover a substituted payload symlink, pre-existing source hard links, a symlinked quarantine root, an interrupted restore, and identical bytes at an unrelated inode.

`AuditQuarantineBaselineTests.swift` uses the existing public API to demonstrate stale-evidence, mismatched-record-ID, and special-permission-bit failures on the audited baseline. The required proof is the expected assertion failure on baseline and a pass on the candidate; a build/setup failure is not baseline proof.

## Remaining evidence and limits

1. Compile and run the full core suite on both supported platforms. In particular, verify the Linux `renameat2` symbol bridge, Darwin `renameatx_np` call, platform `stat` field conversions, descriptor enumeration, and directory fsync behavior. Static inspection alone cannot establish those ABI/runtime properties.
2. The recovery tests synthesize durable filesystem states; they do not kill a process at every transaction boundary or simulate failed fsync/rename/chmod. Add native fault injection or a subprocess interruption harness before claiming comprehensive crash safety. Check original bytes, final mode, visible journal state, and ability to retry at each boundary.
3. A directory renamed after its descriptor is opened remains pinned to that directory. No user-symlink redirection occurs, but the stored textual `originalPath` may no longer describe the restored location. Deterministic parent-rename-at-boundary tests are still absent. Treat this as a remaining path-semantics limitation, not evidence that the descriptor follows the renamed path text.
4. Existing tests reject hard links already present at inspection. They do not prove resistance to a same-user adversary adding a link or modifying bytes between all checks and mutations. The patch explicitly does not establish isolation from the same UID; issue #40 requires a separate trust-boundary decision.
5. Legacy records can lack device/inode identity, and callers may supply findings without SHA evidence. Compatibility retains those paths; they must not be described as equivalent to newly recorded identity-bound evidence.

## Decision tournament

The narrow repairs beat both alternatives for this branch: leaving the three concrete failures unchanged fails the data-preservation gate; replacing the whole quarantine boundary in this patch would add unreviewed privileged design and migration risk. Selected: retain the descriptor-based transaction, fix the demonstrated recovery/metadata asymmetries, and gate stronger claims on explicit native evidence. Same-user tamper resistance remains a separate architecture task.
