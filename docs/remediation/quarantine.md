# A03: descriptor-based quarantine remediation

Starting revision: `8f4bd00a9b476e432235f266b81bd1f9c459f6c2`.
Implementation status: **fixed awaiting executable verification** until both Linux and macOS CI compile and pass the new tests. No native end-to-end result is implied by code inspection.

## Decision tournament

Criteria: security/correctness 30%, evidence 25%, delivery 20%, operations 15%, reversibility 10%. Scores 1–5 are engineering judgments, not measured security reduction.

| Contender | Security | Evidence | Delivery | Operations | Reversibility | Weighted /100 |
|---|---:|---:|---:|---:|---:|---:|
| More path checks around existing FileManager moves | 2 | 3 | 5 | 5 | 5 | 72 |
| Pinned directory/file descriptors, exclusive rename, recoverable metadata | 4 | 4 | 3 | 4 | 4 | 76 |
| New privileged service and authenticated state | 5 | 2 | 1 | 1 | 2 | 51 |

Selected descriptor approach: it addresses the filesystem safety issue without creating a new privileged attack surface. Root-owned state/authentication is a separate architecture decision; issue #40 remains open. A cross-volume operation fails explicitly instead of introducing an unsafe copy-and-delete fallback.

Winner challenge: no directory/file-descriptor design can make writable state tamper-proof against arbitrary same-UID execution. A source-name change immediately before rename is detected by inode comparison after rename, then rollback is attempted with no overwrite. If the original slot has become occupied, the unexpected moved entry is retained in the owner-only transaction folder and an error is returned. The operation does not silently claim success or recursively erase it. This is a conservative containment behavior, not proof that every same-user race is impossible.

## Implemented invariants

- All path components are opened with `O_DIRECTORY | O_NOFOLLOW`. Standard macOS root-owned `/tmp`, `/var`, `/etc` aliases are explicitly canonicalized to `/private`; lower user-controlled aliases are refused.
- Source/payload is opened with `O_NOFOLLOW | O_NONBLOCK`, checked with `fstat`, and hashed through that descriptor. A FIFO never blocks the helper waiting for a writer.
- New findings that carry a SHA-256 must still match the bytes being acted on. Legacy/hashless findings retain compatibility; they cannot supply stale-hash binding that was never recorded.
- Source hard links are refused. New records include device/inode; restoration refuses a different inode even if its bytes match.
- Permission changes use `fchmod` against the pinned file. Quarantine strips execution before publishing a payload name. Failure before moving restores the pinned source's ordinary permissions.
- Source and destination moves use `renameatx_np(RENAME_EXCL)` on macOS and `renameat2(RENAME_NOREPLACE)` on Linux. An occupied file, directory or dangling symlink is never overwritten. Cross-device errors remain errors with the original content retained.
- Records are written exclusively, flushed before the move, and bounded on read. Record UUID must match its directory; paths must be absolute without dot traversal or NUL; permission restoration only accepts ordinary `0...0777` bits. The API does not grant setuid/setgid/sticky bits from JSON.
- Restore writes `restore.pending` before moving. On a retry after rename, it may finish only if the pending ID, stored device/inode and payload hash identify the destination. A same-content unrelated file is refused.
- Failed operations retain their journal/payload. Cleanup removes only recognized metadata and attempts a nonrecursive directory removal; unexpected entries are retained.
- On reopen, a pre-move journal with no payload/no restore marker restores source permissions only after single-link device/inode/hash validation. Unresolved valid journals remain visible and restore can retry the same guarded recovery. Pending restores remain reviewable/retryable.

## Regression evidence contract

`AuditQuarantineBaselineTests.swift` uses only the old public API and must be replayed unchanged against the starting SHA. Expected failures are behavioral assertions with these markers:

| Method | Baseline failure marker | Fixed expectation |
|---|---|---|
| `testStaleFindingCannotMoveChangedBytes` | `AUDIT_A03_STALE` | Refuse move; replacement stays intact |
| `testRecordIdentifierMustMatchItsDirectory` | `AUDIT_A03_RECORD_ID` | Refuse mismatched record; payload remains quarantined |
| `testRecordCannotRestoreSpecialPermissionBits` | `AUDIT_A03_PERMISSIONS` | Refuse metadata requesting special bits |

`QuarantineSafetyTests` adds dangling destinations, source-parent/payload/root symlinks, hard links, recovery after a simulated rename-stage interruption, and refusal to recover onto an unrelated same-content inode. The existing round-trip/permissions/tampered-payload/missing-source tests must also remain green. Independent council review added three further regression tests: crash after source chmod before rename, oversized metadata refusal before source mutation, and hard-link refusal during post-rename recovery.

The local workspace has no Swift compiler; no Swift test results were fabricated. The parent CI evidence packet records actual compiler/runtime results when available. These tests do not require real malware or user data.

## Remaining scope and conservative behavior

- Authenticated state and helper-only key access are not implemented. Records remain writable by the same user; this does not close #40.
- Existing records lack inode metadata and cannot use post-rename crash recovery. Ordinary hash-checked restore remains supported.
- A missing/renamed original parent directory is refused. Restore does not recreate path components through uncertain state; the user can recreate the intended directory then retry.
- Cross-volume quarantine is explicitly unsupported in this change. No delete-after-copy fallback exists.
- Directory fsync and exclusive-rename support need real macOS filesystem validation. Unsupported operations fail closed.
- Faults between every filesystem call and adversarial concurrent mutation still need dedicated macOS fault-injection tests; the recovery tests simulate key persistent states, not a full power-loss harness.
- If a same-user actor moves or modifies the authorized inode itself, descriptor safety alone cannot provide isolation. The retained record allows diagnosis; a privileged boundary is a different decision.

## Council remediation

The independent coverage/liveness reviewer identified QR1 (pre-move chmod crash), QR2 (writer/reader metadata size mismatch), and QR3 (missing hard-link check during recovery). Source fixes and dedicated tests are present; executable CI verification is still required. These findings are not counted as independently approved until the reviewer confirms their dispositions.
