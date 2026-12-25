# Native release evidence — remains required

This change set does not sign, notarize, deploy or install a privileged service. Unsigned Debug
and Release builds prove compilation only. The real-tools job tests ClamAV/codesign fixtures;
it does not authenticate an OpenScout release candidate.

Run `bash scripts/verify-release.sh /path/OpenScout.app EXPECTED_TEAM_ID` on the final, already
signed/notarized artifact. Retain the full log, artifact digest, source commit, toolchain,
macOS version/architecture, identity and entitlement inventory. Never store signing keys.

| Gate | Positive control | Negative control / failure evidence |
| --- | --- | --- |
| XPC client authorization | Correct team and app identifier can call status and a disposable action | Wrong team/identifier, unsigned and Release missing team are refused without side effects |
| Helper identity | App connects to the expected embedded signed helper | Unexpected service identity is refused or explicitly recorded as unresolved |
| Registration lifecycle | Clean install, authorized Login Items enable, update and uninstall | Denied/revoked registration, helper death and failed upgrade do not retain healthy status |
| Full Disk Access | Grant detected in the helper process | Denied, revoked and unknown access stay visible as incomplete coverage |
| Notification actions | Harmless finding Quarantine and Review work | Invalid/stale finding IDs do not move unrelated files |
| Quarantine/restore | Bytes/permissions survive a round trip | Stale evidence, symlink/parent changes, occupied destination, changed record, cross-volume and crash fail safely |
| Liveness | Status and startup detection meet documented latency during scans/updates | Slow tools, dropped events, sleep/wake, stop/pause and helper restart preserve coverage state |
| Native UI | Before/after video of the changed status and confirmations | Cancel does not act; VoiceOver and menu glyphs remain distinguishable |
| Support matrix | Each claimed OS and architecture is exercised | Missing macOS 14 / Intel results restrict claims; macOS 15 ARM alone is insufficient |

Record PASS, FAIL or BLOCKED per gate; an unsigned build or mocked test cannot substitute for
these observations. Native SwiftUI tests require native automation/capture, not Playwright.
Use only a disposable test account and harmless fixtures. Do not execute this checklist on
the user's daily environment without the needed authorization.

## Deferred architecture and policy decisions

- Issue #40 remains open. Current user-owned data, Homebrew tools and an unprivileged helper
  do not establish same-user tamper resistance. Filesystem safety is a separate invariant.
- A key in a user-owned 0600 file is not helper-only. Any future authenticated-state design
  must demonstrate a platform access boundary, authorized mutations, replay and recovery.
- Bundled engines require provenance, license review, runtime verification and an update
  strategy. The subprocess boundary alone is not a redistribution-compliance determination.
- ADR 0005's installed-app corpus may include real detections. Changing update rejection
  into reviewable promotion requires product/security agreement and fixtures for true and
  false positives; this branch does not silently approve that policy.
- ADR 0006's team/identifier approval still excludes interpreter scripts, unresolved
  BundleProgram and same-signer rollback. Do not call that approval exact-byte-only.
- ZIP inspection is bounded metadata checking, not archive-content validation. Malformed,
  truncated/count-mismatched and ambiguous empty directories now require review. Nested
  archives, misleading declared lengths and unrecognized formats remain engine limitations.

## Architecture tournament

Criteria: security/correctness 30%, evidence 25%, delivery 20%, operational simplicity 15%,
reversibility 10%; 1–5 ordinal judgments, not measured risk reductions.

| Option | Weighted score /100 | Decision |
| --- | ---: | --- |
| Retry CI and documentation only | 58 | Insufficient: leaves correctness and filesystem defects |
| Bounded current-architecture repairs | 81 | Immediate implementation path; issue #40 remains open |
| Minimal privileged boundary now | 63 | Future contender if same-user resilience is a hard requirement |
| Endpoint Security redesign now | 51 | Entitlement/lifecycle and larger attack-surface review needed |

Winner challenge: the selected option cannot satisfy same-user tamper-resistant release
claims. If that claim is required, release remains HOLD regardless of weighted score.
