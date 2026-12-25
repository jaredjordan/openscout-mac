# Required verification proposal — not applied

The observed `main` branch had no required checks. This file proposes the settings; it does not change GitHub configuration.

Require the **Required verification** check from the GitHub Actions app on the current PR revision, with the branch up to date before merge. Keep required reviews and explicit administrator/bypass policy. Verify the exact check-run name and app identity from a completed candidate run before applying the rule. No branch protection, merge or release is authorized by this file.

The aggregate job uses `if: always()` and needs all six jobs: macOS core, Linux core, app build, real tools, script oracles and changelog. It fails for canceled, skipped, missing or failed jobs. Superseded workflow cancellation never proves a current candidate passed. New required jobs must be added to both the workflow `needs` list and the validator's required set; mismatch fails closed.

Core verification requires at least 100 executed XCTest cases. Only the RealToolTests suite may skip in platform-neutral core runs, where it lacks configured engines. Real-tool verification requires all eight named integration cases with no skips. Concurrency verification requires the known SharedValue case with no skips and also rejects any failing/skipped case in its output. These are floor requirements, not an exhaustive coverage claim.

SwiftPM's parallel xUnit writer does not encode XCTSkip. The workflow therefore runs verbose XCTest and cross-validates XML case identity with terminal passed/failed/skipped log records. Every XML case needs terminal evidence; zero cases, missing expected real cases, duplicates and unexplained skips fail. `--parallel --num-workers 1` retains real-tool/concurrency XML generation without running their cases concurrently. Logs carry skip reasons.

Every substantive job records checkout SHA, PR head/base, run/attempt, runner image/architecture and command exit codes. Required logs/XML/summaries must exist before the evidence manifest is generated. Artifact upload uses `if: always()` and errors for no files. A canceled job that never acquired a runner will not have artifacts and cannot satisfy the aggregate. Retention is 90 days; a release record must preserve required artifacts before expiry.

The app job compiles unsigned Debug and Release configurations for both arm64 and x86_64 and verifies both slices in the main executable and embedded helper. It does not prove code signing, notarization, helper authorization or ARM runtime behavior. Those remain separate release gates. Homebrew/toolchain versions and logs are retained, but dependency advisories and complete reproducible binary builds remain outside this change.

## CI runner tournament

| Contender | Benefit | Main cost/risk | Decision |
|---|---|---|---|
| Exact-head retry with all gates retained | Least invasive; tests actual candidate | May meet repeated hosted capacity failures | First response to acquisition failure |
| Consolidate hosted macOS jobs | Fewer runner acquisitions | Longer critical path; broader failure blast radius | Consider if repeated capacity failures persist |
| Isolated ephemeral fallback Mac | Controlled availability | Provisioning, isolation and secret handling | Separate reviewed infrastructure decision |

Do not increase test execution timeouts as a claimed cure for runner acquisition failures. Do not use a personal persistent Mac for untrusted PR execution.

Candidate 2 uses a bounded topology experiment: real-tools, then macOS core, then app.
Each downstream job uses `needs` with `if: ${{ !cancelled() }}`, so a predecessor failure
does not suppress independent evidence, while workflow cancellation stops obsolete work.
The aggregate still requires all six successes. Simultaneous Mac acquisition requests
fall from three to one; total acquisitions remain three. The first candidate had the
same two Mac jobs queued while its real-tools job ran, after the two historically failed
acquisition runs. This is a scheduling hypothesis, not a proven capacity fix. Consolidating
all Mac checks on one runner reduces acquisitions further but shares tool state and
enlarges failure scope; reserve it for a later measured comparison. Native fallback
infrastructure remains a separate provisioning decision.

Cancellation semantics: https://docs.github.com/en/actions/reference/workflows-and-actions/expressions
and https://docs.github.com/en/actions/how-tos/write-workflows/choose-what-workflows-do/use-jobs .

Candidate 3's real-tools job again received no runner and was canceled after 15 minutes
and one second. Its later ARM core job passed, showing why this must be distinguished
from a source assertion failure. Candidate 4 therefore uses the independently reviewed
[explicit Intel fallback](remediation/council-runner-fallback-review.md): all three macOS
jobs use `macos-15-intel`, assert x86_64, retain OS/architecture evidence, and keep the six
required job IDs and serial topology. No check is waived. Availability must still be
measured. Native Intel tests and universal compilation do not establish ARM runtime or
macOS 14 coverage on the final workflow revision.

Candidate 5 corrects a missed prerequisite in candidate 4: current Homebrew ClamAV and
XcodeGen metadata contain ARM macOS bottles but no Intel macOS bottles, and Homebrew
classifies Intel macOS as Tier 3. Core tests remain on Intel macOS 15 without installing
Homebrew packages. Real-tools and app use explicit ARM `macos-26` with an `arm64` guard
and matching available bottles. The serial topology, six gate IDs and universal build
checks remain unchanged. A different image label is not evidence of independent capacity.
Final native coverage is complementary (Intel 15 core, ARM 26 tools), not a complete
OS-by-architecture matrix; macOS 14, ARM 15 and signed native release coverage remain open.

## Smoke oracle tournament

| Contender | Positive evidence | Failure mode | Decision |
|---|---|---|---|
| Whole-file grep + unique filename | Matching text exists | Baseline/activity text can pass; FAIL may exit zero | Rejected |
| Structural current-run evidence + cumulative exit status | Matching finding path/hash/time/engine/rule; definitions generation | Still tests Debug local state, not signed Release authenticity | Selected for automated smoke |
| Native signed end-to-end UI/XPC suite | Real user flow and authorization | Requires a Mac and signing setup | Mandatory complementary release evidence |

One implementing agent chose these designs; independent council review is recorded separately. No measured benchmark or multi-model consensus is claimed.

## Sources used for implementation

- Official action v4 refs resolved via GitHub API on December 25, 2026: checkout `11d5960a326750d5838078e36cf38b85af677262`; upload-artifact `ea165f8d65b6e75b540449e92b4886f43607fa02`. Pinning preserves the reviewed major version; existing Node runtime deprecation warnings are not hidden.
- SwiftPM `Sources/Commands/SwiftTestCommand.swift` (official swiftlang/swift-package-manager source): parallel xUnit generation and XCTest terminal output. The selected runner's actual logs remain authoritative for compatibility.
- Before/after script evidence: `docs/remediation/evidence/ci-smoke/`. Synthetic oracle tests do not certify the native app.
