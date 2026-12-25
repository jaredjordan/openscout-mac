# Independent runner fallback tournament

Decision context: root reports candidate 2 Linux core and paired baseline replay passed, while the first serialized macOS job remains queued without assigned steps at roughly five minutes. Prior acquisition failures occurred around fifteen minutes. These are observations supplied by the coordinating agent, not proof of a provider-wide outage or a guaranteed acquisition timeout.

Recommendation: prepare a clearly labeled Intel fallback now, but give this first serialized ARM acquisition one bounded opportunity through the previously observed failure window (or its earlier terminal infrastructure failure). If it still cannot acquire a runner, switch the remediation branch's three macOS jobs to the documented `macos-15-intel` pool. Do not repeat blind ARM retries indefinitely. A manually bounded queue cutoff must be labeled an operator decision, not a GitHub timeout finding.

| Contender | Evidence value | Cost / limitation | Tournament result |
|---|---|---|---|
| Wait for current ARM acquisition through the bounded window | Preserves the current serialization experiment and ARM execution opportunity; candidate 1 did acquire ARM for real tools | More elapsed time, no capacity guarantee | Finish this one bounded attempt; no open-ended retry loop |
| Explicit hosted Intel fallback | Independent pool; native Darwin/Intel core, real tools and sanitizer execution; minimal label/build changes; fresh hosted VMs | Cannot establish ARM runtime behavior or macOS 14 behavior; Intel availability itself unproven until acquired | Winner after the bounded ARM attempt fails |
| Consolidate ARM work onto one runner | Reduces later acquisitions | Cannot solve failure to acquire the first runner; larger state/isolation change | Loses the current bottleneck comparison |
| Provision a private ephemeral Mac | Potential capacity control | Setup, trust boundary, cost and infrastructure verification; no ready runner established | Separate infrastructure task, not the immediate fallback |

Winner challenge: a green Intel aggregate must not be represented as restored ARM coverage. Keep the same six gate IDs and required aggregate logic, but identify Intel in job display names, runner provenance and the final evidence summary. Record the previous ARM queue/failure and the exact SHA, run and attempt of the Intel candidate. Do not combine results from different SHAs into one all-green claim.

For the proposed Intel candidate:

- Assert and record native host architecture (`x86_64`), macOS version, Xcode/Swift versions and installed real-tool versions. Run the core, ClamAV/codesign and sanitizer checks natively.
- Compile unsigned Debug and Release app configurations for both `arm64` and `x86_64` explicitly, with `ONLY_ACTIVE_ARCH=NO`. A universal destination/build avoids silently building only the current host architecture.
- Verify and retain architecture inspection for both the main app executable and embedded helper in both configurations. An ARM slice establishes successful compilation, not successful ARM execution.
- Keep native macOS 14, Apple-silicon runtime, signed helper/XPC authorization, signing/notarization and release smoke gates open. Intel testing does not replace them. No merge or deployment follows from this infrastructure experiment.

This review does not change workflow code. Implementation must still be checked against the exact candidate diff and its resulting CI evidence.

Initial disposition: candidate 2 acquired its first ARM runner before the bounded window
ended, then acquired its macOS core runner after real-tools completed. The Intel fallback
was **not applied**. These observations support continuing the current attempt; they do
not prove future availability or establish that serialization caused the improvement.

Candidate 3 disposition: run 51862633871 on commit
`001ebe6963f6d2b8e2db40952e20a3e62b62994a` real-tools job 160340934960 was
canceled at 23:28:41Z after entering the queue at 23:13:40Z. Its runner ID was zero,
runner name empty and step list empty. No branch update canceled it. The exact provider
reason is not available through the retrieved API; this is evidence of no execution,
not a ClamAV/codesign test failure. The subsequent ARM core job acquired a runner and
passed. A partial successful run still cannot pass the required aggregate.

Candidate 4 applies the supported Intel fallback to the three Mac jobs and keeps all
six required checks. Architecture assertions and universal binary inspection make the
coverage change explicit. A repeat ARM attempt was challenged: it might acquire quickly,
but three historical/remediation runs now contain no-runner cancellation evidence and
another retry would not establish a reliable capacity fix. The fallback is a bounded
availability experiment, not a claim that Intel capacity is guaranteed. Exact-diff
review and resulting runtime evidence must be recorded separately below.

Primary references checked for this review:

- GitHub's current runner reference lists `macos-15` as arm64 and `macos-15-intel` as Intel. Standard hosted jobs use fresh VMs; GitHub also notes macOS startup delays during high demand: https://docs.github.com/en/actions/reference/runners/github-hosted-runners . These facts establish a supported alternative, not current spare capacity.
- Apple documents building universal macOS binaries on any Mac and distinguishes compilation from executing the ARM slice: https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary/ .

## Candidate 4 exact-diff review

Independent reviewer: quarantine agent, reviewing root-owned workflow changes. This is same-model independent agent review, not multi-model consensus. No implementation edits were made by the reviewer.

**Verdict: no source-review blocker to executing candidate 4. This is not runtime or release approval.** The reviewed change preserves all six required gate IDs and the existing real-tools → macOS core → app serialization. The two downstream jobs retain `!cancelled()` and the aggregate retains `always()`. No `continue-on-error`, skipped-test exemption or relaxed success condition was introduced.

All three Mac jobs explicitly select `macos-15-intel`, identify Intel in their names, require the recorded `uname -m` output to equal `x86_64`, and retain OS/architecture logs in their evidence manifest. Debug and Release use a generic macOS destination, one correctly shell-quoted `ARCHS=arm64 x86_64` argument and `ONLY_ACTIVE_ARCH=NO`. Bundle inspection checks the main app and embedded helper in both configurations, requires executable permissions and uses `lipo -verify_arch` to fail on a missing requested slice. Both configurations retain the launch-agent plist and changelog checks.

Executed checks:

- Parsed the YAML with PyYAML and independently asserted the six aggregate gate identities, Intel labels and existing serial/cancellation conditions.
- `bash -n` accepted every one of the 35 workflow `run` blocks.
- Ran the extracted bundle-layout shell block under `bash -e` with harmless file/tool fixtures. The positive fixture reached all four executable checks. Separately forcing slice verification failure at each of the four executables made the step fail. The extracted host guard accepted x86_64 and rejected arm64. These are synthetic control-flow checks; they do not run Apple's `lipo`, Xcode or macOS.
- Both existing required-aggregate validator tests passed, covering only-all-success acceptance and rejected canceled/failed/skipped/missing/extra/malformed jobs.
- `git diff --check` passed at handoff.

Retained static results: `evidence/council-root/intel-fallback-static-review.json`. Source hash manifest: `evidence/council-root/intel-fallback-source-manifest.json`. Native Intel acquisition, Swift/Xcode compatibility, both actual Mach-O slices and all exact-head job outcomes remain pending CI. Native ARM/macOS 14 and signed release/XPC gates remain separate.

Reviewed source SHA-256 values:

| Path | SHA-256 |
|---|---|
| `.github/workflows/ci.yml` | `f10774db247784aa41952e2bea77719501945da77a8e8223b8c6412bcafa2182` |
| `docs/required-checks.md` | `d6ba969077d480b2cb033f663585406f878c395d1632259f0cf52ea818af22c0` |
| `CHANGELOG.md` | `81afb64de3056730df2ed403ac0616d7312e3b3b8a6a138bd81e1773aa8ff82a` |
| `docs/remediation/README.md` | `235787a8a5f933e039258647a841a33c5c1556a1e28edd4f45847b9980b3756a` |

## Candidate 5 corrective tournament

The all-Intel fallback review checked GitHub runner support and gate wiring but **missed Homebrew package-distribution support**. A supported hosted runner does not imply a supported dependency installation path. Current Homebrew documentation places Intel macOS in Tier 3 and states that new Intel bottles are no longer built. The inspected ClamAV 1.5.5 and XcodeGen 2.49.1 metadata list macOS bottles for Apple silicon, including Tahoe 26, but not Intel macOS. This changes the toolchain comparison.

Candidate 4 was still in its ClamAV installation step when this correction was selected. Duration alone does not prove it was compiling from source or that installation failed. If candidate 5 supersedes it, record that cancellation as caused by our branch update; do not relabel it a provider acquisition failure or observed source-build failure.

| Corrective option | Benefit | Challenge | Decision |
|---|---|---|---|
| A: Continue Intel Homebrew installation | No new workflow edit; might eventually complete | No matching current macOS bottles; unsupported host configuration and potentially lengthy dependency builds | Loses as the continuing strategy; preserve any actual terminal evidence |
| B: Intel 15 core, ARM 15 real-tools/app | Matching bottles with the smallest OS change | Reuses the image with repeated observed acquisition problems | Valid fallback, but does not test another image |
| C: Intel 15 core, ARM 26 real-tools/app | Keeps native Intel core without Brew and uses available ARM Tahoe bottles for tools/build generation | Changes tested OS/toolchain; runner availability remains unproven | Selected bounded experiment |

GitHub explicitly documents `macos-26` as arm64. A different image label does **not** establish an independent backing capacity pool. Likewise, bottle availability is not a guarantee of successful installation; Homebrew's Tier 1 criteria exclude virtual machines, so the hosted jobs must not be described as guaranteed Tier 1 environments.

Retain all six gate IDs, existing serialization, universal Debug/Release compilation and app/helper slice checks. The resulting coverage is complementary: native Intel macOS 15 core, native ARM macOS 26 real tools/sanitizer, and universal app compilation. It is not a complete OS-by-architecture matrix, native ARM 15 core execution, macOS 14 validation, signed XPC authorization or release approval. No old package versions, custom installers or gate exemptions are introduced.

Primary sources independently opened for this correction:

- https://docs.brew.sh/Support-Tiers — current Intel Tier 3 status, bottle policy and VM qualification.
- https://formulae.brew.sh/api/formula/clamav.json — ClamAV 1.5.5 bottle architecture/OS keys.
- https://formulae.brew.sh/formula/xcodegen — XcodeGen 2.49.1 Apple-silicon bottle availability.
- https://docs.github.com/en/actions/reference/runners/github-hosted-runners — `macos-26` arm64 label; no independent-capacity guarantee.

## Candidate 5 exact-diff review

**Verdict: no source-review blocker to executing this corrected candidate; installation, acquisition and native results remain unverified until the run completes.** The independent reviewer changed no workflow implementation.

Parsed current and preceding workflow YAML and compared their complete structures. The only workflow changes are the app and real-tools display names, their runner labels (`macos-26`) and their recorded architecture assertions (`arm64`). Reverting precisely those fields in memory produces the preceding workflow exactly. Intel macOS 15 core, serial dependencies, cancellation semantics, all six aggregate gates, universal compile arguments and four app/helper slice checks are unchanged.

All 35 workflow shell blocks passed `bash -n`. Executing the changed architecture assertion with harmless fixture logs accepted `arm64` and rejected `x86_64`. These checks validate source and shell control flow; they are not Homebrew, Xcode, Mach-O or native test execution. The previous universal-layout synthetic checks still describe unchanged code and were not relabeled as new native evidence.

Reviewed workflow SHA-256: `5109d1101249363b455cff366e42dd4504d69c4ce03958c584ea50c93540e2d5`.
Static receipt: `evidence/council-root/mixed-platform-static-review.json`.
Documentation/source snapshot: `evidence/council-root/mixed-platform-source-manifest.json`.

The documentation explicitly acknowledges the missed dependency-distribution check, does not assert that the ongoing Intel installation failed, and preserves the potential superseding branch update as the cancellation cause. The older changelog fallback description was corrected to historical tense, avoiding a contradictory claim that the final jobs are all Intel. Final `git diff --check` passed.

Candidate 5 reviewed source SHA-256 values:

| Path | SHA-256 |
|---|---|
| `.github/workflows/ci.yml` | `5109d1101249363b455cff366e42dd4504d69c4ce03958c584ea50c93540e2d5` |
| `docs/required-checks.md` | `e9940b16397931e36c6824cf1f2cde031892af2a70cc9820d5d1b46726c53046` |
| `CHANGELOG.md` | `f0405308aa5f43d06c674dec6886dc7b61686e3d6a565c7ac8b8606349d8ee9c` |
| `docs/remediation/README.md` | `2c333caaf0b90bbf0aab2cf114330ef856791047b0dd841358197f4fd6c1778a` |
