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

Observed disposition: candidate 2 acquired its first ARM runner before the bounded window
ended, then acquired its macOS core runner after real-tools completed. The Intel fallback
was **not applied**. These observations support continuing the current attempt; they do
not prove future availability or establish that serialization caused the improvement.

Primary references checked for this review:

- GitHub's current runner reference lists `macos-15` as arm64 and `macos-15-intel` as Intel. Standard hosted jobs use fresh VMs; GitHub also notes macOS startup delays during high demand: https://docs.github.com/en/actions/reference/runners/github-hosted-runners . These facts establish a supported alternative, not current spare capacity.
- Apple documents building universal macOS binaries on any Mac and distinguishes compilation from executing the ARM slice: https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary/ .
