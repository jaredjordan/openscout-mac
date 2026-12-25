# Draft review text — not posted

## PR #39 correction / follow-on remediation description

OpenScout's alpha.8 CI evidence was incomplete. Run 51560239554 tested older alpha.6:
Linux and the macOS app build passed, while macOS core and real-tool jobs were canceled.
Run 51825094412 tested the alpha.8 PR head through a synthetic merge checkout: Linux
and real-tool checks passed, while macOS core and app jobs were canceled. The run pages
reported hosted-runner acquisition/capacity errors. Neither run established all-green CI.

This separate alpha.9 remediation branch repairs stale-evidence quarantine actions,
unsafe restore metadata, incomplete-scan status, failed durable Allow/Revoke writes,
startup directory error recovery, bounded watcher scheduling, malformed ZIP coverage
and smoke-test false passes. Required CI evidence includes executed-test/skip checks,
source and runner provenance, retained logs and identical baseline/candidate regressions.

The council consisted of three independent agents using the same model. Cross-review
found additional recovery and evidence defects; see the review notes and actual run
ledger. Static acceptance is conditional on compilation and runtime evidence. Use the
latest executed commit's results, not historical totals, when completing this description.

Release remains HOLD pending native signed app/helper identity, XPC, registration,
FDA, notification, UI and lifecycle gates. Unsigned Release compilation is not a signed
release test. This change does not establish same-user tamper resistance or close #40.

## Issue #40 scope update

Keep the issue open. Descriptor-safe quarantine and conservative coverage repair
correctness defects but do not create a boundary against another process with the same
UID. User-owned state, allow decisions, quarantine metadata and externally managed
Homebrew engines remain within that accepted developer-alpha limitation.

Before closing any acceptance criterion, attach evidence for the actual trust boundary,
authorized and unauthorized state changes, engine provenance/replacement, replay and
recovery. A user-owned key file or a JSON digest alone does not establish that boundary.
Do not check off criteria merely because CI passes.

## Rollback / review scope

No merge, tag, deployment, installation, issue closure or settings change is authorized
by this document. The branch is independently reviewable against
`8f4bd00a9b476e432235f266b81bd1f9c459f6c2`. Review code and evidence separately.
Discarding an unused source branch has no installed-runtime effects. If a candidate is
later installed for testing, preserve its support-directory backup and quarantine journals;
do not downgrade or delete live state without checking record compatibility and recovery.
