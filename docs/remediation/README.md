# PR #39 remediation and verification ledger

Date: December 25, 2026 (America/Chicago). Branch: `fix/pr39-evidence-safety-council`.
Baseline: `8f4bd00a9b476e432235f266b81bd1f9c459f6c2` (alpha.8).
Candidate: alpha.9; identify each executed candidate by the checkout SHA in its evidence artifact.

**Release recommendation: HOLD.** This is a source remediation branch, not a merged or
deployed release. Swift compilation/tests and macOS-native gates must be established by
their actual runs. Issue #40 remains open; user-owned state and Homebrew engines do not
provide same-user tamper resistance.

## Scope and boundaries

OpenScout is a local macOS app and same-user launch agent, with XPC between them. It reads
files, invokes external scan tools, stores findings/allow/quarantine/definitions locally,
and updates ClamAV definitions. No web application, SQL database, hosted tenant model,
payment workflow or password account system is introduced by this branch.

This branch repairs the highest-priority evidence, filesystem safety and coverage failures.
It does not install a privileged component, invent cryptography, approve ADR 0005/0006,
bundle engines, publish releases or enable unfinished YARA/network/live-blocking features.
Read the native release gates and explicit limitations before making product claims.

## Finding ledger

| ID | Scope | Implementation / required evidence | State before remote retest |
| --- | --- | --- | --- |
| A01 | CI and claims | Required aggregate; exact action pins; logs, XML/skip guards, SHA provenance, artifact manifests; proposed settings only | Implemented; enforcement settings not changed; CI retest required |
| A02 | Same-user integrity | Remains #40; native team/XPC gates documented; no claim of protected keys or bundled engines | Accepted 0.1 scope limit recorded in ADR 0002; unresolved for resistant-release claims |
| A03 | Quarantine/restore | Descriptor traversal, inode/hash binding, atomic exclusive moves, recovery journal and metadata validation | Implemented; Linux/macOS safety tests required |
| A04 | Coverage correctness | Skips/unknown FDA cannot read as clean; enumeration failures retained; scan timestamps require complete coverage | Implemented; baseline/fixed tests required |
| A05 | Liveness | Separate bounded startup/download workers; loss/start failures exposed; status uses cached definitions view | Implemented in part; native timing, recovery and immutable definitions generations remain required |
| A06 | Smoke evidence | JSON assertions, current-run identities, positive/negative controls, cumulative failure exit | Script-level before/after reproduced; native smoke still required |
| A07 | Signed/native release | Read-only artifact verification script and positive/negative native checklist | BLOCKED: no signing credentials, Mac UI or integration environment in this workspace |
| A08 | Archive/approval policy | Recognized truncated/ambiguous ZIP checks; targeted regressions | Partial repair; nested/archive metadata limits and startup policy remain explicit |
| A09 | Persistence/supply chain | Transactional Allow/Revoke, additive state decode and persistence health, action pins and dependency-resolution capture | Partial repair; full dependency advisory/SBOM/performance/native persistence validation remains |

## Council method

Three separately tasked implementers handled CI/smoke, coverage/liveness, and quarantine.
They then cross-reviewed other contributors' work; the coordinator implemented archive
and evidence-replay changes and reviewed the integrated result. All agents use the same
model family. This is independent-agent review, **not a multi-model consensus**. Compilation
and measured tests remain authoritative over reviewer confidence.

Review notes: [quarantine review](council-quarantine-review.md),
[coordinator changes review](council-root-review.md), and
[coverage/liveness review](council-coverage-review.md). Review findings must be resolved or explicitly retained before closure. A review
of one's own implementation is not an independent vote.

Decision records: [quarantine design](quarantine.md), [coverage/liveness](coverage-liveness.md),
[CI options and settings proposal](../required-checks.md), [release/architecture gates](native-release-gates.md).

## Expected and observed authorization matrix

| Identity/action | Expected | Observed evidence / limitation |
| --- | --- | --- |
| Correct signed app / helper XPC | Allowed within validated methods | Native integration pending |
| Wrong-team, wrong-ID, unsigned app | Refused without side effects | Release requirement is source-reviewed; native paired controls pending |
| User / allowed finding action | Move only reviewed bytes; restore only into free destination | Baseline-compatible and additional safety tests added; runtime results come from CI |
| Other software under same UID | Known ability to change mutable state/engines | Explicit #40 limitation remains; filesystem safety is not authentication |
| CI untrusted PR | Read-only repository token; no signing secrets | Workflow permissions are contents:read; runtime/settings enforcement still reviewed separately |

## Executed versus pending evidence

- Script-level baseline failure/false-pass demonstrations and repaired oracle tests:
  [ci-smoke evidence](evidence/ci-smoke/). These do not run the Mac app.
- CI saves per-job provenance, command logs/statuses, XCTest XML with verbose-log skip
  validation, and SHA-256 artifact manifests. Linux replays the same marked regression
  tests on the original baseline, requires those specific assertion failures, and then
  requires the identical cases to pass on the candidate. Compile/setup failures do not
  count as a successful before demonstration. Each replay uses a fresh evidence directory.
- Local Linux workspace has no Swift compiler. Before remote results are captured, Swift
  and native claims remain `fixed_awaiting_retest`, not PASS. PDF design bytes were not
  materialized locally; the original indexed blob is preserved. No design change is made.
- [Native release gates](native-release-gates.md) must be executed on the actual signed
  artifact. No Playwright recording substitutes for native SwiftUI/XPC testing.

### First candidate observations (not final-head proof)

Run [51859354684](https://github.com/jaredjordan/openscout-mac/actions/runs/51859354684),
commit `31b11b7d37bde4a607f71bddf69cc1ab9a9b93df`: Linux core passed 135 executed
cases with six optional real-tool skips. The actual baseline replay executed 12 cases;
11 failed through 14 expected assertion lines, and the ordinary ZIP positive control
passed. The replay evidence gate rejected SwiftPM's generic XML failure messages and
did not execute its filtered after phase. The candidate's full core suite did pass those
regressions, but that is not a substitute for the required paired replay.

Candidate 2 corrects the oracle using source-derived case/marker contracts and terminal
assertion/outcome correlation. It rejects absent positive controls, unrelated failures,
stale reports/logs, XML/log disagreements, setup/compiler errors and hidden skips.
The failed first attempt remains in [retained evidence](evidence/ci-first/). Real ClamAV/
codesign and its sanitizer step succeeded in that first run; macOS core/app were still
queued when the next candidate was prepared. Do not combine results from different
commits into a current-head green claim. See the delivered run ledger for final results.

Candidate 2, [run 51860259301](https://github.com/jaredjordan/openscout-mac/actions/runs/51860259301),
commit `7af33923a4613c0ef0f368d43aef0c34067748d2`, passed Linux core (140 executed,
six optional skips), paired replay (12 baseline cases, 11 failing; identical 12 cases
passing after), script checks, real Mac tools/sanitizer, unsigned Debug/Release app builds,
and changelog. macOS core exposed an actual exclusion mismatch between `/var` and
`/private/var`; its failure correctly failed the required aggregate. The Mac runner was
acquired after waiting, so the prepared Intel fallback was not applied.

Candidate 3 normalizes policy comparisons while preserving requested-root path spelling.
The original failing Mac test method is unchanged and its digest is recorded in
[the failure receipt](evidence/macos-alias-receipt.json). Added tests cover alias direction,
symlink-root refusal and the real persisted-state codec. Exact-candidate runtime results
remain governed by the final run ledger, not by these earlier successful checks.

Candidate 3's ARM core passed, including the unchanged previously failing exclusion
method. Its real-tools job was canceled after 15 minutes without a runner or steps.
Candidate 4 makes only the explicit hosted Intel verification fallback and associated
evidence/documentation changes; app sources are unchanged from candidate 3. Both app
configurations must contain ARM and Intel slices, but final-head ARM runtime and signed
release evidence remain distinct gates. See the delivered final run ledger.

Candidate 5 corrects the Intel fallback's missed Homebrew distribution constraint:
current ClamAV/XcodeGen packages have no Intel macOS bottles. Intel core tests remain;
the two Homebrew-dependent jobs move to explicitly labeled ARM macOS 26. Candidate 4's
lengthy installation had not produced a terminal failure when this correction was
prepared. If its run is superseded, that cancellation is caused by this branch update,
not evidence of an installation or provider failure. Application sources are unchanged.

Candidate 6 repairs an evidence-capture defect exposed by that cancellation: a short
stdout stream could remain buffered until command exit, leaving no partial log. A
running-child regression fails against candidate 5's capture helper and passes after
reading and flushing available chunks. Existing nonzero command statuses and required
gates are unchanged. This retains available output, not a guarantee that a child flushes
its own buffers or that a canceled command completes. See `evidence/ci-stream/`.

## Full control-family matrix

This matrix preserves broader launch coverage without pretending unrelated cloud controls
exist. A relevant untested subcheck remains UNVERIFIED even if a related unit test passes.

| ID | Requirement / local scope | Status | Evidence / next action |
| --- | --- | --- | --- |
| LG-01 | Hide API keys / signing material | UNVERIFIED | No keys introduced; inspect actual signing configuration and artifact output |
| LG-02 | Enable RLS | NOT_APPLICABLE | Local JSON storage; no SQL/RLS service in Package.swift/helper architecture |
| LG-03 | Test IDOR / quarantine record identity | UNVERIFIED | A03 tests pending runtime; native caller authorization also needed |
| LG-04 | Scan GIT secrets | UNVERIFIED | Exact shallow baseline reconstructed; full-history scanner not executed |
| LG-05 | Lock admin routes / sensitive XPC | UNVERIFIED | No HTTP admin routes; paired signed-XPC controls pending |
| LG-06 | Test user isolation / OS boundary | FAIL | #40 same-UID mutable files/engines remain; accepted alpha scope, high impact for stronger claims |
| LG-07 | Rate limit APIs / bounded workers | UNVERIFIED | Coalescing queue tests added; native latency/overflow evidence pending |
| LG-08 | Lock storage buckets | NOT_APPLICABLE | No object bucket; local storage assessed in A02/A03/LG-25 |
| LG-09 | Validate all inputs | UNVERIFIED | Record, archive and method validation changes; targeted runtime retest required |
| LG-10 | Block unauthenticated routes / XPC | UNVERIFIED | Team requirement reviewed; real authorized/unauthorized clients not executed here |
| LG-11 | Test SQL injection / interpreter execution | UNVERIFIED | SQL absent; CommandRunner argument arrays reviewed; full execution boundary validation pending |
| LG-12 | Remove sensitive logs | UNVERIFIED | No credentials logged by new scripts; paths/findings retention/privacy needs native review |
| LG-13 | Block field tampering / state and records | FAIL | #40 unauthenticated same-user state remains; narrow record validation needs retest |
| LG-14 | Restrict file uploads / untrusted file scanning | UNVERIFIED | No network upload; archive/scan limits and quarantine must be exercised |
| LG-15 | Secure server logic / helper decisions | UNVERIFIED | Coverage/Allow changes implemented; native helper decisions remain unverified |
| LG-16 | Trim API responses / XPC status | UNVERIFIED | Local status carries evidence; actual signed-client identity/privacy validation pending |
| LG-17 | Secure auth sessions | NOT_APPLICABLE | No login tokens/cookies; process identity handled under XPC controls |
| LG-18 | Scan dependencies | UNVERIFIED | Resolution retained by CI; current advisory scan/license/SBOM incomplete |
| LG-19 | Test record access | UNVERIFIED | Filesystem regression tests added; native identity and recovery paths pending |
| LG-20 | Attack your own app / bounded abuse | UNVERIFIED | Harmless synthetic fixtures only; no broad runtime security assurance |
| LG-21 | XSS/browser output | NOT_APPLICABLE | Native SwiftUI app; no HTML/DOM application surface |
| LG-22 | CSRF/cross-origin policy | NOT_APPLICABLE | No credentialed web endpoints or browser sessions |
| LG-23 | SSRF/outbound requests | UNVERIFIED | Fixed ClamAV update destination reviewed; runtime egress not captured |
| LG-24 | Webhooks/transaction integrity | NOT_APPLICABLE | No payment/webhook service; local filesystem transactions covered by A03 |
| LG-25 | Transport/cryptography/deployment | FAIL | Same-user state/engine trust limit remains; signed release configuration pending |
| LG-26 | Authentication lifecycle | NOT_APPLICABLE | No password/MFA/recovery account model; helper lifecycle tested separately |
| LG-27 | Build/delivery integrity | UNVERIFIED | Aggregate and evidence controls implemented; current-head CI and settings required |
| LG-28 | Detection/recovery/data lifecycle | UNVERIFIED | Recovery journal and coverage evidence added; crash/native restore and privacy retention remain |

No aggregate score or completion percentage overrides these gates. Recorded acceptance of
same-user risk in ADR 0002 does not close the high-risk boundary or make this a certified
secure release. The smallest next step is actual branch CI, followed by the native gates
on an explicitly authorized Mac environment.
