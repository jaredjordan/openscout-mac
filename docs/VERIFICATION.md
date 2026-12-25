# Verification and validation plan

Version 0.1.0-alpha.9 remediation candidate. Current execution evidence and unresolved gates are in [remediation/README.md](remediation/README.md). Historical “Covered” rows below describe test intent, not a blanket passing result for this revision. This maps each v1 requirement in the product spec and each decision record to the test that checks it, the evidence that test leaves, and what still isn't checked.

**Verification** asks whether the code does what the spec says. It runs on every push in CI.
**Validation** asks whether the app works for a person on a real Mac. It's the manual run in [SMOKE_TEST.md](SMOKE_TEST.md).

## Where each check runs

| Where | What it proves | Evidence |
|---|---|---|
| Core tests (Linux and macOS) | Logic, parsing and policy, using canned tool output | CI log on the PR |
| Real ClamAV and codesign (macOS) | The engine code against real ClamAV 1.5 from Homebrew and real codesign, with harmless test files only | CI log, plus the `clamav-probe` artifact recording exactly what clamscan printed |
| App and helper build (macOS) | The app and helper compile and the bundle is laid out right | CI log |
| Mac smoke test | The signed app, the helper, launchd, notifications and the UI on a real Mac | The person running it, against SMOKE_TEST.md |

Test files come from `scripts/make-clamav-fixtures.py`: the EICAR test string, zero-filled archives that pass ClamAV's limits, and tiny text files. No real malware is used anywhere.

## Requirements

| Spec item | Test | Status |
|---|---|---|
| F1 Startup items with signer | StartupItemTests (parse, diff, unreadable plists), SystemCheckTests | Covered. Watching LaunchAgents live within 10 seconds needs the smoke test |
| F2 Scan new Downloads files | EngineTests, RealToolTests (real EICAR detection, rule name) | Covered for scanning. The Downloads watcher needs the smoke test. The hash lookup isn't built |
| F3 Daily quick scan | PolicyTests (catch up after sleep) | Covered for scheduling. The run itself needs the smoke test |
| F4 Weekly full scan that pauses | PolicyTests (consent, power, idle, pause) | Covered for policy. Skip list covered by RegressionTests. Pausing a running scan needs the smoke test |
| F5 Flag unsigned, ad-hoc and broken signatures | SystemCheckTests, RealToolTests (real ad-hoc and tampered programs) | Covered on the macOS runner. Notarization of a real third-party app needs the smoke test |
| F6 Gatekeeper, SIP, FileVault, firewall | SystemCheckTests (parsing) | Parsing covered. XProtect status isn't built. Real values need the smoke test |
| F7 Quarantine keeps path and permissions, restores in one click | QuarantineTests | Covered for path, permissions and tamper refusal. Encryption at rest isn't built |
| F8 Approve a startup item once | PolicyTests, AllowStore | Covered for storage. Re-flagging an item that changes after approval is open (OS-BUG-010) |
| Definitions update in five steps | DefinitionTests, RealToolTests (real timeout installs nothing, real held first install) | Covered |
| Stale definitions change the mark | PolicyTests (mark state priority) | Covered |
| Menu-bar mark, five states, VoiceOver | PolicyTests | Covered for state. Drawing needs the smoke test |
| No file contents leave the Mac | Code review only | No automated check |
| Idle CPU under 1% | None | Needs the smoke test with Activity Monitor |

## Decision records

| Decision | Test | Status |
|---|---|---|
| 0001 License and ClamAV | Changelog check job | Covered |
| 0002 Helper architecture | App and helper build | Builds. XPC calls and launchd need the smoke test |
| 0003 Deployment target | App and helper build | Covered |
| 0004 Versioning | Changelog check job, review | Covered for the log. Tags are made by hand after merge |
| 0005 Definitions test corpus | DefinitionTests, RealToolTests | Covered. Still proposed, waiting on sign-off |

## Bug process

Every bug found goes through the same steps: log it, write a test that fails because of it, fix it, push, watch the test pass in CI, then have a second reviewer check the fix against the bug record. Regression tests live in `tests/OpenScoutCoreTests/RegressionTests.swift`, `RoundTwoTests.swift`, `ConcurrencyTests.swift` and `RealToolTests.swift`, named for what they check. A bug that couldn't be shown failing first is marked as checked by reading only.

## Known gaps

- ClamAV trims a single archive entry over its file-size limit and scans only the start of it, with no alert. OpenScout reads zip directories to list such archives as too large to scan, but a zip whose directory understates a size, a large zip inside another archive, a zip with both data in front and a zip64 locator, or a fake end record hidden in a zip comment still gets past. The real fix is upstream.
- Allowing a startup item remembers only the program launchd starts, not a script it's given. See decision 0006.
- Startup items that name their program with BundleProgram aren't resolved.
- Signature checks use codesign without --strict, so changes limited to extended attributes aren't caught.
- Anything in the UI, notifications, launchd and the signed helper is checked only by the smoke test. That includes pressing a notification's Quarantine button and pausing a full scan during a definitions update.
