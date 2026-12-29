# OpenScout

A free, open-source malware scanner for macOS. It lives in the menu bar, watches the two places Mac malware usually gets in and stays (Downloads and startup items), explains every finding in plain English, and quarantines instead of deleting.

OpenScout is free, with no paid tier, trial, account, ads or telemetry. Every change is in [CHANGELOG.md](CHANGELOG.md), including removed detections and false-positive fixes, and the app's Changes view shows the same list. Detection research runs weekly and lands as issues labeled `research`.

## Status

Current version: 0.1.0-alpha.12 (pre-beta). Every iteration gets a new version, a CHANGELOG.md entry and a git tag. See [docs/decisions/0004-versioning.md](docs/decisions/0004-versioning.md). Version 0.1 is in development. See the open [issues](https://github.com/jaredjordan/openscout-mac/issues) and the milestones v1, v2 and v3. Live blocking waits on Apple's Endpoint Security approval.

## What leaves your Mac

OpenScout doesn't send your files, or their names, anywhere on its own. Two things do go out:

- **Virus list updates.** About every 4 hours (every hour until there's a first list), ClamAV's updater contacts ClamAV's servers. It sends its version, the type of Mac, and a random ID number that stays the same each time. Like any website, the servers also see your internet address.
- **False-alarm reports.** Only when you press Report False Positive. It opens a GitHub page filled in with the file's fingerprint, its maker, and the rule that flagged it. It becomes public if you submit it.

## Known limitations in 0.1

- **Same-user tampering is out of scope.** Malware that already runs under your account can change OpenScout's own files or its scan engines. OpenScout makes that harder and reports broken engines, but it can't prevent it until a root-owned component ships. See [ADR 0002](docs/decisions/0002-helper-architecture.md) and [#40](https://github.com/jaredjordan/openscout-mac/issues/40).
- **Scanning depends on Homebrew.** ClamAV and YARA must be installed with `brew install clamav yara`. Without them OpenScout reads "Not fully protected". Bundling the engines inside the signed app is tracked in #40.
- **No live blocking.** OpenScout detects within seconds but can't stop a program before it runs until Apple grants the Endpoint Security entitlement (#23).
- **No YARA rules yet.** None ship until each rule set's license is confirmed (#6).

## How it's built

| Part | What it does |
| --- | --- |
| `Sources/OpenScoutCore` | Detection logic with no UI: startup items, engines, quarantine, definitions, scheduling. Builds and tests on macOS and Linux. |
| `Sources/OpenScoutMac` | macOS glue: file system events, login item registration, notifications, the XPC contract. |
| `App/OpenScoutHelper` | Background helper launched by launchd. Does all watching, scanning and quarantining. |
| `App/OpenScout` | SwiftUI menu bar app. A window onto the helper, nothing more. |

Architecture decisions are in [docs/decisions](docs/decisions).

## Build

Requirements: macOS 14 or later, Xcode 16 or later, [XcodeGen](https://github.com/yonaskolb/XcodeGen), and for scanning, ClamAV and YARA from Homebrew.

```sh
brew install xcodegen clamav yara
swift test                 # core tests
xcodegen generate          # creates OpenScout.xcodeproj
open OpenScout.xcodeproj
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues go through [SECURITY.md](SECURITY.md), not public issues.

## License

Apache 2.0. ClamAV is GPLv2 and runs as a separate process, never linked. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
