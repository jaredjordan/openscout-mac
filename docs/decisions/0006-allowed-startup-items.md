# 0006: What Allow covers for a startup item

Status: proposed, 2026-12-24. Waiting on the owner's decision.

## Context

A startup item is a plist in a folder macOS starts programs from. The plist names a program to run. Until 0.1.0-alpha.6, Allow remembered only the plist's path and fingerprint. The program the plist points at could be replaced in place, and OpenScout said nothing, because the plist hadn't changed and the watcher only sees the startup folders. Verification bug OS-BUG-010 has the details.

Flagging every change to the program would alert on every routine update. Most apps update their helper programs often.

## Decision (proposed)

Allow remembers the program as well as the plist:

- A validly signed program is remembered by its developer's team ID and its signing identifier, for example `team:K4QJ56KR4A:tv.plex.plexamp`. Both stay the same across that developer's signed updates, so a routine update isn't flagged. A program swapped for one from another developer, or for an unsigned one, is.
- An Apple program with no team ID is remembered by its signing authority and identifier.
- Anything else, unsigned or ad-hoc signed, is remembered by the SHA-256 of its exact bytes. Any change to it is flagged.
- A program OpenScout can't read is remembered as unreadable, so it's flagged again once it can be read.

The helper checks allowed items again on every 15-minute tick, not only when the startup folders change. A changed program shows as "Allowed startup item runs a different program", with Quarantine recommended. Items allowed before this version have no program on record and are shown once more to be allowed again.

`StartupApproval.programIdentity` and `StartupCheck.evaluate` in OpenScoutCore hold the rule, so it has tests on macOS and Linux.

## What this gives up

- A developer can still ship a harmful update under their own signature, and it won't be flagged here. That's true of every signature-based allow, and the scan engines still scan the program.
- A signed program whose signature check fails, or runs out of time, is remembered by its bytes for that check. If the check works again later, the identity changes back and the item is flagged once.
- Only the program launchd starts is remembered. For an item that runs an interpreter such as /bin/sh, python or osascript, the script it's given can be swapped without changing the program. Covering the first argument too is a possible follow-up.
- A program that's missing (for example mid-update) is skipped until it's back, since launchd can't run it. A program that deletes itself after it starts and is put back between checks is never listed. A program that's there but can't be read is treated as changed. A signature check that doesn't finish is shown as "Startup item OpenScout couldn't verify", with Review as the advice, every time it happens, so a program built to stall the check can't hide but a slow Mac can raise it. An update caught after its bytes changed but before its signature is valid again still raises a finding.
- Items that name their program with BundleProgram aren't resolved yet, so they're allowed with no program check.
- A startup file OpenScout can't read at all is remembered by its size and modified time, so a different unreadable file there is flagged again, but one written with the same size and time isn't.
- An older build from the same developer, with the same identifier, passes.
- Each tick runs a signature check for every allowed startup item. That's a few codesign runs per item every 15 minutes.

## Alternatives

- Exact bytes for every program. Simplest and strictest, but every app update raises an alert, and people learn to click Allow without reading.
- Team ID only, without the identifier. Fewer alerts, but any program from the same developer could be swapped in.
- Keep the old behavior and rely on scans. A scan only flags known malware, so a swapped program that isn't known yet passes.

## Open questions for the owner

- Accept the rule above, or pick one of the alternatives.
- Whether to also remember the script an interpreter item runs.
