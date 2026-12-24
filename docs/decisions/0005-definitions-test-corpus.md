# 0005: What a definitions update is tested against

Status: proposed, 2026-12-23. Waiting on the owner's sign-off.

## Context

Before a ClamAV update is installed, the helper scans a set of clean files with the new definitions. An update that flags something the current definitions don't is held. Since 0.1.0-alpha.2 that set was every file inside every app in /Applications, scanned in one clamscan run with a one-hour limit.

On the development Mac /Applications holds 599,133 files. The run never finished inside the hour, so each update was thrown away and the helper tried again an hour later. No definitions were installed between 2026-11-30 and 2026-12-23, and the menu read "Not fully protected" the whole time. Recent Activity keeps the last 200 entries, and 53 of them are that timeout, each one an hour of clamscan on one CPU core. Smoke test checks 5 and 9 failed for the same reason.

The helper is a launchd job with `ProcessType = Background`, so clamscan runs at background priority on the efficiency cores and shares them with whatever macOS is doing. A scan that takes two minutes from a terminal takes far longer there.

## Decision

The test set is the programs each app runs: the regular files directly inside `Contents/MacOS` of every app in /Applications and ~/Applications, including apps one folder down. Symbolic links are never followed. The set is capped at 500 files and 4 GB, and one clamscan run over it gets 60 minutes.

On the development Mac that comes to 109 files and 3.1 GB, of which ClamAV skips one 553 MB file for size. One pass took 2 minutes at normal priority and 13 minutes inside the helper, which was sharing the efficiency cores with a second scan at the time. That is about 200 MB a minute, so the 4 GB cap is roughly 20 minutes of background work.

`DefinitionCorpus` in OpenScoutCore picks the files, so the rule has tests that run on macOS and Linux.

A check that downloads nothing new skips the test. The installed set has already been through it, and most checks find nothing new.

## What this gives up

A bad update that wrongly flags a file elsewhere in an app (a framework, a plug-in, a resource) is no longer caught before install. It shows up as a finding in the next scan instead. Nothing is deleted when that happens: quarantine moves files and can restore them, and Allow covers the exact file.

## Alternatives

- A longer limit. A full pass over /Applications takes several hours on this Mac and would run on every update. Once a current set exists the pass runs twice, because the current set is scanned first for comparison.
- No test. That loses the check that stops a bad update from flagging the apps people use.
- A random sample of every file. It's bounded, but it misses the main programs most of the time, and a different sample on each run makes a held update hard to reproduce.

## Open questions for the owner

- First install. With no current set to compare against, any program the new definitions flag holds the install, and the Mac stays without an engine until a person steps in. Nothing in the app lets them. Installing and showing those programs as findings may be the better first-run behavior.
  Update, 2026-12-24 (0.1.0-alpha.4): a first set whose test finished and flagged apps is now kept, not discarded. The Overview lists what it flagged, and the person can install it after a confirmation. Every file is checked against its fingerprint again before it's used, and the flagged programs are then listed as findings. It never installs on its own. Updates to a set already in use are still discarded when they flag apps. Whether a held first install should be the default, or installing and showing findings right away, is still open.
- Other ClamAV limits. ClamAV 1.5 exits 2 when a file passes one of its limits and, with `--infected`, prints only the alert line. Files over the size limit are now set aside before the scan. That behavior was verified for the size limit only. The scan-size and recursion limits raise the same kind of alert and probably still read as an engine problem for their batch, which is untested.
  Update, 2026-12-24: scan-size, recursion and file-count alerts are now handled like the size limit, with tests against sample clamscan output. That ClamAV 1.5 really exits 2 and prints only the alert line for them is still to be confirmed on a Mac.
  Update, 2026-12-24 (0.1.0-alpha.6): an archive that holds an entry larger than ClamAV's size limit is now listed as too large to scan fully. ClamAV scans only the start of such an entry and says nothing, which was repeated three times with real ClamAV 1.5.5 (exit 0, no alert). OpenScout reads the zip's own directory to find them.
