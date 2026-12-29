# Changelog

Every change to OpenScout is listed here, including detections that were added or removed and false-positive fixes. The app's Changes view reads this same file. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0-alpha.12] - 2026-12-29

### Fixed
- After an update, OpenScout now notices when its background helper is still from the older version, and restarts it once. It tells you when the new helper is running, or that it isn't, and whether a scan had to stop. Until then it sends nothing to the old helper, which could misread it. The restart is also in Recent Activity.

## [0.1.0-alpha.11] - 2026-12-29

OpenScout now tells the Mac's owner what it couldn't check, what failed, and what it really did.

### Added
- A Not Checked page lists every file and folder the last scans couldn't check in full, with the reason for each. It names up to 500 and counts the rest.
- Settings and setup now say what ClamAV's updater sends when it gets the list of known viruses: its version, the type of Mac, and a random ID number. The Report False Positive button says what it sends to GitHub.
- When Full Disk Access is off but System Settings shows OpenScout as on, OpenScout explains that the permission may belong to an older copy, and how to fix it.
- A finding whose file is gone now says so, and can be taken off the list.

### Fixed
- "Nothing found" is no longer shown without the number of files and folders that couldn't be checked.
- Folders macOS doesn't let OpenScout open are now counted. Before, they were passed over in silence. A scan that can't open any of its folders is reported as a problem, not as finished.
- The menu now shows a running scan, its Pause and Stop buttons, findings and problems even when Full Disk Access is off. Before, that one message hid the rest.
- A message about something that didn't work now stays until you dismiss it. Before, it was gone in about two seconds.
- Quarantining a startup item now says that the program itself stays on the Mac, and whether OpenScout could stop it.
- "Signed by: Nobody" is only shown after a check. OpenScout now checks who made each file ClamAV flags, up to 50 in one run, and says "Not checked" for the rest. A broken signature is no longer shown as if its maker could be trusted.
- If a restored file can't be saved as allowed, OpenScout says the file was restored. Before, it said the restore failed.
- "Nothing leaves your Mac" in setup is replaced with what is really sent.

## [0.1.0-alpha.10] - 2026-12-25

### Fixed
- A file OpenScout isn't allowed to read is now found before ClamAV runs and counted as not fully scanned. ClamAV can say nothing about such a file, so in some cases it was passed over, or shown as clean in Downloads. In others it made the whole scan incomplete.
- A file's name can no longer make a real read failure look like a blocked file.

## [0.1.0-alpha.9] - 2026-12-25

### Fixed
- Files macOS won't let OpenScout open, such as some Downloads when Full Disk Access is off, are now counted as not fully scanned. Before this, one such file marked the whole quick scan incomplete, and the scan started over within 15 minutes, every time.
- Recent Activity no longer says every file it couldn't fully scan was too large.

## [0.1.0-alpha.8] - 2026-12-25

### Fixed
- Each tool run now closes its own output files when it ends, also after a timeout, a stop or a failed start. Before this, the core library kept two files open per run on Linux.

## [0.1.0-alpha.7] - 2026-12-25

### Fixed
- The daily quick scan can now finish on a Mac with many apps. ClamAV loads its whole database each time it runs, and OpenScout ran it once for every 200 files. A Mac with 600,000 files in its apps needed about a day and a half, and any restart began the scan again. Each run now covers up to 4,000 files or 400 MB. The same files are scanned as before.
- A long scan no longer keeps two more files open for every ClamAV run.
- Stop and Pause now take effect within a few seconds, even in the middle of a ClamAV run. A paused scan repeats the run it was in when it resumes.
- Empty startup files left behind by Google, Dropbox and Microsoft updaters are no longer reported as unreadable. They name no program, so macOS has nothing to start. If one gains contents, it's checked like any new startup item.
- Setup no longer says a quick scan takes about two minutes.

## [0.1.0-alpha.6] - 2026-12-24

Second round of verification testing. Every fix has a test that failed before it. See docs/VERIFICATION.md.

### Fixed
- A startup item you allowed is flagged again if the program it runs changes. A signed update from the same developer isn't. Items allowed before this version are shown once more to be allowed again. See docs/decisions/0006-allowed-startup-items.md (proposed).
- A finding whose file changed while it was open now replaces the old one and is shown as new.
- A startup file OpenScout can't read is now listed as a finding instead of only written to the log. It can be allowed like any other finding, and a different file in its place is flagged again.
- Checking scanned files for oversized zip entries reads only the end of each file and stays quick on large folders.
- A zip holding a file too large for ClamAV to scan fully is now listed as too large to scan, not as clean, also when other data comes before the zip. A zip whose own directory understates a file's size, or a large zip inside another archive, still isn't caught.
- An allowed startup item whose program can't be read, or whose signature check doesn't finish, is now listed instead of skipped. A program that's missing for a moment, as during an update, is checked again later.
- The Quarantine and Review buttons on a finding's notification now work. Quarantine from a notification needs the Mac unlocked.
- Scans run on their own queue, so a long or paused full scan no longer holds up definitions updates. Only one scan runs at a time. Starting a scan while one is running now says so instead of doing nothing.
- VoiceOver now says when a scan is paused.
- A clean scan now clears an earlier Downloads scan problem, unless that problem came up while the scan was running.
- The message for a discarded definitions update no longer says it's held for review.
- The scan status shared between the helper's queues is now locked.
- The scan skip list matches whole folder names again.
- Validly signed apps such as Chrome and Edge no longer read as tampered when Finder has tagged a folder inside them. The signature check introduced in 0.1.0-alpha.5 was stricter than Gatekeeper.
- A signature check that runs out of time no longer reads as a file whose bytes don't match its signature.
- Folder scans now check every file inside the folder the same way single files are checked.

### Added
- CI checks that validly signed apps from other developers still read as signed, using whichever are installed on GitHub's Mac machine.
- CI runs the thread-safety tests with the thread sanitizer.

## [0.1.0-alpha.5] - 2026-12-24

Fixes found in verification testing. See docs/VERIFICATION.md.

### Fixed
- File names with unusual line-break characters are now always scanned on their own, so a crafted name can't change how scan results are read.
- When one file in a batch is a detection, files in the same batch that couldn't be read are now listed as skipped and engine errors are reported. Before, both were dropped.
- Programs with only an ad-hoc signature, or whose contents no longer match their signature, now count as not validly signed, and the finding says why.
- A definitions set is now always loaded during its test, so a set ClamAV can't read fails its test even when there are no apps to test against.
- Installing a held first definitions set now installs only the set you reviewed. If a newer set was held while you were reviewing, even with the confirmation open, it waits for its own review.
- A finished scan with no problems now clears an earlier Downloads scan failure from the status. A Downloads failure that happens while that scan runs is kept.
- The full scan's skip list now matches whole folder names, so a folder whose name only starts the same way as a skipped one is still scanned.
- When an update is discarded because it flagged apps, the status now says it wasn't installed and the current definitions stay in use. It used to say the update was held for review.
- Fixed a race in reading system security status.

### Added
- A CI job that runs the engine against real ClamAV and codesign on a macOS runner, using only harmless test files (the EICAR test string, zeros and small text files).

## [0.1.0-alpha.4] - 2026-12-24

### Added
- A way to install your first definitions when their test flags some of your apps. Before, that left the Mac with no ClamAV scanning and nothing in the app could change it. OpenScout now keeps that set, shows which programs it flagged on the Overview, and installs it only when you choose Install Definitions and confirm. It checks every file against its fingerprint again first and discards the set if any file changed. Each flagged program then appears as a finding you can allow, quarantine or report. Nothing is deleted.
- Only a first install can be held this way. A set whose test failed or ran out of time, or whose files didn't match their fingerprints, is still removed. An update that flags apps the definitions in use don't is still discarded, and the definitions in use stay as they were.

## [0.1.0-alpha.3] - 2026-12-24

Fixes found in the Mac smoke test.

### Fixed
- The setup window now opens in front of other apps on first launch. It used to open behind them, so it was easy to miss.
- Definitions now download on a standard Homebrew install. freshclam needs a config file that Homebrew doesn't create, so OpenScout now writes its own. Update failures now show in Recent Activity instead of failing silently.
- Until the first definitions are installed, OpenScout retries the download every hour instead of every four hours.
- If the background helper is registered but macOS won't start it, which happens after an update signed differently from the build that first registered it, OpenScout registers it again on launch.
- New startup items and downloads are checked right away, even while definitions are downloading or a scan is running. They used to wait behind those jobs, for up to an hour on first launch.
- Definitions now finish installing on Macs with large apps. Each update is tested against your installed apps before it's used. That test read every file inside every app, ran past its one-hour limit, and started over an hour later without installing anything. It now tests the programs each app runs (up to 500 files and 4 GB), which took 13 minutes in the background on the Mac it was measured on. See docs/decisions/0005-definitions-test-corpus.md.
- One app over 512 MB no longer blocks every definitions update or marks a scan as failed. ClamAV 1.5 reports a file over its size limit as an error. OpenScout now sets those files aside before scanning and lists them as too large to scan fully.
- A definitions check that finds nothing new no longer repeats the test. It used to test and reinstall the same definitions every four hours.
- When the test fails, Recent Activity says so in plain words instead of showing an internal error.
- A file past ClamAV's scan-size, recursion or file-count limit no longer fails the whole scan or blocks a definitions update. Like files over the size limit, it's listed as too large to scan fully, never as clean.
- When the test of a new definitions set fails or runs out of time, the untested copy is removed and the definitions in use stay as they were. A new test covers this from the scan through to the install.

## [0.1.0-alpha.2] - 2026-11-27

Fixes from an independent security review of alpha.1.

### Security
- Release builds refuse every XPC connection unless the caller is signed by OpenScout's team. A build without a team ID refuses all connections.
- A missing or failing scan engine now reads "Not fully protected". A scan with engine errors doesn't count as done, and Downloads files are only logged clean when every engine ran.
- Engines report matches and errors together, so one unreadable file no longer hides detections elsewhere in a batch.
- A crafted file name can no longer redirect a ClamAV finding to a different file, and YARA output that can't be matched to a file counts as an error.
- Files over ClamAV's size limit are reported as not fully scanned instead of passing silently. Limits are raised to 512 MB per file.
- Scans now look inside app bundles. The definitions test against installed apps now scans inside them too.
- If the helper crashes mid-update, the last good definitions set is restored at startup.
- Hung tools are killed after a grace period so they can't freeze the helper.
- The menu stops showing a status once the helper stops answering.
- Quarantine writes its record before moving a file, and never changes permissions through a symlink.
- Quarantining a startup item stops its job first.
- False-positive reports replace your home folder with `~`.
- Pause Scan now pauses until you resume.
- Files that vanish or can't be read mid-scan are listed as skipped, not engine failures, so routine Downloads churn doesn't break protection status.
- File names containing a newline are scanned on their own, so they can't forge results for neighboring files.
- A clean download no longer clears a failed scan's warning.
- The definitions check against installed apps no longer blocks updates because one file couldn't be read, but a definitions set that fails to load is never installed.
- A file in Downloads that can't be read or fully scanned becomes a finding to review instead of passing quietly.
- A stopped scan no longer clears an earlier scan's warning.
- clamscan must pass a version self-test to count as working.
- Quarantining a startup item stops its job only when the loaded job really comes from that file, and never touches OpenScout's own helper.
- freshclam keeps its own folder so it downloads daily diffs, and manual updates respect ClamAV's once-an-hour limit.

## [0.1.0-alpha.1] - 2026-11-27

First tagged pre-beta iteration. The repository stays private until the beta.

### Added
- Startup item watcher: reads LaunchAgents and LaunchDaemons, notices new and changed items within seconds, and checks who signed the program they run.
- Downloads watcher that scans new files once the browser finishes writing them.
- ClamAV and YARA engines, run as separate processes. Every finding records the engine, rule, matched text, file fingerprint and definitions version.
- Quarantine that moves files into an owner-only folder, makes them non-executable, and restores them with their original permissions. It never deletes and never overwrites on restore.
- Allow as a two-step action that covers only the exact bytes allowed. A changed file is checked again.
- Definition updates in five steps: verify, test against installed apps, swap, keep the previous set, record the version. Updates that flag a previously clean app are held.
- Daily quick scan that catches up after sleep. Weekly full scan only with consent, on power, and paused while you use the Mac.
- Checks for Gatekeeper, System Integrity Protection, FileVault and the firewall.
- Menu bar app with five states told apart by shape, a native menu, a findings list with an inspector, Quarantine, Startup Items, Overview and this Changes view.
- First run in three steps: background helper, Full Disk Access, first scan.
- CI on macOS and Linux, and a check that blocks code changes missing from this file.

### Not yet
- Quarantine folder encryption.
- Bundled ClamAV and YARA. Version 0.1 uses copies installed with Homebrew.
- A YARA rule source. No rule set is enabled until its license is confirmed (issue #6).
- Fingerprint lookups against a known-malware service.
- Live blocking and network monitoring, which need Apple's Endpoint Security and Network Extension approval.
- Protection against other software already running as you. See docs/decisions/0002-helper-architecture.md and issue #40.
