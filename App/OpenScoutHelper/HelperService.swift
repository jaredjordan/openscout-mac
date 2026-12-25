import Foundation
import OpenScoutCore
import OpenScoutMac
import UserNotifications

/// The background helper. Watches, scans, quarantines and keeps definitions current.
/// The app is only a window onto this process.
final class HelperService: NSObject, OpenScoutHelperProtocol, @unchecked Sendable {
    let store = StateStore()
    let allowStore = AllowStore(fileURL: Paths.allowList)
    let definitions = DefinitionStore(root: Paths.definitions)
    let quarantineStore: QuarantineStore
    let signatures = SignatureChecker()
    let posture = PostureChecker()

    private var startupWatcher: FileWatcher?
    private var downloadsWatcher: FileWatcher?
    private var timer: DispatchSourceTimer?
    private let work = DispatchQueue(label: "openscout.work", qos: .utility)
    /// Separate bounded workers: a slow download must not queue ahead of a startup check.
    private lazy var startupWork = CoalescingPathWork(label: "openscout.startups") { [weak self] _, _ in
        self?.checkStartupItems()
    }
    private lazy var downloadWork = CoalescingPathWork(label: "openscout.downloads", onOverflow: { [weak self] in
        self?.watcherProblems.record("downloads-gap", message: "Downloads arrived faster than they could be checked; a full recheck is pending.")
    }) { [weak self] paths, rescan in
        self?.scanNewDownloads(paths, rescanRequired: rescan)
    }
    private let watcherProblems = RecoveryProblems()
    private struct DefinitionView {
        var version: String?
        var held: HeldDefinitionsSummary?
    }
    /// Status never waits for the definition store's long-running validation lock.
    private let definitionView = SharedValue(DefinitionView())
    private let control = NSLock()
    private var scanProgress: Double?
    private var scanPaused = false
    private var userPaused = false
    private var scanCancelled = false
    private let lastPosture = SharedValue<[PostureResult]>([])
    private let scans = ScanRunner()

    override init() {
        try? Paths.ensure()
        // If the quarantine folder can't be created, fail loudly: quarantining is the core promise.
        quarantineStore = try! QuarantineStore(root: Paths.quarantine)
        super.init()
    }

    // MARK: Lifecycle

    func start() {
        Notifier.registerCategories()
        UNUserNotificationCenter.current().delegate = self
        definitions.recoverIfNeeded(source: "clamav")
        definitions.recoverIfNeeded(source: "yara")
        refreshDefinitionView()
        let startupDirs = StartupLocations.standard(home: Paths.home)
        let initialStartup = StartupItemScanner.scan(directories: startupDirs,
                                                       optionalDirectories: Set(startupDirs.map(\.path)))
        if !initialStartup.directoriesComplete {
            watcherProblems.record("startup-gap", message: initialStartup.directoryProblems.map { "\($0.reason): \($0.path)" }.joined(separator: "; "))
        }
        store.update { state in
            if state.startupBaseline.isEmpty { state.startupBaseline = initialStartup.items }
        }
        // Initialize lazy workers before callbacks may arrive on different threads.
        _ = startupWork
        _ = downloadWork
        startupWatcher = FileWatcher(paths: startupDirs.map(\.path), onFailure: { [weak self] message in
            self?.watcherProblems.record("startup-monitor", message: message)
        }) { [weak self] _, requiresRescan in
            if requiresRescan {
                self?.watcherProblems.record("startup-gap", message: "Startup monitoring lost events; rechecking items.")
            }
            self?.startupWork.enqueue(rescanRequired: true)
        }
        startupWatcher?.start()
        downloadsWatcher = FileWatcher(paths: [Paths.downloads.path], onFailure: { [weak self] message in
            self?.watcherProblems.record("downloads-monitor", message: message)
        }) { [weak self] changed, requiresRescan in
            if requiresRescan {
                self?.watcherProblems.record("downloads-gap", message: "Downloads monitoring lost events; rechecking files.")
            }
            self?.downloadWork.enqueue(changed, rescanRequired: requiresRescan)
        }
        downloadsWatcher?.start()

        let timer = DispatchSource.makeTimerSource(queue: work)
        timer.schedule(deadline: .now() + 30, repeating: 15 * 60)
        timer.setEventHandler { [weak self] in self?.tick() }
        timer.resume()
        self.timer = timer
        work.async { [weak self] in
            self?.setPosture(self?.posture.runAll() ?? [])
            self?.selfTestEngine()
        }
    }

    /// Every 15 minutes: definitions, then scheduled scans.
    private func tick() {
        let now = Date()
        let conditions = SystemConditions.current()
        let (lastCheck, lastQuick, lastFull, settings) = store.read {
            ($0.lastClamAVCheck, $0.lastQuickScan, $0.lastFullScan, $0.settings)
        }
        let haveDefinitions = FileManager.default.fileExists(atPath: definitions.currentDirectory(source: "clamav").path)
        if UpdatePolicy.shouldCheckClamAV(lastCheck: lastCheck, now: now, haveDefinitions: haveDefinitions) {
            if let problem = refreshClamAV() { store.log(problem) }
        }
        if ScanPlanner.quickScanDue(lastQuickScan: lastQuick, now: now, settings: settings) {
            scans.start { [weak self] in self?.runScan(.quick, userStarted: false) }
        } else if ScanPlanner.fullScanDue(lastFullScan: lastFull, now: now, settings: settings, conditions: conditions) {
            scans.start { [weak self] in self?.runScan(.full, userStarted: false) }
        }
        setPosture(posture.runAll())
        selfTestEngine()
        // A program can be replaced behind an allowed startup item without any change to the
        // folders the watcher sees, so those items are checked again on every tick.
        startupWork.enqueue(rescanRequired: true)
    }

    /// Checks that clamscan runs and identifies itself. A stub that exits 0 without the
    /// ClamAV banner fails this. It can't stop a determined same-user attacker (see ADR 0002
    /// and issue #40), but it catches broken or replaced installs.
    private func selfTestEngine() {
        guard let clam = Paths.tool("clamscan") else {
            store.update { $0.engineSelfTestPassed = false }
            return
        }
        let result = ProcessCommandRunner().run(clam, ["--version"], timeout: 20)
        let passed = result.exitCode == 0 && result.stdout.hasPrefix("ClamAV ")
        store.update { $0.engineSelfTestPassed = passed }
    }

    // MARK: Startup items

    private func checkStartupItems() {
        let recoveryGeneration = watcherProblems.generation(for: "startup-gap")
        let directories = StartupLocations.standard(home: Paths.home)
        let scan = StartupItemScanner.scan(directories: directories, optionalDirectories: Set(directories.map(\.path)))
        let baseline = store.read(\.startupBaseline)
        let result = StartupCheck.evaluate(scan: scan, baseline: baseline, allowStore: allowStore,
                                           signature: { [signatures] in signatures.check(path: $0) },
                                           programIdentity: StartupApproval.programIdentity)
        result.findings.forEach(record)
        result.logLines.forEach { store.log($0) }
        let failedRoots = scan.directoryProblems.map(\.path)
        let retained = baseline.filter { item in
            scan.unreadable.contains(item.plistPath) || ScanTargets.isExcluded(item.plistPath, by: failedRoots)
        }
        store.update { $0.startupBaseline = scan.items + retained }
        if scan.directoriesComplete {
            watcherProblems.clear("startup-gap", ifUnchangedSince: recoveryGeneration)
        } else {
            watcherProblems.record("startup-gap", message: scan.directoryProblems.map { "\($0.reason): \($0.path)" }.joined(separator: "; "))
        }
    }

    // MARK: Scanning

    /// Longest one engine run may take. Archives can unpack to far more than their size on disk.
    private static let engineTimeout: TimeInterval = 30 * 60

    private func scanService(shouldInterrupt: (@Sendable () -> Bool)? = nil) -> ScanService {
        let runner = ProcessCommandRunner(shouldInterrupt: shouldInterrupt)
        var engines: [ScanEngine] = []
        if let clam = Paths.tool("clamscan"),
           FileManager.default.fileExists(atPath: definitions.currentDirectory(source: "clamav").path) {
            engines.append(ClamAVEngine(clamscanPath: clam,
                                        databaseDirectory: definitions.currentDirectory(source: "clamav").path,
                                        runner: runner, timeout: Self.engineTimeout))
        }
        let rules = definitions.currentDirectory(source: "yara").appendingPathComponent("rules.yarc")
        if let yara = Paths.tool("yara"), FileManager.default.fileExists(atPath: rules.path) {
            engines.append(YaraEngine(yaraPath: yara, rulesPath: rules.path, runner: runner))
        }
        let version = definitions.currentManifest(source: "clamav")?.version
        return ScanService(engines: engines, allowStore: allowStore, definitionsVersion: version)
    }

    private func scanNewDownloads(_ paths: [String], rescanRequired: Bool = false) {
        let recoveryGeneration = watcherProblems.generation(for: "downloads-gap")
        let failureGeneration = store.read(\.downloadFailureGeneration)
        var gaps: [CoverageGap] = []
        let files: [String]
        if rescanRequired {
            let enumeration = ScanFileEnumerator.enumerate(roots: [Paths.downloads])
            files = enumeration.files.filter { !ScanTargets.isPartialDownload($0) }
            gaps = enumeration.gaps
        } else {
            files = paths.filter { path in
                var isDir: ObjCBool = false
                return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && !isDir.boolValue
                    && !ScanTargets.isPartialDownload(path)
            }
        }
        guard !files.isEmpty || rescanRequired else { return }
        let report = scanService().scan(paths: files)
        report.findings.forEach(record)
        var problems = report.engineErrors + gaps.map { "\($0.reason): \($0.path)" }
        if !report.skipped.isEmpty { problems.append("\(report.skipped.count) Downloads files could not be scanned fully.") }
        let complete = report.hasCompleteCoverage && gaps.isEmpty
        store.update { state in
            if !problems.isEmpty { state.downloadFailureGeneration = UUID() }
            // One later clean file cannot establish recovery of earlier missed coverage.
            if rescanRequired && ScanCompletion.clearsDownloadProblems(coverageComplete: complete, scanProblems: problems,
                                                                      observedGeneration: failureGeneration,
                                                                      currentGeneration: state.downloadFailureGeneration) {
                state.downloadProblems = []
            }
            else { state.downloadProblems = Array(Set(state.downloadProblems + problems)).sorted() }
        }
        if rescanRequired && complete { watcherProblems.clear("downloads-gap", ifUnchangedSince: recoveryGeneration) }
        problems.forEach { store.log("Scan problem: \($0)") }
        if report.isClean && gaps.isEmpty {
            for file in files { store.log("\(URL(fileURLWithPath: file).lastPathComponent) in Downloads, no detections") }
        }
        for file in report.skipped { record(FindingBuilder.finding(forUnscannable: file)) }
    }

    private func runScan(_ kind: ScanKind, userStarted: Bool) {
        control.lock()
        if scanProgress != nil { control.unlock(); return }
        scanProgress = 0
        scanPaused = false
        userPaused = false
        scanCancelled = false
        let scanStarted = Date()
        control.unlock()
        let failureGeneration = store.read(\.downloadFailureGeneration)

        let roots: [URL] = kind == .quick
            ? ScanTargets.quickScanRoots(home: Paths.home)
            : [Paths.home, URL(fileURLWithPath: "/Applications"), URL(fileURLWithPath: "/Library"),
               URL(fileURLWithPath: "/Users/Shared")]
        let enumeration = enumerateFiles(roots: roots)
        let files = enumeration.files
        let service = scanService(shouldInterrupt: { [weak self] in
            guard let self else { return true }
            return self.isCancelled() || self.isUserPaused()
                || (kind == .full && !userStarted
                    && ScanPlanner.shouldPauseFullScan(conditions: SystemConditions.current()))
        })
        var findings = 0
        var gaps = enumeration.gaps
        var problems = gaps.map { "\($0.reason): \($0.path)" }
        if service.engines.isEmpty { problems.append(ScanService.noEnginesError) }
        var completedFiles = 0
        var skipped = 0
        var index = 0
        while index < files.count {
            if isCancelled() { break }
            if isUserPaused() {
                setPaused(true)
                Thread.sleep(forTimeInterval: 2)
                continue
            }
            if kind == .full && ScanPlanner.shouldPauseFullScan(conditions: SystemConditions.current()) && !userStarted {
                setPaused(true)
                Thread.sleep(forTimeInterval: 30)
                continue
            }
            setPaused(false)
            let slice = Array(files[ScanBatches.next(in: files, from: index)])
            let report = service.scan(paths: slice)
            report.findings.forEach(record)
            // Stopped or paused partway. The checks above decide which, and a paused scan runs
            // these files again when it resumes.
            if report.interrupted { continue }
            findings += report.findings.count
            problems += report.engineErrors
            skipped += report.skipped.count
            gaps += report.skipped.map { CoverageGap(path: $0, reason: "File could not be scanned fully") }
            gaps += report.engineErrors.map { CoverageGap(path: "<scan engine>", reason: $0) }
            completedFiles += report.scannedFiles
            index += slice.count
            setProgress(Double(index) / Double(max(files.count, 1)))
        }
        let cancelled = isCancelled() || enumeration.interrupted
        control.lock(); scanProgress = nil; scanPaused = false; userPaused = false
        control.unlock()
        let name = kind == .quick ? "Quick scan" : "Full scan"
        if skipped > 0 { problems.append("\(skipped) files could not be scanned fully; details are retained in scan coverage.") }
        let uniqueProblems = Array(Set(problems)).sorted()
        if service.engines.isEmpty { gaps.append(CoverageGap(path: "<scan engine>", reason: ScanService.noEnginesError)) }
        let coverage = ScanCoverage(startedAt: scanStarted, finishedAt: Date(), attemptedFiles: index,
                                    scannedFiles: completedFiles, gaps: gaps, excluded: enumeration.excluded,
                                    interrupted: cancelled)
        store.update { state in
            state.lastScanCoverage = coverage
            // A stopped scan proves nothing, so it never clears an earlier failure.
            if !cancelled { state.lastScanProblems = uniqueProblems }
            if ScanCompletion.clearsDownloadProblems(coverageComplete: coverage.complete, scanProblems: uniqueProblems,
                                                     observedGeneration: failureGeneration,
                                                     currentGeneration: state.downloadFailureGeneration) {
                state.downloadProblems = []
            }
            // A scan only counts as done when every engine ran. Otherwise it runs again.
            if coverage.complete && uniqueProblems.isEmpty {
                if kind == .quick { state.lastQuickScan = Date() } else { state.lastFullScan = Date() }
            }
            let outcome: String
            if cancelled { outcome = "stopped" }
            else if !uniqueProblems.isEmpty { outcome = "incomplete, \(uniqueProblems.count) coverage problems" }
            else { outcome = findings == 0 ? "nothing found" : "\(findings) found" }
            let note = skipped > 0 ? ", \(skipped) files not fully scanned" : ""
            state.activity.append(ActivityEntry(text: "\(name), \(outcome)\(note)"))
        }
    }

    private func enumerateFiles(roots: [URL]) -> ScanEnumeration {
        let skip = [Paths.support.path, "/Library/Caches", Paths.home.appendingPathComponent("Library/Caches").path]
        // User Applications and Downloads may not yet exist on a new account.
        let optional = Set([Paths.home.appendingPathComponent("Applications").path, Paths.downloads.path])
        return ScanFileEnumerator.enumerate(roots: roots, excluded: skip, optionalRoots: optional,
                                             shouldStop: { [weak self] in self?.isCancelled() ?? true })
    }

    private func record(_ finding: Finding) {
        var isNew = false
        store.update { state in
            let merged = FindingLog.merge(finding, into: state.findings)
            state.findings = merged.findings
            if merged.isNew {
                state.activity.append(ActivityEntry(text: "Found: \(finding.title)"))
                isNew = true
            }
        }
        if isNew && finding.severity >= .medium { Notifier.post(finding) }
    }

    private func setProgress(_ value: Double) { control.lock(); scanProgress = value; control.unlock() }
    private func setPaused(_ value: Bool) { control.lock(); scanPaused = value; control.unlock() }
    private func isUserPaused() -> Bool { control.lock(); defer { control.unlock() }; return userPaused }
    private func isCancelled() -> Bool { control.lock(); defer { control.unlock() }; return scanCancelled }

    // MARK: Definitions

    /// Runs ClamAV's own updater into a staging folder, then installs through the five-step store.
    @discardableResult
    private func refreshClamAV() -> String? {
        defer { refreshDefinitionView() }
        store.update { $0.lastClamAVCheck = Date() }
        guard let freshclam = Paths.tool("freshclam"), let clamscan = Paths.tool("clamscan") else {
            return "ClamAV isn't installed. Install it with: brew install clamav"
        }
        // freshclam keeps its own folder between runs so it downloads small daily diffs, not
        // full databases. ClamAV's CDN blocks clients that re-download everything. freshclam
        // verifies ClamAV's signatures on the .cvd files itself.
        let mirror = Paths.support.appendingPathComponent("freshclam", isDirectory: true)
        try? FileManager.default.createDirectory(at: mirror, withIntermediateDirectories: true)
        // Homebrew ships only a sample freshclam.conf, and freshclam refuses to run without one.
        // OpenScout writes its own so it never depends on, or edits, the system copy.
        let config = Paths.support.appendingPathComponent("freshclam.conf")
        do {
            try "DatabaseMirror database.clamav.net\n".write(to: config, atomically: true, encoding: .utf8)
        } catch {
            return "ClamAV update failed: couldn't write freshclam.conf (\(error))"
        }
        let result = ProcessCommandRunner().run(freshclam, ["--config-file=\(config.path)", "--datadir=\(mirror.path)",
                                                            "--stdout", "--no-warnings"], timeout: 900)
        guard result.exitCode == 0 else {
            // With --stdout, freshclam writes its errors to standard output.
            let detail = result.stderr.isEmpty ? result.stdout : result.stderr
            return "ClamAV update failed: \(detail.suffix(300))"
        }
        do {
            let names = try FileManager.default.contentsOfDirectory(atPath: mirror.path)
                .filter { $0.hasSuffix(".cvd") || $0.hasSuffix(".cld") }
            let download = Paths.support.appendingPathComponent("clamav-candidate", isDirectory: true)
            try? FileManager.default.removeItem(at: download)
            try FileManager.default.createDirectory(at: download, withIntermediateDirectories: true)
            // The manifest records exactly what freshclam produced, so a file swapped between
            // this copy and the install is caught.
            var files: [String: String] = [:]
            for name in names {
                try FileManager.default.copyItem(at: mirror.appendingPathComponent(name),
                                                 to: download.appendingPathComponent(name))
                files[name] = try Hashing.sha256(fileAt: download.appendingPathComponent(name))
            }
            // Most checks find nothing new. The installed set has already been tested, so there's
            // nothing to scan or swap, and the check still counts as a fresh one.
            if definitions.isInstalled(source: "clamav", files: files) {
                store.update { $0.lastDefinitionsUpdate = Date() }
                return nil
            }
            // The same first set is already waiting for the person. Testing it again would only
            // hold it again.
            if definitions.isHeld(source: "clamav", files: files) {
                return Self.heldFirstInstallMessage
            }
            let version = ISO8601DateFormatter().string(from: Date())
            // The programs each installed app runs, capped so the test stays bounded. Scanning every
            // file inside every app ran past its timeout on Macs with large apps, so no update was
            // ever installed. See docs/decisions/0005-definitions-test-corpus.md.
            let corpus = DefinitionCorpus.select(applicationDirectories: [
                URL(fileURLWithPath: "/Applications"), Paths.home.appendingPathComponent("Applications"),
            ]).files
            let currentDB = definitions.currentDirectory(source: "clamav")
            let currentlyFlagged: Set<String> = FileManager.default.fileExists(atPath: currentDB.path)
                ? Set(ClamAVEngine(clamscanPath: clamscan, databaseDirectory: currentDB.path,
                                   timeout: DefinitionCorpus.scanTimeout)
                        .scan(paths: corpus).matches.map(\.path))
                : []
            try definitions.install(manifest: DefinitionManifest(source: "clamav", version: version, files: files),
                                    from: download, currentlyFlagged: currentlyFlagged) { staged in
                // Test the candidate set against those programs. Anything new it flags holds the update.
                // Unreadable files are already split out as skipped, so any error left means the
                // candidate set itself is broken (for example a malformed database) or the test
                // didn't finish. Never install it.
                try ClamAVEngine(clamscanPath: clamscan, databaseDirectory: staged.path,
                                 timeout: DefinitionCorpus.scanTimeout)
                    .corpusCheck(paths: corpus)
            }
            store.update {
                $0.lastDefinitionsUpdate = Date()
                $0.activity.append(ActivityEntry(text: "Definitions updated (ClamAV \(version))"))
            }
            return nil
        } catch DefinitionError.corpusCheckFailed(let flagged) {
            if definitions.heldInstall(source: "clamav") != nil {
                store.log("Held OpenScout's first ClamAV definitions: they flagged \(flagged.count) of your apps")
                return Self.heldFirstInstallMessage
            }
            let message = DefinitionMessages.discardedUpdate(flaggedCount: flagged.count)
            store.log(message.log)
            return message.status
        } catch EngineError.failed(tool: _, exitCode: _, stderr: let detail) {
            return "ClamAV update not installed. The test against your apps failed: \(detail)"
        } catch {
            return "ClamAV update failed: \(error)"
        }
    }

    // MARK: XPC

    private func refreshDefinitionView() {
        let held = definitions.heldInstall(source: "clamav")
            .map { HeldDefinitionsSummary(version: $0.manifest.version, flagged: $0.flagged, heldAt: $0.heldAt) }
        definitionView.set(DefinitionView(version: definitions.currentManifest(source: "clamav")?.version, held: held))
    }

    private func currentStatus() -> HelperStatus {
        control.lock()
        let progress = scanProgress
        let paused = scanPaused
        control.unlock()
        let posture = lastPosture.get()
        let fda = FullDiskAccessProbe.hasAccess(home: Paths.home)
        let view = definitionView.get()
        let state = store.read { $0 }
        let haveDefinitions = FileManager.default.fileExists(atPath: definitions.currentDirectory(source: "clamav").path)
        let haveEngine = haveDefinitions && view.version != nil && state.engineSelfTestPassed
        var problems = state.lastScanProblems + state.downloadProblems + Array(watcherProblems.get().values)
        if !haveEngine { problems.append(ScanService.noEnginesError) }
        if fda == nil { problems.append("Full Disk Access could not be verified.") }
        if let problem = store.persistenceProblem { problems.append(problem) }
        let inputs = ProtectionInputs(fullDiskAccess: fda, helperRunning: true, openFindings: state.findings.count,
                                      scanProgress: progress, lastDefinitionsUpdate: state.lastDefinitionsUpdate,
                                      enginesHealthy: problems.isEmpty, scanPaused: paused)
        let mark = ProtectionState.mark(for: inputs, now: Date())
        return HelperStatus(mark: mark,
                            accessibilityLabel: ProtectionState.accessibilityLabel(for: mark, inputs: inputs),
                            fullDiskAccess: fda, lastQuickScan: state.lastQuickScan, lastFullScan: state.lastFullScan,
                            lastDefinitionsUpdate: state.lastDefinitionsUpdate,
                            definitionsVersion: view.version,
                            scanProgress: progress, scanPaused: paused, findings: state.findings,
                            startupItems: state.startupBaseline, posture: posture,
                            recentActivity: Array(state.activity.suffix(20).reversed()),
                            settings: state.settings, problems: Array(Set(problems)).sorted(), heldDefinitions: view.held)
    }

    func status(reply: @escaping (Data?, String?) -> Void) {
        reply(try? StateStore.encoder.encode(currentStatus()), nil)
    }

    func startScan(kind: String, reply: @escaping (String?) -> Void) {
        guard let scanKind = ScanKind(rawValue: kind) else { return reply("Unknown scan kind") }
        let started = scans.start { [weak self] in self?.runScan(scanKind, userStarted: true) }
        reply(started ? nil : "A scan is already running. Stop it first to start another.")
    }

    func pauseScan(reply: @escaping (String?) -> Void) {
        control.lock(); userPaused = true; control.unlock()
        reply(nil)
    }

    func resumeScan(reply: @escaping (String?) -> Void) {
        control.lock(); userPaused = false; control.unlock()
        reply(nil)
    }

    func stopScan(reply: @escaping (String?) -> Void) {
        control.lock(); scanCancelled = true; control.unlock()
        reply(nil)
    }

    func quarantine(findingID: String, reply: @escaping (String?) -> Void) {
        guard let id = UUID(uuidString: findingID),
              let finding = store.read({ $0.findings.first { $0.id == id } }) else {
            return reply("That finding no longer exists")
        }
        do {
            if finding.evidence.engine == .startupWatcher,
               let item = try? StartupItemParser.parse(plistAt: URL(fileURLWithPath: finding.evidence.path)) {
                stopJobIfItOwns(plistPath: finding.evidence.path, label: item.label)
            }
            try quarantineStore.quarantine(fileAt: URL(fileURLWithPath: finding.evidence.path), finding: finding)
            store.update {
                $0.findings.removeAll { $0.id == id }
                $0.activity.append(ActivityEntry(text: "Quarantined \(URL(fileURLWithPath: finding.evidence.path).lastPathComponent)"))
            }
            reply(nil)
        } catch {
            reply("Couldn't quarantine: \(error)")
        }
    }

    func allow(findingID: String, confirmed: Bool, reply: @escaping (String?) -> Void) {
        guard confirmed else { return reply("Allow needs confirmation") }
        guard let id = UUID(uuidString: findingID),
              let finding = store.read({ $0.findings.first { $0.id == id } }),
              let sha = finding.evidence.sha256 ?? (try? Hashing.sha256(fileAt: URL(fileURLWithPath: finding.evidence.path))) else {
            return reply("That finding no longer exists")
        }
        do {
            try allowStore.allow(AllowEntry(path: finding.evidence.path, sha256: sha,
                                            reason: "Allowed by you from \(finding.evidence.ruleID)",
                                            programIdentity: finding.evidence.programIdentity))
            store.update {
                $0.findings.removeAll { $0.id == id }
                $0.activity.append(ActivityEntry(text: "Allowed \(URL(fileURLWithPath: finding.evidence.path).lastPathComponent)"))
            }
            reply(nil)
        } catch {
            reply("Couldn't save: \(error)")
        }
    }

    /// Stops a startup job before its plist is quarantined, but only when the loaded job with
    /// that label really comes from this plist. A hostile plist can claim any label, including
    /// OpenScout's own or another security tool's.
    private func stopJobIfItOwns(plistPath: String, label: String) {
        guard !label.hasPrefix("com.jaredjordan.openscout") else { return }
        let target = "gui/\(getuid())/\(label)"
        let printed = ProcessCommandRunner().run("/bin/launchctl", ["print", target], timeout: 15)
        guard printed.exitCode == 0,
              printed.stdout.split(whereSeparator: \.isNewline).contains(where: {
                  $0.trimmingCharacters(in: .whitespaces) == "path = \(plistPath)"
              }) else { return }
        _ = ProcessCommandRunner().run("/bin/launchctl", ["bootout", target], timeout: 15)
    }

    func quarantineRecords(reply: @escaping (Data?, String?) -> Void) {
        reply(try? StateStore.encoder.encode(quarantineStore.records()), nil)
    }

    func restore(recordID: String, reply: @escaping (String?) -> Void) {
        guard let id = UUID(uuidString: recordID) else { return reply("Unknown item") }
        do {
            let record = try quarantineStore.restore(id: id)
            // Restoring allows these exact bytes, so the same file isn't flagged again.
            try allowStore.allow(AllowEntry(path: record.originalPath, sha256: record.sha256,
                                            reason: "Restored from quarantine",
                                            programIdentity: record.finding.evidence.programIdentity))
            store.log("Restored \(URL(fileURLWithPath: record.originalPath).lastPathComponent)")
            reply(nil)
        } catch {
            reply("Couldn't restore: \(error)")
        }
    }

    func updateSettings(_ data: Data, reply: @escaping (String?) -> Void) {
        guard let settings = try? StateStore.decoder.decode(ScanSettings.self, from: data),
              (0...23).contains(settings.quickScanHour), (0...23).contains(settings.fullScanHour),
              (1...7).contains(settings.fullScanWeekday) else {
            return reply("Those settings aren't valid")
        }
        store.update { $0.settings = settings }
        reply(nil)
    }

    func updateDefinitions(reply: @escaping (String?) -> Void) {
        let last = store.read(\.lastClamAVCheck)
        if let last, Date().timeIntervalSince(last) < UpdatePolicy.clamAVMinimumInterval {
            return reply("Definitions were checked less than an hour ago. ClamAV blocks clients that check more often.")
        }
        work.async { [weak self] in reply(self?.refreshClamAV()) }
    }

    /// Written on the work queue and read by status calls on XPC threads, so it goes through the lock.
    private func setPosture(_ results: [PostureResult]) {
        lastPosture.set(results)
    }

    static let heldFirstInstallMessage =
        "ClamAV definitions are held because they flagged some of your apps. Review them in OpenScout."

    func releaseHeldDefinitions(version: String, confirmed: Bool, reply: @escaping (String?) -> Void) {
        guard confirmed else { return reply("Installing held definitions needs confirmation") }
        work.async { [weak self] in
            guard let self else { return reply("The helper is shutting down") }
            defer { self.refreshDefinitionView() }
            do {
                let held = try self.definitions.releaseHeld(source: "clamav", version: version)
                self.store.update {
                    $0.lastDefinitionsUpdate = Date()
                    $0.activity.append(ActivityEntry(
                        text: "Installed held ClamAV definitions after your review (\(held.flagged.count) apps flagged)"))
                }
                self.selfTestEngine()
                // What the set flagged becomes ordinary findings, so each one can be allowed,
                // quarantined or reported like any other.
                self.scanService().scan(paths: held.flagged).findings.forEach(self.record)
                reply(nil)
            } catch DefinitionError.nothingHeld {
                reply("There are no held definitions to install")
            } catch DefinitionError.heldSetChanged {
                reply("Newer definitions were held while you were reviewing. Review the new list before installing.")
            } catch DefinitionError.alreadyHaveDefinitions {
                reply("Definitions are already installed, so the held set was discarded")
            } catch {
                reply("Couldn't install the held definitions, so they were discarded: \(error)")
            }
        }
    }
}

// MARK: Notifications

extension HelperService: UNUserNotificationCenterDelegate {
    /// The Quarantine and Review buttons on a finding's notification. Before 0.1.0-alpha.6 no
    /// delegate was set, so neither button did anything.
    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let command = NotificationRouting.command(actionIdentifier: response.actionIdentifier,
                                                  userInfo: response.notification.request.content.userInfo)
        switch command {
        case .quarantine(let id):
            quarantine(findingID: id) { [weak self] problem in
                if let problem { self?.store.log("Quarantine from a notification: \(problem)") }
            }
        case .review:
            _ = ProcessCommandRunner().run("/usr/bin/open", ["-b", "com.jaredjordan.openscout"], timeout: 15)
        case .nothing:
            break
        }
        completionHandler()
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound])
    }
}
