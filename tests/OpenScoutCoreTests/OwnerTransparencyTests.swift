import Foundation
import XCTest
@testable import OpenScoutCore

/// The app hides nothing from the Mac's owner: what it missed, what failed, and what it really did.
final class OwnerTransparencyTests: XCTestCase {
    private func summary(found: Int = 0, _ gaps: [ScanGap], complete: Bool = true, files: Int = 100) -> ScanSummary {
        ScanSummary(kind: .quick, finishedAt: Date(), filesListed: files, found: found, gaps: gaps, complete: complete)
    }

    // MARK: What a scan missed

    func testNothingFoundIsNeverSaidWithoutWhatWasMissed() {
        XCTAssertEqual(OwnerMessages.scanResult(summary([])), "nothing found")
        let gaps = [ScanGap(path: "/a", reason: .notAllowed), ScanGap(path: "/b", reason: .tooLarge),
                    ScanGap(path: "/c", reason: .folderNotAllowed)]
        XCTAssertEqual(OwnerMessages.scanResult(summary(gaps)),
                       "nothing found, but 2 files and 1 folder couldn't be fully checked")
        XCTAssertTrue(OwnerMessages.scanResult(summary([], complete: false)).contains("didn't finish properly"))
    }

    func testTheCountCoversGapsThatArentListed() {
        let gaps = (0..<700).map { ScanGap(path: "/f\($0)", reason: .notAllowed) } + [ScanGap(path: "/dir", reason: .folderNotAllowed)]
        let result = summary(gaps + gaps, files: 1_000)
        XCTAssertEqual(result.skippedFiles, 700)
        XCTAssertEqual(result.skippedFolders, 1)
        XCTAssertEqual(result.gaps.count, 500)
        XCTAssertEqual(result.gaps.first?.path, "/dir", "folders hide the most, so they come first")
        XCTAssertEqual(result.unlistedGaps, 201)
        XCTAssertEqual(result.filesChecked, 300)
    }

    func testEverySkippedFileHasItsReason() throws {
        let dir = try makeTempDir()
        let big = dir.appendingPathComponent("big").path
        try Data(repeating: 0, count: 50).write(to: URL(fileURLWithPath: big))
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(
            exitCode: 2, stdout: "/d/limit: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n", stderr: "/d/gone: No such file or directory\n")
        var engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        engine.sizeLimitBytes = 10
        let report = ScanService(engines: [engine]).scan(paths: [big, "/d/limit", "/d/gone", "/d/ok"])
        XCTAssertEqual(Set(report.gaps), [ScanGap(path: big, reason: .tooLarge), ScanGap(path: "/d/limit", reason: .hitLimit),
                                          ScanGap(path: "/d/gone", reason: .unreadable)])
        XCTAssertEqual(report.gaps.map(\.path), report.skipped)
    }

    func testTheWalkListsFilesAndLeavesOutWhatDoesntExist() throws {
        let dir = try makeTempDir()
        let fm = FileManager.default
        try fm.createDirectory(at: dir.appendingPathComponent("sub/skip"), withIntermediateDirectories: true)
        for name in ["one", "sub/two", "sub/skip/three"] { try Data("x".utf8).write(to: dir.appendingPathComponent(name)) }
        let walk = FileWalker.walk(roots: [dir, dir.appendingPathComponent("nothing-here")],
                                   excluding: [dir.appendingPathComponent("sub/skip").path])
        XCTAssertEqual(Set(walk.files.map { URL(fileURLWithPath: $0).lastPathComponent }), ["one", "two"])
        XCTAssertEqual(walk.gaps, [])
    }

    func testALeftOutFolderIsLeftOutUnderEitherOfItsNames() throws {
        let dir = try makeTempDir()
        let fm = FileManager.default
        let real = dir.appendingPathComponent("real"), alias = dir.appendingPathComponent("alias")
        try fm.createDirectory(at: real.appendingPathComponent("skip"), withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: alias, withDestinationURL: real)
        for name in ["one", "skip/two"] { try Data("x".utf8).write(to: real.appendingPathComponent(name)) }
        for (root, skip) in [(real, alias), (alias, real), (alias, alias)] {
            // A trailing "/." makes the walk go through the link, as it does for /var on a Mac.
            let walk = FileWalker.walk(roots: [URL(fileURLWithPath: root.path + "/.")],
                                       excluding: [skip.appendingPathComponent("skip").path])
            XCTAssertFalse(walk.files.contains { $0.hasSuffix("two") }, "\(root.lastPathComponent), \(skip.lastPathComponent)")
            XCTAssertTrue(walk.files.contains { $0.hasSuffix("one") }, "the rest is still scanned")
        }
    }

    func testAFolderItCantOpenIsReported() throws {
        try XCTSkipIf(NSUserName() == "root", "root can open every folder")
        let dir = try makeTempDir()
        let fm = FileManager.default
        let locked = dir.appendingPathComponent("locked")
        try fm.createDirectory(at: locked, withIntermediateDirectories: true)
        try Data("x".utf8).write(to: locked.appendingPathComponent("hidden"))
        try Data("x".utf8).write(to: dir.appendingPathComponent("seen"))
        try fm.setAttributes([.posixPermissions: 0], ofItemAtPath: locked.path)
        defer { try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: locked.path) }
        let inside = FileWalker.walk(roots: [dir], excluding: [])
        XCTAssertEqual(inside.files.map { URL(fileURLWithPath: $0).lastPathComponent }, ["seen"])
        XCTAssertEqual(inside.gaps.map { URL(fileURLWithPath: $0.path).lastPathComponent }, ["locked"])
        XCTAssertEqual(inside.gaps.map(\.reason), [.folderNotAllowed])
        let root = FileWalker.walk(roots: [locked], excluding: [])
        XCTAssertEqual(root, FileWalk(files: [], gaps: [ScanGap(path: locked.path, reason: .folderNotAllowed)]))
        XCTAssertFalse(isMissing(atPath: locked.appendingPathComponent("hidden").path), "blocked isn't gone")
    }

    func testGoneMeansGone() throws {
        let dir = try makeTempDir()
        XCTAssertTrue(isMissing(atPath: dir.path + "/nope"))
        try FileManager.default.createSymbolicLink(atPath: dir.path + "/link", withDestinationPath: "/nonexistent")
        XCTAssertFalse(isMissing(atPath: dir.path + "/link"), "a link whose target is gone is still there")
    }

    // MARK: The menu

    func testOneProblemNeverHidesAnother() {
        let all = MenuSections.visible(helperAnswering: true, fullDiskAccess: false, definitionsHeld: true, problems: 2,
                                       scanRunning: true, findings: 3, hasLastScan: true)
        XCTAssertEqual(Set(all), [.scan, .findings, .fullDiskAccessOff, .heldDefinitions, .problems, .lastScan])
        XCTAssertEqual(MenuSections.visible(helperAnswering: true, fullDiskAccess: nil, definitionsHeld: false, problems: 0,
                                            scanRunning: false, findings: 0, hasLastScan: false), [.fullDiskAccessUnknown])
        XCTAssertEqual(MenuSections.visible(helperAnswering: false, fullDiskAccess: nil, definitionsHeld: false, problems: 0,
                                            scanRunning: false, findings: 0, hasLastScan: false), [.helperNotRunning])
    }

    // MARK: Startup items

    private final class LaunchctlRunner: CommandRunner, @unchecked Sendable {
        var prints: [CommandResult]
        var bootouts = 0
        init(_ prints: [CommandResult]) { self.prints = prints }
        func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
            if arguments.first == "bootout" { bootouts += 1; return CommandResult(exitCode: 0, stdout: "") }
            return prints.count > 1 ? prints.removeFirst() : prints[0]
        }
    }

    func testStoppingAStartupProgramReportsWhatReallyHappened() {
        let plist = "/Users/me/Library/LaunchAgents/x.plist"
        let loaded = CommandResult(exitCode: 0, stdout: "gui/501/x = {\n\tpath = \(plist)\n}")
        let gone = CommandResult(exitCode: 113, stdout: "", stderr: "Could not find service")
        func stop(_ prints: [CommandResult], plist: String = plist, label: String = "x") -> (StartupStopOutcome, Int) {
            let runner = LaunchctlRunner(prints)
            return (StartupJob.stop(plistPath: plist, label: label, uid: 501, runner: runner, wait: {}), runner.bootouts)
        }
        XCTAssertTrue(stop([loaded, gone]) == (.stopped, 1))
        XCTAssertTrue(stop([loaded, loaded, gone]) == (.stopped, 1), "macOS can take a moment")
        XCTAssertTrue(stop([loaded]) == (.stillRunning, 1))
        XCTAssertTrue(stop([gone]) == (.notLoaded, 0))
        XCTAssertTrue(stop([CommandResult(exitCode: -1, stdout: "", timedOut: true)]) == (.unknown, 0))
        XCTAssertTrue(stop([CommandResult(exitCode: 0, stdout: "path = /other.plist")]) == (.unknown, 0), "someone else's job")
        XCTAssertTrue(stop([gone], plist: "/Library/LaunchDaemons/x.plist") == (.unknown, 0))
        XCTAssertTrue(stop([loaded], label: "com.jaredjordan.openscout.helper") == (.unknown, 0))
    }

    func testQuarantiningAStartupItemSaysTheProgramStays() throws {
        for outcome in [StartupStopOutcome.stopped, .notLoaded, .stillRunning, .unknown] {
            let text = OwnerMessages.startupQuarantined(name: "x.plist", program: "/opt/x", outcome: outcome)
            XCTAssertTrue(text.contains("still on your Mac, at /opt/x"), text)
        }
        let dir = try makeTempDir()
        let file = dir.appendingPathComponent("x.plist")
        try Data("x".utf8).write(to: file)
        let store = try QuarantineStore(root: dir.appendingPathComponent("Q"))
        try store.quarantine(fileAt: file, finding: sampleFinding(path: file.path), note: "What happened")
        XCTAssertEqual(store.records().first?.note, "What happened")
    }

    func testFailuresAreExplainedInWords() {
        let errors: [Error] = [QuarantineError.sourceMissing("/a"), QuarantineError.notARegularFile("/a"),
                               QuarantineError.recordMissing(UUID()), QuarantineError.destinationOccupied("/a"),
                               QuarantineError.payloadChanged(UUID())]
        for error in errors {
            let text = OwnerMessages.quarantineFailed(name: "a", error: error, outcome: .stopped)
            XCTAssertFalse(text.contains("(\""), text)
            XCTAssertTrue(text.contains("did stop the program"), text)
        }
    }

    // MARK: Who made it

    func testNobodyIsOnlySaidAfterACheck() throws {
        let file = try makeTempDir().appendingPathComponent("bad")
        try Data("x".utf8).write(to: file)
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "\(file.path): Bad FOUND\n")
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        func evidence(_ info: SignatureInfo?) -> Evidence {
            var check: (@Sendable (String) -> SignatureInfo)?
            if let info { check = { _ in info } }
            return ScanService(engines: [engine], signature: check).scan(paths: [file.path]).findings[0].evidence
        }
        let unchecked = evidence(nil)
        XCTAssertEqual(unchecked.signerLine, "Not checked")
        XCTAssertEqual(unchecked.teamIDLine, "Not checked")
        XCTAssertNil(unchecked.notarizedLine)
        XCTAssertEqual(evidence(SignatureInfo(isSigned: false, notarized: false)).signerLine, "Nobody")
        XCTAssertEqual(evidence(SignatureInfo(isSigned: true, authority: "Plex, Inc.", notarized: true)).signerLine, "Plex, Inc.")
        let broken = evidence(SignatureInfo(isSigned: false, authority: "Plex, Inc.", notarized: false, problem: SignatureInfo.invalidProblem))
        XCTAssertTrue(broken.signerLine.hasPrefix("Not trusted"), "a broken signature proves nothing about the maker")
        let slow = evidence(SignatureInfo(isSigned: false, notarized: false, problem: SignatureInfo.timedOutProblem))
        XCTAssertTrue(slow.signerLine.hasPrefix("Couldn't tell"))
        XCTAssertNil(slow.notarizedLine)
    }

    func testSignatureChecksAreCappedAndTheRestSaySo() {
        let files = (0..<60).map { "/d/\($0)" }
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: files.map { "\($0): Bad FOUND\n" }.joined())
        let report = ScanService(engines: [ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)],
                                 signature: { _ in SignatureInfo(isSigned: false, notarized: false) }).scan(paths: files)
        XCTAssertEqual(report.findings.count, 60)
        XCTAssertEqual(report.findings.filter { $0.evidence.signerLine == "Not checked" }.count, 10)
    }

    // MARK: Saved data and wording

    func testFindingsAndRecordsSavedByOlderVersionsStillLoad() throws {
        var finding = sampleFinding()
        finding.evidence.notarized = false
        let record = QuarantineRecord(id: UUID(), originalPath: "/a", originalPermissions: 0o644, sha256: "x",
                                      quarantinedAt: Date(timeIntervalSince1970: 0), finding: finding)
        let data = try JSONEncoder.openScout.encode(record)
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("signatureStatus") || text.contains("\"note\""), "same shape as an older record")
        let loaded = try JSONDecoder.openScout.decode(QuarantineRecord.self, from: data)
        XCTAssertNil(loaded.note)
        XCTAssertEqual(loaded.finding.evidence.signerLine, "Nobody", "an older startup finding was checked")
    }

    func testThePrivacyTextNamesWhatTheUpdaterSends() {
        for part in ["version", "type of Mac", "random ID", "internet address"] {
            XCTAssertTrue(OwnerMessages.updaterSends.contains(part), part)
        }
    }
}
