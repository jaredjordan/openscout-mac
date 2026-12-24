import Foundation
import XCTest
@testable import OpenScoutCore

/// Second verification round, 2026-12-24. Each test repeats one bug against the old behavior,
/// moved unchanged into the core so it can run here, and must pass once the bug is fixed.
final class RoundTwoTests: XCTestCase {
    // MARK: OS-BUG-006

    func testACleanScanClearsOnlyDownloadsFailuresFromBeforeItStarted() {
        let start = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertTrue(ScanCompletion.clearsDownloadProblems(cancelled: false, scanProblems: [], scanStarted: start,
                                                            lastDownloadFailure: start.addingTimeInterval(-60)),
                      "a failure from before the scan is cleared by a clean scan")
        XCTAssertTrue(ScanCompletion.clearsDownloadProblems(cancelled: false, scanProblems: [], scanStarted: start,
                                                            lastDownloadFailure: nil))
        XCTAssertFalse(ScanCompletion.clearsDownloadProblems(cancelled: false, scanProblems: [], scanStarted: start,
                                                             lastDownloadFailure: start.addingTimeInterval(60)),
                       "a failure during the scan is about a file the scan may not have seen")
        XCTAssertFalse(ScanCompletion.clearsDownloadProblems(cancelled: true, scanProblems: [], scanStarted: start,
                                                             lastDownloadFailure: nil))
        XCTAssertFalse(ScanCompletion.clearsDownloadProblems(cancelled: false, scanProblems: ["clamscan timed out"],
                                                             scanStarted: start, lastDownloadFailure: nil))
    }

    // MARK: OS-BUG-008

    func testADiscardedUpdateSaysItWasNotInstalled() {
        let message = DefinitionMessages.discardedUpdate(flaggedCount: 3)
        XCTAssertTrue(message.status.contains("not installed"), message.status)
        XCTAssertFalse(message.status.lowercased().contains("held"), "nothing is held, so there's nothing to review")
        XCTAssertFalse(message.log.lowercased().contains("held"), message.log)
        XCTAssertTrue(message.status.contains("current definitions stay in use"), message.status)
    }

    // MARK: OS-BUG-010

    private func item(sha: String = "plist-1") -> StartupItem {
        StartupItem(plistPath: "/Library/LaunchAgents/com.example.agent.plist", label: "com.example.agent",
                    program: "/Applications/Example.app/Contents/MacOS/agent", arguments: [],
                    runAtLoad: true, keepAlive: false, plistSHA256: sha)
    }

    private func allowStore(programIdentity: String?) throws -> AllowStore {
        let store = AllowStore(fileURL: try makeTempDir().appendingPathComponent("allow.json"))
        try store.allow(AllowEntry(path: item().plistPath, sha256: "plist-1", reason: "test",
                                   programIdentity: programIdentity))
        return store
    }

    func testAnAllowedStartupItemIsFlaggedAgainWhenItsProgramChanges() throws {
        let store = try allowStore(programIdentity: "sha256:old")
        let result = StartupCheck.evaluate(
            scan: StartupScanResult(items: [item()], unreadable: []), baseline: [item()], allowStore: store,
            signature: { _ in SignatureInfo(isSigned: false) }, programIdentity: { _, _ in "sha256:new" })
        XCTAssertEqual(result.findings.count, 1, "the plist is the same, but the program it runs isn't")
        XCTAssertEqual(result.findings.first?.evidence.programIdentity, "sha256:new")
    }

    func testASignedUpdateToAnAllowedProgramIsNotFlagged() throws {
        let identity = "team:ABCDE12345:com.example.agent"
        let store = try allowStore(programIdentity: identity)
        let result = StartupCheck.evaluate(
            scan: StartupScanResult(items: [item()], unreadable: []), baseline: [item()], allowStore: store,
            signature: { _ in SignatureInfo(isSigned: true, teamID: "ABCDE12345", identifier: "com.example.agent") },
            programIdentity: { _, _ in identity })
        XCTAssertTrue(result.findings.isEmpty, "a routine update signed by the same developer isn't news")
    }

    func testProgramIdentityUsesTheDeveloperForSignedProgramsAndTheBytesOtherwise() throws {
        let signed = SignatureInfo(isSigned: true, teamID: "ABCDE12345", identifier: "com.example.agent")
        XCTAssertEqual(StartupApproval.programIdentity(item: item(), signature: signed), "team:ABCDE12345:com.example.agent")

        let program = try makeTempDir().appendingPathComponent("agent")
        try Data("#!/bin/sh\n".utf8).write(to: program)
        let unsignedItem = StartupItem(plistPath: "/p.plist", label: "x", program: program.path, arguments: [],
                                       runAtLoad: true, keepAlive: false, plistSHA256: "p")
        let expected = "sha256:" + (try Hashing.sha256(fileAt: program))
        XCTAssertEqual(StartupApproval.programIdentity(item: unsignedItem, signature: SignatureInfo(isSigned: false)), expected)
    }

    func testAChangedFindingReplacesTheOpenOneAndCountsAsNew() {
        func finding(_ sha: String) -> Finding {
            Finding(title: "t", summary: "s", recommendation: "r", severity: .medium,
                    evidence: Evidence(path: "/p.plist", sha256: sha, engine: .startupWatcher, ruleID: "OS-STARTUP-0001"))
        }
        let open = [finding("one")]
        let same = FindingLog.merge(finding("one"), into: open)
        XCTAssertFalse(same.isNew)
        XCTAssertEqual(same.findings.count, 1)
        let changed = FindingLog.merge(finding("two"), into: open)
        XCTAssertTrue(changed.isNew, "a changed item is news even while the old finding is open")
        XCTAssertEqual(changed.findings.map(\.evidence.sha256), ["two"])
    }

    // MARK: OS-BUG-011

    func testAPausedScanIsReadAsPaused() {
        let inputs = ProtectionInputs(fullDiskAccess: true, helperRunning: true, openFindings: 0, scanProgress: 0.4,
                                      lastDefinitionsUpdate: Date(), scanPaused: true)
        let mark = ProtectionState.mark(for: inputs, now: Date())
        XCTAssertTrue(ProtectionState.accessibilityLabel(for: mark, inputs: inputs).contains("paused"))
    }

    func testStartingAScanDoesNotHoldTheQueueThatStartedIt() {
        let runner = ScanRunner()
        let gate = DispatchSemaphore(value: 0)
        let returned = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            runner.start { gate.wait() }
            returned.signal()
        }
        XCTAssertEqual(returned.wait(timeout: .now() + 2), .success,
                       "the timer's queue must stay free while a scan runs or waits")
        gate.signal()
    }

    func testOnlyOneScanRunsAtATime() {
        let runner = ScanRunner()
        let gate = DispatchSemaphore(value: 0)
        let finished = DispatchSemaphore(value: 0)
        XCTAssertTrue(runner.start { gate.wait(); finished.signal() })
        XCTAssertFalse(runner.start {}, "a second scheduled scan is dropped while one runs")
        gate.signal()
        XCTAssertEqual(finished.wait(timeout: .now() + 2), .success)
        let next = DispatchSemaphore(value: 0)
        var started = false
        for _ in 0..<50 where !started {
            started = runner.start { next.signal() }
            if !started { Thread.sleep(forTimeInterval: 0.02) }
        }
        XCTAssertTrue(started)
        XCTAssertEqual(next.wait(timeout: .now() + 2), .success)
    }

    // MARK: OS-BUG-012

    func testNotificationButtonsReachTheHelper() {
        let id = UUID().uuidString
        XCTAssertEqual(NotificationRouting.command(actionIdentifier: NotificationRouting.quarantineAction,
                                                   userInfo: ["findingID": id]), .quarantine(findingID: id))
        XCTAssertEqual(NotificationRouting.command(actionIdentifier: NotificationRouting.reviewAction,
                                                   userInfo: ["findingID": id]), .review(findingID: id))
        XCTAssertEqual(NotificationRouting.command(actionIdentifier: NotificationRouting.defaultAction,
                                                   userInfo: [:]), .review(findingID: nil))
        XCTAssertEqual(NotificationRouting.command(actionIdentifier: NotificationRouting.quarantineAction,
                                                   userInfo: ["findingID": "../../etc"]), .nothing,
                       "only a finding id is acted on")
        XCTAssertEqual(NotificationRouting.command(actionIdentifier: NotificationRouting.dismissAction,
                                                   userInfo: ["findingID": id]), .nothing)
    }

    // MARK: OS-BUG-013

    func testAZipEntryOverTheSizeLimitIsListedAsTooLarge() throws {
        let zip = try makeTempDir().appendingPathComponent("big.zip")
        try writeZip(at: zip, entryName: "inner.bin", uncompressedSize: 600_000_000)
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 0, stdout: "")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: [zip.path])
        XCTAssertEqual(result.skipped, [zip.path], "ClamAV scans only the start of that entry, so it isn't clean")
        XCTAssertTrue(result.matches.isEmpty)
    }

    // MARK: OS-BUG-014

    func testAZipWithOnlySmallEntriesIsNotListed() throws {
        let zip = try makeTempDir().appendingPathComponent("small.zip")
        try writeZip(at: zip, entryName: "inner.bin", uncompressedSize: 1_000)
        XCTAssertFalse(ArchiveInspector.hasEntry(atPath: zip.path, largerThan: 512 * 1024 * 1024))
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: zip.path, largerThan: 999))
        // Data in front of the zip, as in a self-extracting archive, doesn't hide the entry.
        let padded = zip.deletingLastPathComponent().appendingPathComponent("padded.zip")
        let big = zip.deletingLastPathComponent().appendingPathComponent("big.zip")
        try writeZip(at: big, entryName: "inner.bin", uncompressedSize: 600_000_000)
        try (Data(repeating: 0x41, count: 15) + Data(contentsOf: big)).write(to: padded)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: padded.path, largerThan: 512 * 1024 * 1024))
        // A record between the directory and its end record (a zip64 locator is 20 bytes) moves
        // the directory away from the end record, so the offset the zip records is used.
        var located = try Data(contentsOf: big)
        located.insert(contentsOf: [0x50, 0x4B, 0x06, 0x07] + [UInt8](repeating: 0, count: 16),
                       at: located.count - 22)
        let withLocator = zip.deletingLastPathComponent().appendingPathComponent("locator.zip")
        try located.write(to: withLocator)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: withLocator.path, largerThan: 512 * 1024 * 1024))
        // A zip with a comment after its end record is still found.
        var commented = try Data(contentsOf: big)
        commented[commented.count - 2] = 10
        commented.append(Data("a comment!".utf8))
        let withComment = zip.deletingLastPathComponent().appendingPathComponent("comment.zip")
        try commented.write(to: withComment)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: withComment.path, largerThan: 512 * 1024 * 1024))
        // Nor do a name that isn't a zip's and data in front hide one with a comment.
        let disguised = zip.deletingLastPathComponent().appendingPathComponent("notes.txt")
        try (Data(repeating: 0x41, count: 15) + commented).write(to: disguised)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: disguised.path, largerThan: 512 * 1024 * 1024))
        let notZip = zip.deletingLastPathComponent().appendingPathComponent("plain.txt")
        try Data("PK but not a zip".utf8).write(to: notZip)
        XCTAssertFalse(ArchiveInspector.hasEntry(atPath: notZip.path, largerThan: 0))
    }

    func testAnUnreadableStartupPlistBecomesAFinding() throws {
        let store = AllowStore(fileURL: try makeTempDir().appendingPathComponent("allow.json"))
        let result = StartupCheck.evaluate(
            scan: StartupScanResult(items: [], unreadable: ["/Library/LaunchAgents/odd.plist"]), baseline: [],
            allowStore: store, signature: { _ in SignatureInfo(isSigned: false) }, programIdentity: { _, _ in nil })
        XCTAssertEqual(result.findings.map(\.evidence.path), ["/Library/LaunchAgents/odd.plist"])
    }

    func testAnAllowedUnreadableStartupFileStaysAllowed() throws {
        let path = "/Library/LaunchAgents/odd.plist"
        let store = AllowStore(fileURL: try makeTempDir().appendingPathComponent("allow.json"))
        try store.allow(AllowEntry(path: path, sha256: StartupApproval.unreadableToken(path: path), reason: "test"))
        let result = StartupCheck.evaluate(
            scan: StartupScanResult(items: [], unreadable: [path]), baseline: [], allowStore: store,
            signature: { _ in SignatureInfo(isSigned: false) }, programIdentity: { _, _ in nil })
        XCTAssertTrue(result.findings.isEmpty, "allowing it once is enough")
    }

    private func recheck(_ store: AllowStore, info: SignatureInfo, identity: String) -> [Finding] {
        StartupCheck.evaluate(
            scan: StartupScanResult(items: [item()], unreadable: []), baseline: [item()], allowStore: store,
            signature: { _ in info }, programIdentity: { _, _ in identity }).findings
    }

    func testAMissingProgramIsCheckedAgainLater() throws {
        let store = try allowStore(programIdentity: "team:ABCDE12345:com.example.agent")
        let missing = recheck(store, info: SignatureInfo(isSigned: false), identity: "unreadable:/nonexistent/agent")
        XCTAssertTrue(missing.isEmpty, "a program that isn't there can't be running")
    }

    func testAProgramThatIsThereButUnreadableIsFlagged() throws {
        let store = try allowStore(programIdentity: "team:ABCDE12345:com.example.agent")
        let present = try makeTempDir().appendingPathComponent("agent")
        try Data("x".utf8).write(to: present)
        let findings = recheck(store, info: SignatureInfo(isSigned: false), identity: "unreadable:\(present.path)")
        XCTAssertEqual(findings.map(\.evidence.ruleID), ["OS-STARTUP-0005"],
                       "launchd can still run a program OpenScout can't read")
    }

    func testATimedOutCheckIsShownAsUnverifiedNotAsASwap() throws {
        let store = try allowStore(programIdentity: "team:ABCDE12345:com.example.agent")
        let timedOut = SignatureInfo(isSigned: false, problem: SignatureInfo.timedOutProblem)
        let findings = recheck(store, info: timedOut, identity: "sha256:abc")
        XCTAssertEqual(findings.count, 1, "a check that never finishes can't hide the item")
        XCTAssertEqual(findings.first?.title, "Startup item OpenScout couldn't verify")
        XCTAssertFalse(findings.first?.summary.contains("isn't validly signed") ?? true)
        XCTAssertFalse(findings.first?.recommendation.contains("Quarantine") ?? true)
    }

    func testADifferentUnreadableFileAtTheSamePathIsFlaggedAgain() throws {
        let dir = try makeTempDir()
        let path = dir.appendingPathComponent("odd.plist").path
        try Data("a".utf8).write(to: URL(fileURLWithPath: path))
        let first = StartupApproval.unreadableToken(path: path)
        try Data("bb".utf8).write(to: URL(fileURLWithPath: path))
        XCTAssertNotEqual(first, StartupApproval.unreadableToken(path: path))
        let gone = dir.appendingPathComponent("gone.plist").path
        XCTAssertTrue(StartupApproval.unreadableToken(path: gone).hasPrefix("unreadable:"))
    }

    func testAnItemWithNoProgramCanBeAllowed() {
        let noProgram = StartupItem(plistPath: "/p.plist", label: "x", program: nil, arguments: [],
                                    runAtLoad: false, keepAlive: false, plistSHA256: "p")
        XCTAssertEqual(StartupApproval.programIdentity(item: noProgram, signature: nil), "no-program")
    }

    // MARK: OS-BUG-015

    func testCraftedNamesInsideAScannedFolderCantForgeResults() throws {
        let dir = try makeTempDir()
        let decoy = dir.appendingPathComponent("decoy").path
        let crafted = dir.appendingPathComponent("decoy: Heuristics.Limits.Exceeded.MaxFileSize FOUND\u{2028}x").path
        try Data("a".utf8).write(to: URL(fileURLWithPath: decoy))
        try Data("b".utf8).write(to: URL(fileURLWithPath: crafted))
        let runner = FolderAwareRunner(folder: dir.path, crafted: crafted)
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
            .scan(paths: [dir.path], recursive: true)
        XCTAssertEqual(result.matches.map(\.path), [crafted])
        XCTAssertFalse(result.skipped.contains(decoy), "the decoy must not be marked as skipped by forged output")
    }

    // MARK: Signature concerns from round 1

    // MARK: OS-BUG-016

    func testSignatureVerificationDoesNotRejectFinderMetadata() {
        let runner = FakeRunner()
        runner.results["/usr/bin/codesign"] = CommandResult(exitCode: 0, stdout: "", stderr: """
            Identifier=com.google.Chrome
            Authority=Developer ID Application: Google LLC (EQHXZ8M8AV)
            TeamIdentifier=EQHXZ8M8AV
            """)
        runner.results["/usr/sbin/spctl"] = CommandResult(exitCode: 0, stdout: "", stderr: "accepted\nsource=Notarized Developer ID")
        let info = SignatureChecker(runner: runner).check(path: "/Applications/Google Chrome.app")
        XCTAssertTrue(info.isSigned)
        let verify = runner.calls.first { $0.1.first == "--verify" }
        XCTAssertNotNil(verify)
        XCTAssertFalse(verify?.1.contains("--strict") == true,
                       "--strict fails validly signed apps over a Finder attribute on a folder")
    }

    func testASignatureCheckThatTimesOutIsNotReportedAsTampering() {
        let runner = CodesignRunner()
        let info = SignatureChecker(runner: runner).check(path: "/Applications/Example.app")
        XCTAssertNotEqual(info.problem, SignatureInfo.invalidProblem, "a timeout says nothing about the bytes")
        XCTAssertEqual(info.problem?.contains("couldn't finish"), true, info.problem ?? "nil")
    }
}

/// A clamscan stand-in that prints a detection for the crafted file whenever its run includes
/// that file, or the folder holding it, as real clamscan would.
private final class FolderAwareRunner: CommandRunner, @unchecked Sendable {
    let folder: String
    let crafted: String
    init(folder: String, crafted: String) { self.folder = folder; self.crafted = crafted }
    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
        arguments.contains(crafted) || arguments.contains(folder)
            ? CommandResult(exitCode: 1, stdout: "\(crafted): Sig FOUND\n")
            : CommandResult(exitCode: 0, stdout: "")
    }
}

/// codesign that displays a Developer ID signature, then runs out of time verifying it.
private final class CodesignRunner: CommandRunner, @unchecked Sendable {
    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
        if arguments.first == "-dv" {
            return CommandResult(exitCode: 0, stdout: "", stderr: """
                Identifier=com.example.app
                Authority=Developer ID Application: Example Inc (ABCDE12345)
                TeamIdentifier=ABCDE12345
                """)
        }
        if arguments.first == "--verify" { return CommandResult(exitCode: -1, stdout: "", timedOut: true) }
        return CommandResult(exitCode: 0, stdout: "", stderr: "accepted\nsource=Notarized Developer ID")
    }
}

/// Writes a one-entry zip whose directory says the entry is `uncompressedSize` bytes. Only the
/// directory is read by OpenScout, so the entry's data can be empty.
func writeZip(at url: URL, entryName: String, uncompressedSize: UInt32) throws {
    var data = Data()
    func u16(_ v: UInt16) { var x = v.littleEndian; data.append(Data(bytes: &x, count: 2)) }
    func u32(_ v: UInt32) { var x = v.littleEndian; data.append(Data(bytes: &x, count: 4)) }
    let name = Data(entryName.utf8)
    // Local file header.
    u32(0x0403_4b50); u16(20); u16(0); u16(8); u16(0); u16(0); u32(0); u32(2); u32(uncompressedSize)
    u16(UInt16(name.count)); u16(0); data.append(name); data.append(contentsOf: [0x03, 0x00])
    let centralStart = UInt32(data.count)
    // Central directory entry.
    u32(0x0201_4b50); u16(20); u16(20); u16(0); u16(8); u16(0); u16(0); u32(0); u32(2); u32(uncompressedSize)
    u16(UInt16(name.count)); u16(0); u16(0); u16(0); u16(0); u32(0); u32(0); data.append(name)
    let centralSize = UInt32(data.count) - centralStart
    // End of central directory.
    u32(0x0605_4b50); u16(0); u16(0); u16(1); u16(1); u32(centralSize); u32(centralStart); u16(0)
    try data.write(to: url)
}
