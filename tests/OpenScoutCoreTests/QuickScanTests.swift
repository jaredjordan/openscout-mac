import Foundation
import XCTest
@testable import OpenScoutCore

/// The quick scan has to finish on a Mac with hundreds of thousands of files in its apps.
final class QuickScanTests: XCTestCase {
    func testBatchesCoverEveryFileOnceWithinBothCaps() {
        let sizes: [String: Int64] = ["a": 10, "b": 95, "c": 5, "d": 500, "e": 1, "f": 1, "g": 1, "h": 1]
        let files = sizes.keys.sorted()
        var ranges: [[String]] = []
        var index = 0
        while index < files.count {
            let range = ScanBatches.next(in: files, from: index, maxFiles: 3, maxBytes: 100, size: { sizes[$0]! })
            XCTAssertFalse(range.isEmpty, "a scan always moves forward")
            ranges.append(Array(files[range]))
            index = range.upperBound
        }
        XCTAssertEqual(ranges, [["a"], ["b", "c"], ["d"], ["e", "f", "g"], ["h"]])
        XCTAssertTrue(ScanBatches.next(in: files, from: files.count).isEmpty)
    }

    func testALargeBatchIsOneRunThatListsEveryFile() {
        let runner = ListReadingRunner()
        let files = (0..<1_000).map { "/d/file \($0)" }
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: files)
        XCTAssertEqual(runner.lists, [files], "one database load for the whole batch")
        XCTAssertEqual(result.matches.map(\.path), ["/d/file 7"])
        XCTAssertTrue(result.errors.isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: runner.listPath), "the list is removed afterward")
    }

    func testNamesThatDontFitAListAreScannedAlone() {
        let runner = ListReadingRunner()
        let long = "/d/" + String(repeating: "x", count: 1_010)
        let broken = "/d/two\nlines"
        let files = (0..<300).map { "/d/\($0)" }
        _ = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: files + [long, broken])
        XCTAssertEqual(runner.lists, [files])
        XCTAssertEqual(Set(runner.singles), [long, broken])
    }

    func testALargeBatchNeverHidesFailuresOrSkippedFiles() {
        let files = (0..<1_000).map { "/d/\($0)" }
        func report(_ result: CommandResult) -> ScanReport {
            let runner = FakeRunner()
            runner.results["/c"] = result
            let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
            let report = ScanService(engines: [engine]).scan(paths: files)
            XCTAssertEqual(runner.calls.count, 1)
            XCTAssertTrue(runner.calls[0].1.contains { $0.hasPrefix("--file-list=") })
            return report
        }
        for failure in [CommandResult(exitCode: -1, stdout: "", timedOut: true),
                        CommandResult(exitCode: 127, stdout: ""),
                        CommandResult(exitCode: 2, stdout: "", stderr: "ERROR: Malformed database"),
                        CommandResult(exitCode: 2, stdout: ""),
                        CommandResult(exitCode: 1, stdout: "")] {
            let failed = report(failure)
            XCTAssertEqual(failed.engineErrors.count, 1, "exit \(failure.exitCode)")
            XCTAssertFalse(failed.isClean, "exit \(failure.exitCode)")
        }
        let mixed = report(CommandResult(
            exitCode: 2, stdout: "/d/1: Bad FOUND\n/d/2: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n",
            stderr: "/d/3: Access denied\nERROR: engine trouble\n"))
        XCTAssertEqual(mixed.findings.map(\.evidence.path), ["/d/1"])
        XCTAssertEqual(mixed.skipped, ["/d/2", "/d/3"])
        XCTAssertEqual(mixed.engineErrors.count, 1)
    }

    func testFilesMacOSBlocksAreSkippedAndDontFailTheScan() {
        // clamscan names a file macOS won't let it open inside the message, not at the start of the line.
        let blocked = "/d/WhatsApp Image: 1.jpeg"
        let runner = FakeRunner()
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        runner.results["/c"] = CommandResult(
            exitCode: 2, stdout: "/d/bad: Bad FOUND\n", stderr: "WARNING: Can't open file \(blocked): Operation not permitted\n")
        let report = ScanService(engines: [engine]).scan(paths: ["/d/bad", blocked])
        XCTAssertEqual(report.skipped, [blocked])
        XCTAssertEqual(report.findings.map(\.evidence.path), ["/d/bad"])
        XCTAssertTrue(report.engineErrors.isEmpty, "\(report.engineErrors)")

        // The same message about anything that wasn't being scanned is still an engine problem.
        runner.results["/c"] = CommandResult(
            exitCode: 2, stdout: "", stderr: "WARNING: Can't open file /db/daily.cld: Operation not permitted\n")
        XCTAssertEqual(ScanService(engines: [engine]).scan(paths: ["/d/bad"]).engineErrors.count, 1)
    }

    func testUnreadableFilesAreFoundBeforeTheScan() throws {
        try XCTSkipIf(FileManager.default.currentUserIsRoot, "root can read every file")
        let dir = try makeTempDir()
        func make(_ name: String, mode: Int) throws -> String {
            let path = dir.path + "/" + name
            try Data("x".utf8).write(to: URL(fileURLWithPath: path))
            try FileManager.default.setAttributes([.posixPermissions: mode], ofItemAtPath: path)
            return path
        }
        let fine = try make("fine", mode: 0o600)
        let locked = try make("locked", mode: 0)
        let lockedOddName = try make("locked\nodd", mode: 0)
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 0, stdout: "")
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        let report = ScanService(engines: [engine]).scan(paths: [fine, locked, lockedOddName])
        XCTAssertEqual(Set(report.skipped), [locked, lockedOddName], "never passed over in silence")
        XCTAssertTrue(report.engineErrors.isEmpty)
        XCTAssertEqual(runner.calls.count, 1)
        XCTAssertEqual(runner.calls[0].1.last, fine, "only the readable file goes to clamscan")
    }

    func testAFileNameCantPassForTheReasonAFileWasntOpened() {
        for name in ["/d/Operation not permitted.txt: Too many open files", "/d/Permission denied: Input/output error"] {
            let path = String(name[..<name.range(of: ": ")!.lowerBound])
            let problems = ClamAVEngine.classifyProblems("WARNING: Can't open file \(name)", inputs: [path], recursive: false)
            XCTAssertTrue(problems.unreadable.isEmpty, name)
            XCTAssertEqual(problems.other.count, 1, name)
        }
    }

    func testAnInterruptedScanIsNeverCleanAndKeepsWhatItFound() {
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: -1, stdout: "/a: Bad FOUND\n", interrupted: true)
        let report = ScanService(engines: [ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)])
            .scan(paths: ["/a", "/b"])
        XCTAssertTrue(report.interrupted)
        XCTAssertEqual(report.findings.map(\.evidence.path), ["/a"])
        XCTAssertTrue(report.engineErrors.isEmpty, "stopping a scan isn't an engine failure")

        runner.results["/c"] = CommandResult(exitCode: -1, stdout: "", interrupted: true)
        XCTAssertFalse(ScanService(engines: [ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)])
            .scan(paths: ["/a"]).isClean)
    }

    func testARunningToolStopsSoonAfterItsAskedTo() {
        let started = Date()
        let result = ProcessCommandRunner(shouldInterrupt: { true }).run("/bin/sleep", ["30"], timeout: 60)
        XCTAssertTrue(result.interrupted)
        XCTAssertFalse(result.timedOut)
        XCTAssertLessThan(Date().timeIntervalSince(started), 10)
    }

    func testManyRunsInOneBlockDontLeaveFilesOpen() throws {
        func openFiles() throws -> Int { try FileManager.default.contentsOfDirectory(atPath: "/dev/fd").count }
        let tool = FileManager.default.isExecutableFile(atPath: "/usr/bin/true") ? "/usr/bin/true" : "/bin/true"
        let runner = ProcessCommandRunner()
        _ = runner.run(tool, [], timeout: 10)
        let before = try openFiles()
        for _ in 0..<40 { _ = runner.run(tool, [], timeout: 10) }
        XCTAssertLessThan(try openFiles(), before + 20, "each run closes its pipes")
    }

    func testEmptyStartupFilesAreNotReported() throws {
        let dir = try makeTempDir()
        let empty = #"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict/></plist>"#
        try Data(empty.utf8).write(to: dir.appendingPathComponent("com.example.empty.plist"))
        let noLabel = #"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Program</key><string>/x</string></dict></plist>"#
        try Data(noLabel.utf8).write(to: dir.appendingPathComponent("com.example.nolabel.plist"))
        try Data("junk".utf8).write(to: dir.appendingPathComponent("com.example.junk.plist"))
        let scan = StartupItemScanner.scan(directories: [dir])
        XCTAssertTrue(scan.items.isEmpty)
        XCTAssertEqual(scan.unreadable.map { URL(fileURLWithPath: $0).lastPathComponent },
                       ["com.example.junk.plist", "com.example.nolabel.plist"], "anything with contents is still reported")

        // Once an empty file gains contents it's a new startup item, and one that can't be read at
        // all is still reported.
        let item = #"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Label</key><string>x</string><key>Program</key><string>/x</string></dict></plist>"#
        try Data(item.utf8).write(to: dir.appendingPathComponent("com.example.empty.plist"))
        try FileManager.default.createSymbolicLink(atPath: dir.path + "/com.example.locked.plist", withDestinationPath: "/nonexistent")
        let later = StartupItemScanner.scan(directories: [dir])
        XCTAssertEqual(StartupDiff.between(old: scan.items, new: later.items).added.map(\.label), ["x"])
        XCTAssertTrue(later.unreadable.contains { $0.hasSuffix("com.example.locked.plist") })
    }
}

/// Reads the list clamscan was given, the way clamscan would, and finds something in one file.
private final class ListReadingRunner: CommandRunner, @unchecked Sendable {
    var lists: [[String]] = []
    var singles: [String] = []
    var listPath = ""
    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
        guard let option = arguments.first(where: { $0.hasPrefix("--file-list=") }) else {
            singles.append(arguments.last ?? "")
            return CommandResult(exitCode: 0, stdout: "")
        }
        listPath = String(option.dropFirst("--file-list=".count))
        let text = (try? String(contentsOfFile: listPath, encoding: .utf8)) ?? ""
        let files = text.split(separator: "\n").map(String.init)
        lists.append(files)
        return files.contains("/d/file 7") ? CommandResult(exitCode: 1, stdout: "/d/file 7: Bad FOUND\n")
                                           : CommandResult(exitCode: 0, stdout: "")
    }
}

private extension FileManager {
    var currentUserIsRoot: Bool { NSUserName() == "root" }
}
