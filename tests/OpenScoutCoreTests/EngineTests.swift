import Foundation
import XCTest
@testable import OpenScoutCore

final class EngineTests: XCTestCase {
    func testClamAVParse() {
        let out = """
        /Users/me/Downloads/x.dmg: Osx.Trojan.Agent-12345 FOUND
        /Users/me/Downloads/odd: name.pkg: Osx.Adware.Pirrit FOUND
        /Users/me/Downloads/ok.zip: OK
        garbage
        """
        let matches = ClamAVEngine.parse(out)
        XCTAssertEqual(matches.map(\.path), ["/Users/me/Downloads/x.dmg", "/Users/me/Downloads/odd: name.pkg"])
        XCTAssertEqual(matches.map(\.ruleID), ["Osx.Trojan.Agent-12345", "Osx.Adware.Pirrit"])
    }

    func testClamAVExitCodesAndArguments() throws {
        let runner = FakeRunner()
        let engine = ClamAVEngine(clamscanPath: "/opt/clamscan", databaseDirectory: "/db", runner: runner)
        runner.results["/opt/clamscan"] = CommandResult(exitCode: 0, stdout: "")
        XCTAssertEqual(engine.scan(paths: ["/a"]), EngineScanResult())
        XCTAssertEqual(runner.calls.last?.1, ["--no-summary", "--infected", "--max-filesize=512M", "--max-scansize=1024M",
                                              "--alert-exceeds-max=yes", "--database=/db", "--", "/a"])

        runner.results["/opt/clamscan"] = CommandResult(exitCode: 1, stdout: "/a: Bad FOUND\n")
        XCTAssertEqual(engine.scan(paths: ["/a"]).matches.map(\.ruleID), ["Bad"])

        runner.results["/opt/clamscan"] = CommandResult(exitCode: -1, stdout: "", timedOut: true)
        XCTAssertEqual(engine.scan(paths: ["/a"]).errors, ["clamscan timed out"])
        XCTAssertEqual(engine.scan(paths: []), EngineScanResult())

        // OpenScout walks folders itself (OS-BUG-015), so clamscan is never asked to.
        // A unit test never walks a real system folder: /Applications on a Mac holds hundreds of
        // thousands of files (OS-BUG-020).
        let folder = try makeTempDir()
        try Data("x".utf8).write(to: folder.appendingPathComponent("a.txt"))
        runner.results["/opt/clamscan"] = CommandResult(exitCode: 0, stdout: "")
        _ = engine.scan(paths: [folder.path], recursive: true)
        XCTAssertFalse(runner.calls.last?.1.contains("--recursive") == true)
        XCTAssertEqual(runner.calls.last?.1.last, folder.path + "/a.txt")
    }

    func testClamAVKeepsDetectionsWhenAnotherFileFails() {
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "/a: Bad FOUND\n", stderr: "/b: Access denied")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: ["/a", "/b"])
        XCTAssertEqual(result.matches.map(\.path), ["/a"], "detections survive an error elsewhere in the batch")
        XCTAssertEqual(result.skipped, ["/b"], "an unreadable file is listed as skipped")
        XCTAssertTrue(result.errors.isEmpty)
    }

    func testClamAVIgnoresPathsThatWereNotScanned() {
        // A file named "report.pdf: X FOUND\nzzz" must not redirect a finding to report.pdf.
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "/d/report.pdf: X FOUND\nzzz: Bad FOUND\n")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
            .scan(paths: ["/d/other.pdf"])
        XCTAssertTrue(result.matches.isEmpty)
        XCTAssertEqual(result.errors.count, 1, "exit 1 with nothing attributable is an error, not clean")
    }

    func testUnreadableFilesAreSkippedNotEngineFailures() {
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "/a: Bad FOUND\n",
                                             stderr: "WARNING: /gone: Can't access file /gone\n/locked: Access denied. ERROR\n")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: ["/a", "/gone", "/locked"])
        XCTAssertEqual(result.matches.map(\.path), ["/a"])
        XCTAssertEqual(Set(result.skipped), ["/gone", "/locked"])
        XCTAssertTrue(result.errors.isEmpty, "routine unreadable files must not mark protection broken")

        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "", stderr: "LibClamAV Error: cli_loaddb(): No supported database files found")
        XCTAssertEqual(ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: ["/a"]).errors.count, 1)
    }

    func testNewlineNamesAreScannedAloneAndAttributedDirectly() {
        let runner = FakeRunner()
        let crafted = "/d/report.pdf: X FOUND\nzzz"
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "/d/report.pdf: X FOUND\nzzz: Osx.Bad FOUND\n")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
            .scan(paths: ["/d/report.pdf", crafted])
        XCTAssertTrue(runner.calls.contains { $0.1.last == crafted && !$0.1.contains("/d/report.pdf") },
                      "the crafted name runs in its own clamscan call")
        XCTAssertTrue(result.matches.contains { $0.path == crafted && $0.ruleID == "Osx.Bad" })
    }

    func testClamAVSizeLimitAlertsAreSkippedNotClean() {
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "/big.dmg: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: ["/big.dmg"])
        XCTAssertTrue(result.matches.isEmpty)
        XCTAssertEqual(result.skipped, ["/big.dmg"])
    }

    func testEveryLimitAlertIsSkippedNotAnEngineFailure() {
        // ClamAV 1.5 exits 2 when a file passes one of its limits and, with --infected, prints
        // only the alert line. Each limit is listed as skipped, never clean and never an error.
        let limits = ["MaxFileSize", "MaxScanSize", "MaxRecursion", "MaxFiles"]
        for limit in limits {
            for exit: Int32 in [1, 2] {
                let runner = FakeRunner()
                runner.results["/c"] = CommandResult(exitCode: exit, stdout: "/app/Contents/MacOS/app: Heuristics.Limits.Exceeded.\(limit) FOUND\n")
                let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
                    .scan(paths: ["/app/Contents/MacOS/app", "/other"])
                XCTAssertEqual(result.skipped, ["/app/Contents/MacOS/app"], "\(limit) exit \(exit)")
                XCTAssertTrue(result.matches.isEmpty, "\(limit) exit \(exit)")
                XCTAssertTrue(result.errors.isEmpty, "\(limit) exit \(exit): \(result.errors)")
            }
        }
    }

    func testLimitAlertsDontHideDetectionsOrRealFailures() {
        let runner = FakeRunner()
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)

        // A detection and a limit alert in one batch: the detection is kept, the other is skipped.
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "/a: Bad FOUND\n/b: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n")
        var result = engine.scan(paths: ["/a", "/b"])
        XCTAssertEqual(result.matches.map(\.path), ["/a"])
        XCTAssertEqual(result.skipped, ["/b"])
        XCTAssertTrue(result.errors.isEmpty)

        // A limit alert next to a real problem still reads as an engine failure.
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "/b: Heuristics.Limits.Exceeded.MaxRecursion FOUND\n",
                                             stderr: "LibClamAV Error: cli_loaddbdir(): No supported database files found")
        result = engine.scan(paths: ["/b"])
        XCTAssertEqual(result.skipped, ["/b"])
        XCTAssertEqual(result.errors.count, 1)

        // Exit 2 with no explanation at all is still a failure.
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "")
        XCTAssertEqual(engine.scan(paths: ["/b"]).errors.count, 1)

        // A limit alert for a path that wasn't scanned can't excuse the exit.
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "/elsewhere: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n")
        result = engine.scan(paths: ["/b"])
        XCTAssertTrue(result.skipped.isEmpty)
        XCTAssertEqual(result.errors.count, 1)
    }

    func testLimitAlertOnAFileWithANewlineInItsName() {
        let runner = FakeRunner()
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        let odd = "/x\ny"
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "\(odd): Heuristics.Limits.Exceeded.MaxScanSize FOUND\n")
        var expected = EngineScanResult(skipped: [odd])
        expected.skipReasons = [odd: .hitLimit]
        XCTAssertEqual(engine.scan(paths: [odd]), expected)

        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "\(odd): Heuristics.Limits.Exceeded.MaxScanSize FOUND\n",
                                             stderr: "LibClamAV Error: something else")
        XCTAssertEqual(engine.scan(paths: [odd]).errors.count, 1)
    }

    func testCorpusCheckThrowsOnAnyEngineErrorAndIgnoresSkips() throws {
        let runner = FakeRunner()
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        runner.results["/c"] = CommandResult(exitCode: -1, stdout: "", timedOut: true)
        XCTAssertThrowsError(try engine.corpusCheck(paths: ["/a"])) {
            XCTAssertEqual($0 as? EngineError, .failed(tool: "clamscan", exitCode: 2, stderr: "clamscan timed out"))
        }
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "/a: Bad FOUND\n/b: Heuristics.Limits.Exceeded.MaxFiles FOUND\n")
        XCTAssertEqual(try engine.corpusCheck(paths: ["/a", "/b"]), ["/a"])
    }

    func testFilesOverTheSizeLimitNeverReachClamscan() throws {
        // ClamAV 1.5 exits 2 for a file over its size limit, which read as an engine failure for
        // the whole batch. Such files are set aside first and listed as skipped.
        let dir = try makeTempDir()
        let small = dir.appendingPathComponent("small.bin").path
        let big = dir.appendingPathComponent("big.bin").path
        let edge = dir.appendingPathComponent("edge.bin").path
        try Data(count: 10).write(to: URL(fileURLWithPath: small))
        try Data(count: 2_000).write(to: URL(fileURLWithPath: big))
        try Data(count: 1_000).write(to: URL(fileURLWithPath: edge))
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 0, stdout: "")
        var engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        engine.sizeLimitBytes = 1_000

        let result = engine.scan(paths: [small, big, edge])
        XCTAssertEqual(result.skipped, [big])
        XCTAssertTrue(result.errors.isEmpty)
        XCTAssertEqual(runner.calls.count, 1)
        XCTAssertEqual(Array(runner.calls[0].1.suffix(3)), ["--", small, edge],
                       "a file exactly at the limit is still scanned, and the large one is left out")

        // A batch of nothing but oversized files doesn't run clamscan at all.
        let only = engine.scan(paths: [big])
        XCTAssertEqual(only.skipped, [big])
        XCTAssertTrue(only.errors.isEmpty)
        XCTAssertEqual(runner.calls.count, 1)
    }

    func testRecursiveScanAcceptsFilesInsideInputs() throws {
        let dir = try makeTempDir()
        let inner = dir.appendingPathComponent("X.app/Contents/MacOS", isDirectory: true)
        try FileManager.default.createDirectory(at: inner, withIntermediateDirectories: true)
        let program = inner.appendingPathComponent("X").path
        try Data("x".utf8).write(to: URL(fileURLWithPath: program))
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "\(program): Bad FOUND\n/Elsewhere/y: Bad FOUND\n")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
            .scan(paths: [dir.path], recursive: true)
        XCTAssertEqual(result.matches.map(\.path), [program])
        XCTAssertEqual(runner.calls.last?.1.last, program, "the folder's files are passed, not the folder")
    }

    func testYaraParseAttachesMatchedStrings() {
        let out = """
        MacStealer_Generic /Users/me/Downloads/x.dmg
        0x1a2b:$s1: keychain-dump
        0x2000:$s2: osascript
        Other_Rule /Users/me/Downloads/x.dmg
        Wrong_Path /etc/passwd
        0x9:$s: must not attach to Other_Rule
        """
        let matches = YaraEngine.parse(out, scannedPath: "/Users/me/Downloads/x.dmg")
        XCTAssertEqual(matches.map(\.ruleID), ["MacStealer_Generic", "Other_Rule"])
        XCTAssertEqual(matches.first?.detail, "0x1a2b:$s1: keychain-dump\n0x2000:$s2: osascript")
        XCTAssertNil(matches.last?.detail)
    }

    func testYaraArgumentsAndErrorsKeepScanning() {
        let runner = FakeRunner()
        runner.results["/opt/yara"] = CommandResult(exitCode: 0, stdout: "")
        _ = YaraEngine(yaraPath: "/opt/yara", rulesPath: "/r.yarc", runner: runner).scan(paths: ["-rf"])
        XCTAssertEqual(runner.calls.first?.1, ["-C", "-w", "-s", "--", "/r.yarc", "-rf"])

        runner.results["/opt/yara"] = CommandResult(exitCode: 0, stdout: "Rule /some/other\nline")
        let odd = YaraEngine(yaraPath: "/opt/yara", rulesPath: "/r", runner: runner).scan(paths: ["/weird\nname"])
        XCTAssertEqual(odd.errors.count, 1, "output that can't be attributed is an error, not clean")
    }

    func testScanServiceSkipsAllowedFilesAndReportsEngineErrors() throws {
        let dir = try makeTempDir()
        let bad = dir.appendingPathComponent("bad.bin")
        let allowed = dir.appendingPathComponent("allowed.bin")
        try Data("bad".utf8).write(to: bad)
        try Data("allowed".utf8).write(to: allowed)

        let clam = FakeRunner()
        clam.results["/c"] = CommandResult(exitCode: 1, stdout: "\(bad.path): Bad FOUND\n\(allowed.path): Bad FOUND\n")
        let broken = FakeRunner()
        broken.results["/y"] = CommandResult(exitCode: 2, stdout: "", stderr: "could not open rules")

        let allowStore = AllowStore(fileURL: dir.appendingPathComponent("allow.json"))
        try allowStore.allow(AllowEntry(path: allowed.path, sha256: try Hashing.sha256(fileAt: allowed), reason: "mine"))

        let service = ScanService(engines: [ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: clam),
                                            YaraEngine(yaraPath: "/y", rulesPath: "/r", runner: broken)],
                                  allowStore: allowStore, definitionsVersion: "2026.11.27")
        let report = service.scan(paths: [bad.path, allowed.path])
        XCTAssertEqual(report.findings.map(\.evidence.path), [bad.path])
        XCTAssertEqual(report.findings.first?.evidence.definitionsVersion, "2026.11.27")
        XCTAssertEqual(report.findings.first?.evidence.sha256, Hashing.sha256(data: Data("bad".utf8)))
        XCTAssertEqual(report.engineErrors.count, 2, "YARA keeps going and reports each file it couldn't scan")
        XCTAssertFalse(report.isClean, "an engine failure must never read as clean")
    }

    func testNoEnginesIsNeverClean() {
        let report = ScanService(engines: []).scan(paths: ["/a"])
        XCTAssertFalse(report.isClean)
        XCTAssertEqual(report.engineErrors, [ScanService.noEnginesError])
    }

    func testAllowStorePersistsAndMatchesExactBytesOnly() throws {
        let dir = try makeTempDir()
        let url = dir.appendingPathComponent("allow.json")
        let store = AllowStore(fileURL: url)
        try store.allow(AllowEntry(path: "/a", sha256: "abc", reason: "installed it"))
        let reloaded = AllowStore(fileURL: url)
        XCTAssertTrue(reloaded.isAllowed(path: "/a", sha256: "abc"))
        XCTAssertFalse(reloaded.isAllowed(path: "/a", sha256: "changed"))
        try reloaded.revoke(path: "/a")
        XCTAssertFalse(AllowStore(fileURL: url).isAllowed(path: "/a", sha256: "abc"))
    }

    func testPartialDownloadsSkipped() {
        XCTAssertTrue(ScanTargets.isPartialDownload("/d/file.dmg.crdownload"))
        XCTAssertTrue(ScanTargets.isPartialDownload("/d/file.zip.download"))
        XCTAssertFalse(ScanTargets.isPartialDownload("/d/file.dmg"))
    }

    func testHashing() {
        XCTAssertEqual(Hashing.sha256(data: Data("abc".utf8)),
                       "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    func testProcessRunnerRunsWithoutShellAndTimesOut() throws {
        #if os(macOS) || os(Linux)
        let runner = ProcessCommandRunner()
        let echo = runner.run("/bin/echo", ["$(whoami)"], timeout: 5)
        XCTAssertEqual(echo.exitCode, 0)
        XCTAssertEqual(echo.stdout.trimmingCharacters(in: .whitespacesAndNewlines), "$(whoami)",
                       "arguments must not be expanded by a shell")
        let slow = runner.run("/bin/sleep", ["5"], timeout: 0.5)
        XCTAssertTrue(slow.timedOut)
        XCTAssertEqual(runner.run("/no/such/tool", [], timeout: 1).exitCode, 127)
        #endif
    }
}
