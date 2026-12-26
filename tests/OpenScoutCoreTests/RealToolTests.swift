import Foundation
import XCTest
@testable import OpenScoutCore

/// Runs OpenScout's engine code against the real tools instead of canned output. Skipped unless
/// the "Real ClamAV and codesign" CI job sets the paths below. Every input is harmless: the EICAR
/// test string, zeros and tiny text files, built by scripts/make-clamav-fixtures.py.
final class RealToolTests: XCTestCase {
    var clamscan = ""
    var fixtures = URL(fileURLWithPath: "/")

    override func setUpWithError() throws {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["OPENSCOUT_CLAMSCAN"], let dir = env["OPENSCOUT_CLAMAV_FIXTURES"] else {
            throw XCTSkip("Set OPENSCOUT_CLAMSCAN and OPENSCOUT_CLAMAV_FIXTURES to run against real ClamAV")
        }
        clamscan = path
        fixtures = URL(fileURLWithPath: dir)
    }

    func engine(timeout: TimeInterval = 600) -> ClamAVEngine {
        ClamAVEngine(clamscanPath: clamscan, databaseDirectory: fixtures.appendingPathComponent("db").path, timeout: timeout)
    }

    func file(_ name: String) -> String { fixtures.appendingPathComponent("files/\(name)").path }

    func testRealClamAVFindsTheTestFileAndNamesItsRule() {
        let result = engine().scan(paths: [file("eicar.com"), file("clean.txt")])
        XCTAssertEqual(result.matches.map(\.path), [file("eicar.com")])
        XCTAssertEqual(result.matches.first?.ruleID, "OpenScout.Test.EICAR.UNOFFICIAL")
        XCTAssertTrue(result.errors.isEmpty, "\(result.errors)")
        XCTAssertTrue(result.skipped.isEmpty)
    }

    func testRealClamAVLimitAlertsAreSkippedNeverCleanOrFailed() {
        for name in ["deep-nesting.zip", "many-files.zip", "big-total.zip", "big-entry.zip"] {
            let result = engine().scan(paths: [file(name), file("clean.txt")])
            XCTAssertEqual(result.skipped, [file(name)], "\(name) is listed as too large to scan fully")
            XCTAssertTrue(result.matches.isEmpty, "\(name)")
            XCTAssertTrue(result.errors.isEmpty, "\(name): \(result.errors)")
        }
        // Mixed batch: a limit alert, a detection and a file that has vanished.
        let gone = fixtures.appendingPathComponent("files/gone.txt").path
        let result = engine().scan(paths: [file("deep-nesting.zip"), file("eicar.com"), gone])
        XCTAssertEqual(result.matches.map(\.path), [file("eicar.com")])
        XCTAssertEqual(Set(result.skipped), [file("deep-nesting.zip"), gone])
        XCTAssertTrue(result.errors.isEmpty, "\(result.errors)")
    }

    func testRealClamAVReadsALongBatchFromAList() throws {
        let dir = try makeTempDir()
        let clean = try (0..<300).map { index -> String in
            let url = dir.appendingPathComponent("clean \(index).txt")
            try Data("clean \(index)\n".utf8).write(to: url)
            return url.path
        }
        let gone = dir.appendingPathComponent("gone.txt").path
        let result = engine().scan(paths: clean + [file("eicar.com"), gone])
        XCTAssertEqual(result.matches.map(\.path), [file("eicar.com")])
        XCTAssertEqual(result.skipped, [gone])
        XCTAssertTrue(result.errors.isEmpty, "\(result.errors)")
    }

    func testRealClamAVNeverPassesOverALockedFile() throws {
        try XCTSkipIf(NSUserName() == "root", "root can read every file")
        let locked = try makeTempDir().appendingPathComponent("locked.txt")
        try Data("x".utf8).write(to: locked)
        try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: locked.path)
        let gone = locked.path + "-gone"
        let result = engine().scan(paths: [file("eicar.com"), locked.path, gone])
        XCTAssertEqual(result.matches.map(\.path), [file("eicar.com")])
        XCTAssertEqual(Set(result.skipped), [locked.path, gone])
        XCTAssertTrue(result.errors.isEmpty, "\(result.errors)")
    }

    func testRealClamAVBrokenDefinitionsAlwaysFailTheirTest() throws {
        let broken = try makeTempDir()
        try Data("not a signature\n".utf8).write(to: broken.appendingPathComponent("broken.hdb"))
        let check = ClamAVEngine(clamscanPath: clamscan, databaseDirectory: broken.path)
        XCTAssertThrowsError(try check.corpusCheck(paths: [file("clean.txt")]))
        XCTAssertThrowsError(try check.corpusCheck(paths: []), "a set is loaded even with nothing to test")
    }

    func testRealClamAVTimeoutInstallsNothing() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let db = fixtures.appendingPathComponent("db")
        let names = try FileManager.default.contentsOfDirectory(atPath: db.path)
        var hashes: [String: String] = [:]
        for name in names { hashes[name] = try Hashing.sha256(fileAt: db.appendingPathComponent(name)) }
        let slow = [file("big-total.zip"), file("many-files.zip")]
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: hashes),
                                               from: db) { staged in
            try ClamAVEngine(clamscanPath: self.clamscan, databaseDirectory: staged.path, timeout: 0.05)
                .corpusCheck(paths: slow)
        })
        XCTAssertNil(store.currentManifest(source: "clamav"))
        XCTAssertNil(store.heldInstall(source: "clamav"), "a test that didn't finish is never held either")
    }

    func testRealClamAVHeldFirstInstallReleasesAndFlagsTheApp() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let db = fixtures.appendingPathComponent("db")
        var hashes: [String: String] = [:]
        for name in try FileManager.default.contentsOfDirectory(atPath: db.path) {
            hashes[name] = try Hashing.sha256(fileAt: db.appendingPathComponent(name))
        }
        let corpus = DefinitionCorpus.select(applicationDirectories: [fixtures.appendingPathComponent("apps")]).files
        XCTAssertEqual(corpus.count, 2)
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: hashes),
                                               from: db) { staged in
            try ClamAVEngine(clamscanPath: self.clamscan, databaseDirectory: staged.path).corpusCheck(paths: corpus)
        })
        let held = try XCTUnwrap(store.heldInstall(source: "clamav"))
        XCTAssertEqual(held.flagged.map { URL(fileURLWithPath: $0).lastPathComponent }, ["Fake"])
        try store.releaseHeld(source: "clamav", version: held.manifest.version)
        let installed = ClamAVEngine(clamscanPath: clamscan,
                                     databaseDirectory: store.currentDirectory(source: "clamav").path)
        let report = ScanService(engines: [installed]).scan(paths: held.flagged)
        XCTAssertEqual(report.findings.count, 1)
        XCTAssertTrue(report.engineErrors.isEmpty, "\(report.engineErrors)")
    }

    #if os(macOS)
    /// Round 1 concern on OS-BUG-005: the stricter check must not flag apps from other
    /// developers that are validly signed. Uses whichever of these the runner has installed.
    func testValidlySignedThirdPartyAppsStillReadAsSigned() throws {
        let candidates = ["Google Chrome", "Firefox", "Microsoft Edge", "Visual Studio Code"]
        var checked = 0
        for name in candidates {
            let bundle = "/Applications/\(name).app"
            guard FileManager.default.fileExists(atPath: bundle) else { continue }
            let executable = Bundle(path: bundle)?.executablePath
            for path in [bundle] + (executable.map { [$0] } ?? []) {
                let info = SignatureChecker().check(path: path)
                print("SIGNATURE \(path): signed=\(info.isSigned) team=\(info.teamID ?? "-") problem=\(info.problem ?? "-")")
                if !info.isSigned {
                    // Show what Apple's tool says, strict and not, so the cause is in the log.
                    for args in [["--verify", "--strict", "--verbose=4"], ["--verify", "--verbose=4"]] {
                        let r = ProcessCommandRunner().run("/usr/bin/codesign", args + ["--", path], timeout: 120)
                        print("CODESIGN \(args.joined(separator: " ")) \(path): exit=\(r.exitCode)\n\(r.stderr.prefix(2000))")
                    }
                }
                XCTAssertTrue(info.isSigned, "\(path): \(info.problem ?? "not signed")")
                XCTAssertNotNil(info.teamID, path)
                checked += 1
            }
        }
        if checked == 0 { throw XCTSkip("None of \(candidates) is installed on this runner") }
    }

    /// OS-BUG-005: codesign -dv only displays a signature, so ad-hoc and tampered programs
    /// read as signed.
    func testAdHocAndTamperedProgramsAreNotTreatedAsSigned() throws {
        let dir = try makeTempDir()
        let source = dir.appendingPathComponent("t.c")
        try Data("int main(void) { return 0; }\n".utf8).write(to: source)
        let program = dir.appendingPathComponent("t").path
        let built = ProcessCommandRunner().run("/usr/bin/cc", ["-o", program, source.path], timeout: 120)
        XCTAssertEqual(built.exitCode, 0, built.stderr)
        let adhoc = SignatureChecker().check(path: program)
        XCTAssertFalse(adhoc.isSigned, "an ad-hoc signature carries no developer identity")

        let tampered = dir.appendingPathComponent("true").path
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: tampered)
        let handle = try FileHandle(forUpdating: URL(fileURLWithPath: tampered))
        try handle.seek(toOffset: 0x1000)
        let byte = try handle.read(upToCount: 1) ?? Data([0])
        try handle.seek(toOffset: 0x1000)
        try handle.write(contentsOf: Data([byte[0] ^ 0xFF]))
        try handle.close()
        let broken = SignatureChecker().check(path: tampered)
        XCTAssertFalse(broken.isSigned, "a program whose bytes no longer match its signature isn't signed")

        let apple = SignatureChecker().check(path: "/usr/bin/true")
        XCTAssertTrue(apple.isSigned, "an intact Apple program still reads as signed")
    }
    #endif
}
