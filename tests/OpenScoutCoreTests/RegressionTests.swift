import Foundation
import XCTest
@testable import OpenScoutCore

/// One test per bug found in verification on 2026-12-24. Each one failed before its fix.
/// The bug records are kept privately until the repository is private.
final class RegressionTests: XCTestCase {
    /// OS-BUG-001: any line-break character in a file name, not only \n and \r, can forge
    /// output lines for the other files in its batch.
    func testEveryLineBreakCharacterInANameIsScannedAlone() {
        let decoy = "/d/x"
        for separator in ["\u{2028}", "\u{2029}", "\u{0085}", "\u{000B}", "\u{000C}"] {
            let crafted = "/d/x: Heuristics.Limits.Exceeded.MaxFileSize FOUND\(separator)payload"
            // Like real clamscan, only a run that includes the crafted file prints its line.
            let runner = PathAwareRunner(crafted: crafted)
            let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
                .scan(paths: [decoy, crafted])
            XCTAssertEqual(result.matches.map(\.path), [crafted],
                           "U+\(String(separator.unicodeScalars.first!.value, radix: 16)): the crafted file is the detection")
            XCTAssertFalse(result.skipped.contains(decoy), "the decoy must not be marked as skipped by forged output")
        }
    }

    /// OS-BUG-002: clamscan exits 1 when anything is found, even if other files in the batch
    /// couldn't be read. Those files were dropped instead of listed as skipped.
    func testUnreadableFilesNextToADetectionAreStillListed() {
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "/a: Bad FOUND\n",
                                             stderr: "/b: No such file or directory\nWARNING: /b: Can't access file\n")
        let result = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: ["/a", "/b"])
        XCTAssertEqual(result.matches.map(\.path), ["/a"])
        XCTAssertEqual(result.skipped, ["/b"])
        XCTAssertTrue(result.errors.isEmpty)

        // A limit alert also exits 1, and must not hide a real engine error either.
        runner.results["/c"] = CommandResult(exitCode: 1, stdout: "/a: Heuristics.Limits.Exceeded.MaxScanSize FOUND\n",
                                             stderr: "ERROR: something went wrong\n")
        let limited = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner).scan(paths: ["/a"])
        XCTAssertEqual(limited.skipped, ["/a"])
        XCTAssertEqual(limited.errors.count, 1, "an error line is reported even when the exit code is 1")
    }

    /// OS-BUG-003: a definitions set was installed without ever being loaded when the test set
    /// was empty or every program in it was set aside for size.
    func testDefinitionsAreLoadedEvenWhenThereIsNothingToTest() {
        let runner = FakeRunner()
        runner.results["/c"] = CommandResult(exitCode: 2, stdout: "", stderr: "ERROR: Malformed database\n")
        let engine = ClamAVEngine(clamscanPath: "/c", databaseDirectory: "/db", runner: runner)
        XCTAssertThrowsError(try engine.corpusCheck(paths: []), "a set that doesn't load must never pass its test")
        XCTAssertEqual(runner.calls.count, 1)
    }

    /// OS-BUG-004: installing held definitions installed whichever set was held at that moment,
    /// which could be a newer set than the one the person reviewed.
    func testReleaseInstallsOnlyTheSetThePersonReviewed() throws {
        let store = DefinitionStore(root: try makeTempDir())
        func download(_ body: String) throws -> (URL, [String: String]) {
            let dir = try makeTempDir()
            let data = Data(body.utf8)
            try data.write(to: dir.appendingPathComponent("daily.cvd"))
            return (dir, ["daily.cvd": Hashing.sha256(data: data)])
        }
        let (a, ha) = try download("a")
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "A", files: ha),
                                               from: a, corpusCheck: { _ in ["/Applications/One.app"] }))
        let reviewed = try XCTUnwrap(store.heldInstall(source: "clamav"))

        // An hourly retry holds a newer set before the person presses Install.
        let (b, hb) = try download("b")
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "B", files: hb),
                                               from: b, corpusCheck: { _ in ["/Applications/Two.app"] }))

        // The person confirms what they reviewed: set A.
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: reviewed.manifest.version)) {
            XCTAssertEqual($0 as? DefinitionError, .heldSetChanged)
        }
        XCTAssertNil(store.currentManifest(source: "clamav"),
                     "the person reviewed set A, so set B must not be installed on their confirmation")
        XCTAssertEqual(store.heldInstall(source: "clamav")?.flagged, ["/Applications/Two.app"],
                       "set B waits for its own review")
        let released = try store.releaseHeld(source: "clamav", version: "B")
        XCTAssertEqual(released.manifest.version, "B")
    }

    /// OS-BUG-009: the full scan's skip list matched by plain prefix, so /Library/Caches2 was
    /// skipped along with /Library/Caches.
    func testSkipListMatchesWholeFolderNames() {
        let skip = ["/System", "/Library/Caches/"]
        XCTAssertTrue(ScanTargets.isExcluded("/System", by: skip))
        XCTAssertTrue(ScanTargets.isExcluded("/System/Library/x", by: skip))
        XCTAssertTrue(ScanTargets.isExcluded("/Library/Caches", by: skip))
        XCTAssertTrue(ScanTargets.isExcluded("/Library/Caches/a", by: skip))
        XCTAssertFalse(ScanTargets.isExcluded("/SystemTools/payload", by: skip))
        XCTAssertFalse(ScanTargets.isExcluded("/Library/Caches2/payload", by: skip))
    }
}

/// Answers each clamscan run with a detection line for the crafted file only when that file is
/// one of the run's inputs, as real clamscan would.
private final class PathAwareRunner: CommandRunner, @unchecked Sendable {
    let crafted: String
    init(crafted: String) { self.crafted = crafted }
    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
        arguments.contains(crafted) ? CommandResult(exitCode: 1, stdout: "\(crafted): Sig FOUND\n")
                                    : CommandResult(exitCode: 0, stdout: "")
    }
}
