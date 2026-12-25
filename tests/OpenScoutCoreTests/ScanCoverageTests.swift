import Foundation
import XCTest
@testable import OpenScoutCore

final class ScanCoverageTests: XCTestCase {
    func testMissingRequiredRootLeavesCoverageGap() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let result = ScanFileEnumerator.enumerate(roots: [directory.appendingPathComponent("absent")])
        XCTAssertTrue(result.files.isEmpty)
        XCTAssertEqual(result.gaps.count, 1)
    }

    func testPolicyExclusionIsReportedSeparatelyFromFailure() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let kept = directory.appendingPathComponent("keep.txt")
        let cache = directory.appendingPathComponent("Cache", isDirectory: true)
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
        try Data("keep".utf8).write(to: kept)
        try Data("skip".utf8).write(to: cache.appendingPathComponent("ignored.txt"))
        let result = ScanFileEnumerator.enumerate(roots: [directory], excluded: [cache.path])
        XCTAssertEqual(result.files, [kept.path])
        XCTAssertEqual(result.excluded, [cache.path])
        XCTAssertTrue(result.gaps.isEmpty)
    }

    func testInterruptedAndSkippedCoverageNeverCountsComplete() {
        let now = Date()
        let gap = CoverageGap(path: "/fixture", reason: "Not fully scanned")
        XCTAssertFalse(ScanCoverage(startedAt: now, finishedAt: now, attemptedFiles: 1,
                                   scannedFiles: 0, gaps: [gap], excluded: [], interrupted: false).complete)
        XCTAssertFalse(ScanCoverage(startedAt: now, finishedAt: now, attemptedFiles: 1,
                                   scannedFiles: 1, gaps: [], excluded: [], interrupted: true).complete)
        XCTAssertTrue(ScanCoverage(startedAt: now, finishedAt: now, attemptedFiles: 1,
                                  scannedFiles: 1, gaps: [], excluded: ["/policy"], interrupted: false).complete)
    }

    func testOptionalAbsentRootIsExplicitlyExcluded() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let absent = directory.appendingPathComponent("optional")
        let result = ScanFileEnumerator.enumerate(roots: [absent], optionalRoots: [absent.path])
        XCTAssertTrue(result.gaps.isEmpty)
        XCTAssertEqual(result.excluded, [absent.path + " (optional folder absent)"])
    }

    func testCancellationDuringEnumerationIsNotEmptySuccess() throws {
        let result = ScanFileEnumerator.enumerate(roots: [URL(fileURLWithPath: "/")], shouldStop: { true })
        XCTAssertTrue(result.interrupted)
        XCTAssertTrue(result.files.isEmpty)
    }
}
