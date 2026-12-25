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

    func testParentAliasCannotBypassExclusionPolicyInEitherDirection() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let parent = directory.appendingPathComponent("real-parent", isDirectory: true)
        let root = parent.appendingPathComponent("root", isDirectory: true)
        let cache = root.appendingPathComponent("Cache", isDirectory: true)
        try FileManager.default.createDirectory(at: cache, withIntermediateDirectories: true)
        let kept = root.appendingPathComponent("keep.txt")
        try Data("keep".utf8).write(to: kept)
        try Data("excluded bytes".utf8).write(to: cache.appendingPathComponent("ignored.txt"))
        let alias = directory.appendingPathComponent("parent-alias", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: parent)
        // The requested root itself is a real directory; only its parent is an alias.
        let aliasRoot = alias.appendingPathComponent("root", isDirectory: true)
        let aliasCache = aliasRoot.appendingPathComponent("Cache", isDirectory: true)
        let canonicalRoot = root.resolvingSymlinksInPath().standardizedFileURL
        let canonicalCache = cache.resolvingSymlinksInPath().standardizedFileURL.path
        for (requestedRoot, exclusion) in [(aliasRoot, canonicalCache), (canonicalRoot, aliasCache.path)] {
            let result = ScanFileEnumerator.enumerate(roots: [requestedRoot], excluded: [exclusion])
            XCTAssertEqual(result.files, [requestedRoot.appendingPathComponent("keep.txt").path])
            XCTAssertEqual(result.excluded, [requestedRoot.appendingPathComponent("Cache").path])
            XCTAssertTrue(result.gaps.isEmpty)
        }
    }

    func testExplicitSymlinkRootStillFailsClosed() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("target", isDirectory: true)
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: true)
        try Data("outside requested root".utf8).write(to: target.appendingPathComponent("file"))
        let alias = directory.appendingPathComponent("root-alias", isDirectory: true)
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: target)
        let result = ScanFileEnumerator.enumerate(roots: [alias])
        XCTAssertTrue(result.files.isEmpty)
        XCTAssertEqual(result.gaps.count, 1)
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
