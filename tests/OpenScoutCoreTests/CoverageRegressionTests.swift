import Foundation
import XCTest
@testable import OpenScoutCore

/// These tests deliberately use the pre-remediation API so the same assertions run on the baseline.
final class CoverageRegressionTests: XCTestCase {
    func testSkippedFilesCannotBeReportedClean() {
        let report = ScanReport(scannedFiles: 1, findings: [], engineErrors: [], skipped: ["/unreadable"])
        XCTAssertFalse(report.isClean, "AUDIT_A04_SKIPPED: No detection is not proof that skipped bytes were checked")
    }

    func testUnknownDiskAccessCannotClaimAllClear() {
        let now = Date()
        let input = ProtectionInputs(fullDiskAccess: nil, helperRunning: true, openFindings: 0,
                                     scanProgress: nil, lastDefinitionsUpdate: now)
        XCTAssertEqual(ProtectionState.mark(for: input, now: now), .unprotected, "AUDIT_A04_FDA_UNKNOWN")
        XCTAssertNil(input.fullDiskAccess, "Unknown remains unknown; do not rewrite it as denied")
    }

    func testFailedAllowWriteDoesNotAuthorizeInMemory() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let blocker = directory.appendingPathComponent("not-a-directory")
        try Data("blocker".utf8).write(to: blocker)
        let store = AllowStore(fileURL: blocker.appendingPathComponent("allow.json"))
        XCTAssertThrowsError(try store.allow(AllowEntry(path: "/fixture", sha256: "abc", reason: "test")))
        XCTAssertFalse(store.isAllowed(path: "/fixture", sha256: "abc"), "AUDIT_A09_ALLOW_WRITE")
        XCTAssertTrue(store.all.isEmpty, "AUDIT_A09_ALLOW_WRITE")
    }

    func testFailedRevokeWritePreservesPreviouslySavedAllow() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("allow.json")
        let store = AllowStore(fileURL: file)
        try store.allow(AllowEntry(path: "/fixture", sha256: "abc", reason: "test"))
        try FileManager.default.removeItem(at: file)
        try FileManager.default.createDirectory(at: file, withIntermediateDirectories: false)
        XCTAssertThrowsError(try store.revoke(path: "/fixture"))
        XCTAssertTrue(store.isAllowed(path: "/fixture", sha256: "abc"), "AUDIT_A09_REVOKE_WRITE")
    }
}
