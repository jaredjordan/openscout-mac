import Foundation
import XCTest
@testable import OpenScoutCore

/// These regression tests use only the pre-remediation public API. CI replays this file
/// unchanged against the audited revision before running it against the candidate.
final class AuditQuarantineBaselineTests: XCTestCase {
    func testStaleFindingCannotMoveChangedBytes() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("suspect")
        try Data("reviewed bytes".utf8).write(to: file)
        var finding = sampleFinding(path: file.path)
        finding.evidence.sha256 = try Hashing.sha256(fileAt: file)
        try Data("replacement bytes".utf8).write(to: file)
        let store = try QuarantineStore(root: directory.appendingPathComponent("quarantine"))
        XCTAssertThrowsError(try store.quarantine(fileAt: file, finding: finding),
                             "AUDIT_A03_STALE: an action must remain bound to the reviewed bytes")
        XCTAssertEqual(try? Data(contentsOf: file), Data("replacement bytes".utf8),
                       "AUDIT_A03_STALE: a replacement file must remain at its original path")
    }

    func testRecordIdentifierMustMatchItsDirectory() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("suspect")
        try Data("original".utf8).write(to: file)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        var record = try store.quarantine(fileAt: file, finding: sampleFinding(path: file.path))
        let id = record.id
        record.id = UUID()
        try JSONEncoder.openScout.encode(record).write(to: root.appendingPathComponent(id.uuidString).appendingPathComponent("record.json"))
        XCTAssertThrowsError(try store.restore(id: id),
                             "AUDIT_A03_RECORD_ID: mismatched record identity must be refused")
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path),
                       "AUDIT_A03_RECORD_ID: invalid metadata must not restore a payload")
    }

    func testRecordCannotRestoreSpecialPermissionBits() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("suspect")
        try Data("not executable code".utf8).write(to: file)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        var record = try store.quarantine(fileAt: file, finding: sampleFinding(path: file.path))
        record.originalPermissions = 0o4755
        try JSONEncoder.openScout.encode(record).write(to: root.appendingPathComponent(record.id.uuidString).appendingPathComponent("record.json"))
        XCTAssertThrowsError(try store.restore(id: record.id),
                             "AUDIT_A03_PERMISSIONS: untrusted metadata must not introduce special permission bits")
    }
}
