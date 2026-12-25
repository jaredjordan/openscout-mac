import Foundation
import XCTest
@testable import OpenScoutCore

final class QuarantineSafetyTests: XCTestCase {
    func testRestoreRefusesDanglingDestinationLinkAndKeepsPayload() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        let record = try store.quarantine(fileAt: file, finding: sampleFinding(path: file.path))
        let target = directory.appendingPathComponent("absent")
        try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
        XCTAssertThrowsError(try store.restore(id: record.id)) {
            XCTAssertEqual($0 as? QuarantineError, .destinationOccupied(file.path))
        }
        XCTAssertEqual(try FileManager.default.destinationOfSymbolicLink(atPath: file.path), target.path)
        XCTAssertFalse(FileManager.default.fileExists(atPath: target.path))
        XCTAssertEqual(try Data(contentsOf: root.appendingPathComponent(record.id.uuidString).appendingPathComponent("payload")), Data("original".utf8))
    }

    func testSourceParentSymlinkIsRejected() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let real = directory.appendingPathComponent("real")
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: false)
        let file = real.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        let alias = directory.appendingPathComponent("alias")
        try FileManager.default.createSymbolicLink(at: alias, withDestinationURL: real)
        let store = try QuarantineStore(root: directory.appendingPathComponent("quarantine"))
        XCTAssertThrowsError(try store.quarantine(fileAt: alias.appendingPathComponent("source"), finding: sampleFinding()))
        XCTAssertEqual(try Data(contentsOf: file), Data("original".utf8))
    }

    func testPayloadSymlinkDoesNotChangeUnrelatedFile() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        let bytes = Data("original".utf8)
        try bytes.write(to: file)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        let record = try store.quarantine(fileAt: file, finding: sampleFinding())
        let payload = root.appendingPathComponent(record.id.uuidString).appendingPathComponent("payload")
        let saved = directory.appendingPathComponent("saved-payload")
        try FileManager.default.moveItem(at: payload, to: saved)
        let innocent = directory.appendingPathComponent("innocent")
        try bytes.write(to: innocent)
        try FileManager.default.setAttributes([.posixPermissions: 0o640], ofItemAtPath: innocent.path)
        try FileManager.default.createSymbolicLink(at: payload, withDestinationURL: innocent)
        XCTAssertThrowsError(try store.restore(id: record.id))
        XCTAssertEqual(try Data(contentsOf: innocent), bytes)
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: innocent.path)[.posixPermissions] as? NSNumber)?.intValue, 0o640)
        XCTAssertFalse(FileManager.default.fileExists(atPath: file.path))
    }

    func testHardLinkedSourceIsRefusedWithoutChangingEitherName() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        let other = directory.appendingPathComponent("alias")
        try FileManager.default.linkItem(at: file, to: other)
        let store = try QuarantineStore(root: directory.appendingPathComponent("quarantine"))
        XCTAssertThrowsError(try store.quarantine(fileAt: file, finding: sampleFinding())) {
            XCTAssertEqual($0 as? QuarantineError, .multipleLinks(file.path))
        }
        XCTAssertEqual(try Data(contentsOf: file), Data("original".utf8))
        XCTAssertEqual(try Data(contentsOf: other), Data("original".utf8))
    }

    func testRetryRecoversInterruptedRestoreAfterRename() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o750], ofItemAtPath: file.path)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        let record = try store.quarantine(fileAt: file, finding: sampleFinding())
        let folder = root.appendingPathComponent(record.id.uuidString)
        try Data(record.id.uuidString.utf8).write(to: folder.appendingPathComponent("restore.pending"))
        try FileManager.default.moveItem(at: folder.appendingPathComponent("payload"), to: file)
        let reopened = try QuarantineStore(root: root)
        try reopened.restore(id: record.id)
        XCTAssertEqual(try Data(contentsOf: file), Data("original".utf8))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o750)
        XCTAssertTrue(reopened.records().isEmpty)
    }

    func testInterruptedRestoreRefusesSameBytesAtDifferentInode() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        let bytes = Data("original".utf8)
        try bytes.write(to: file)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        let record = try store.quarantine(fileAt: file, finding: sampleFinding())
        let folder = root.appendingPathComponent(record.id.uuidString)
        try Data(record.id.uuidString.utf8).write(to: folder.appendingPathComponent("restore.pending"))
        try FileManager.default.moveItem(at: folder.appendingPathComponent("payload"), to: directory.appendingPathComponent("retained"))
        try bytes.write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o640], ofItemAtPath: file.path)
        XCTAssertThrowsError(try store.restore(id: record.id)) {
            XCTAssertEqual($0 as? QuarantineError, .payloadChanged(record.id))
        }
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o640)
    }

    func testRootSymlinkDoesNotChangeTargetPermissions() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("target")
        try FileManager.default.createDirectory(at: target, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o755])
        let root = directory.appendingPathComponent("root")
        try FileManager.default.createSymbolicLink(at: root, withDestinationURL: target)
        XCTAssertThrowsError(try QuarantineStore(root: root))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: target.path)[.posixPermissions] as? NSNumber)?.intValue, 0o755)
    }

    func testReopenRecoversCrashBeforeQuarantineRename() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o750], ofItemAtPath: file.path)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        let record = try store.quarantine(fileAt: file, finding: sampleFinding())
        let folder = root.appendingPathComponent(record.id.uuidString)
        // Same durable state as a crash after source chmod and before its rename:
        // journal present, source is the recorded inode at mode 0400, no payload name.
        try FileManager.default.moveItem(at: folder.appendingPathComponent("payload"), to: file)
        let reopened = try QuarantineStore(root: root)
        XCTAssertEqual(try Data(contentsOf: file), Data("original".utf8))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o750)
        XCTAssertTrue(reopened.records().isEmpty)
    }

    func testOversizedRecordIsRejectedBeforeMovingSource() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o750], ofItemAtPath: file.path)
        var finding = sampleFinding(path: file.path)
        finding.summary = String(repeating: "harmless", count: 150_000)
        let store = try QuarantineStore(root: directory.appendingPathComponent("quarantine"))
        XCTAssertThrowsError(try store.quarantine(fileAt: file, finding: finding))
        XCTAssertEqual(try Data(contentsOf: file), Data("original".utf8))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o750)
        XCTAssertTrue(store.records().isEmpty)
    }

    func testRecoveryRefusesNewHardLinkWithoutChangingPermissions() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("source")
        try Data("original".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o750], ofItemAtPath: file.path)
        let root = directory.appendingPathComponent("quarantine")
        let store = try QuarantineStore(root: root)
        let record = try store.quarantine(fileAt: file, finding: sampleFinding())
        let folder = root.appendingPathComponent(record.id.uuidString)
        try Data(record.id.uuidString.utf8).write(to: folder.appendingPathComponent("restore.pending"))
        try FileManager.default.moveItem(at: folder.appendingPathComponent("payload"), to: file)
        let alias = directory.appendingPathComponent("unrelated-name")
        try FileManager.default.linkItem(at: file, to: alias)
        XCTAssertThrowsError(try store.restore(id: record.id))
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue, 0o400)
        XCTAssertEqual((try FileManager.default.attributesOfItem(atPath: alias.path)[.posixPermissions] as? NSNumber)?.intValue, 0o400)
    }

}
