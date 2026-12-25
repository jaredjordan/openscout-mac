import Foundation
import XCTest
@testable import OpenScoutCore

/// These use only the alpha.8 API so CI can replay the same assertions before and after.
final class ArchiveCoverageRegressionTests: XCTestCase {
    private func archive() throws -> URL {
        let url = try makeTempDir().appendingPathComponent("archive.zip")
        try writeZip(at: url, entryName: "harmless.txt", uncompressedSize: 10)
        return url
    }

    func testIncompleteDirectoryCannotReadAsChecked() throws {
        let url = try archive()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        var data = try Data(contentsOf: url)
        let central = try XCTUnwrap(data.range(of: Data([0x50, 0x4b, 0x01, 0x02]))).lowerBound
        // Declared name exceeds this bounded directory; no compressed payload is expanded.
        data[central + 28] = 0xff
        data[central + 29] = 0xff
        try data.write(to: url)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: url.path, largerThan: 512 * 1024 * 1024),
                      "AUDIT_A08_TRUNCATED_DIRECTORY")
    }

    func testMismatchedDirectoryCountRequiresReview() throws {
        let url = try archive()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        var data = try Data(contentsOf: url)
        data[data.count - 22 + 8] = 2
        data[data.count - 22 + 10] = 2
        try data.write(to: url)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: url.path, largerThan: 512 * 1024 * 1024),
                      "AUDIT_A08_DIRECTORY_COUNT")
    }

    func testFakeEmptyEndCannotHideEarlierArchive() throws {
        let url = try archive()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        var data = try Data(contentsOf: url)
        data.append(Data([0x50, 0x4b, 0x05, 0x06] + Array(repeating: 0, count: 18)))
        try data.write(to: url)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: url.path, largerThan: 512 * 1024 * 1024),
                      "AUDIT_A08_FAKE_EMPTY_END")
    }

    func testRecognizedTruncatedZIPRequiresReview() throws {
        let url = try makeTempDir().appendingPathComponent("short.zip")
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        try Data([0x50, 0x4b, 0x03, 0x04, 0, 0]).write(to: url)
        XCTAssertTrue(ArchiveInspector.hasEntry(atPath: url.path, largerThan: 512 * 1024 * 1024),
                      "AUDIT_A08_TRUNCATED_ZIP")
    }

    func testOrdinarySmallArchiveRemainsChecked() throws {
        let url = try archive()
        defer { try? FileManager.default.removeItem(at: url.deletingLastPathComponent()) }
        XCTAssertFalse(ArchiveInspector.hasEntry(atPath: url.path, largerThan: 512 * 1024 * 1024))
    }
}
