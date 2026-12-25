import Foundation
import XCTest
@testable import OpenScoutCore

final class StartupCoverageTests: XCTestCase {
    func testMissingRequiredDirectoryIsNotSuccessfulEmptyScan() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let absent = directory.appendingPathComponent("required")
        let scan = StartupItemScanner.scan(directories: [absent])
        XCTAssertFalse(scan.directoriesComplete)
        XCTAssertEqual(scan.directoryProblems.map(\.path), [absent.path])
        XCTAssertTrue(scan.items.isEmpty)
    }

    func testAbsentStandardOptionalDirectoryIsExplicitlyRecorded() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let absent = directory.appendingPathComponent("LaunchAgents")
        let scan = StartupItemScanner.scan(directories: [absent], optionalDirectories: [absent.path])
        XCTAssertTrue(scan.directoriesComplete)
        XCTAssertEqual(scan.absentOptionalDirectories, [absent.path])
    }

    func testOptionalRootThatIsAFileIsNotMistakenForAbsent() throws {
        let directory = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: directory) }
        let blocker = directory.appendingPathComponent("LaunchAgents")
        try Data("not a folder".utf8).write(to: blocker)
        let scan = StartupItemScanner.scan(directories: [blocker], optionalDirectories: [blocker.path])
        XCTAssertFalse(scan.directoriesComplete)
        XCTAssertEqual(scan.directoryProblems.map(\.path), [blocker.path])
        XCTAssertTrue(scan.absentOptionalDirectories.isEmpty)
    }
}
