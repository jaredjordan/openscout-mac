import Foundation
import XCTest
@testable import OpenScoutCore

final class PersistedStateMigrationTests: XCTestCase {
    // Explicit old JSON shape, independent of the current encoder. All data is synthetic.
    // AllowStore is a separate file and is intentionally not part of this state schema.
    private let legacyJSON = """
    {
      "findings": [{"id":"11111111-1111-1111-1111-111111111111", "title":"Synthetic fixture",
        "summary":"Harmless migration evidence", "recommendation":"Review", "severity":"medium",
        "evidence":{"path":"/synthetic/example.txt","engine":"YARA","ruleID":"fixture-rule"},
        "foundAt":"2026-12-24T10:00:00Z"}],
      "startupBaseline":[{"plistPath":"/synthetic/LaunchAgents/example.plist","label":"example.fixture",
        "program":"/synthetic/example","arguments":["/synthetic/example","--fixture"],
        "runAtLoad":true,"keepAlive":false,"plistSHA256":"fixture-hash"}],
      "lastQuickScan":"2026-12-24T11:00:00Z", "lastFullScan":"2026-12-24T12:00:00Z",
      "lastClamAVCheck":"2026-12-24T13:00:00Z", "lastDefinitionsUpdate":"2026-12-24T14:00:00Z",
      "settings":{"quickScanHour":4,"fullScanWeekday":3,"fullScanHour":18,
        "fullScanOnBattery":true,"fullScanEnabled":true,"liveActivityEnabled":true},
      "activity":[{"id":"22222222-2222-2222-2222-222222222222",
        "date":"2026-12-24T15:00:00Z","text":"Synthetic activity"}],
      "lastScanProblems":["retained scan problem"], "downloadProblems":["retained download problem"],
      "engineSelfTestPassed":true
    }
    """

    private func decode(_ data: Data) throws -> PersistedState {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(PersistedState.self, from: data)
    }

    func testLegacySchemaPreservesExistingDataAndDefaultsOnlyNewFields() throws {
        let state = try decode(Data(legacyJSON.utf8))
        assertLegacyValues(state)
        XCTAssertNil(state.lastScanCoverage)
        XCTAssertNil(state.downloadFailureGeneration)
    }

    func testNewCoverageAndGenerationRoundTripPreserveLegacyData() throws {
        var state = try decode(Data(legacyJSON.utf8))
        state.downloadFailureGeneration = UUID(uuidString: "33333333-3333-3333-3333-333333333333")
        state.lastScanCoverage = ScanCoverage(startedAt: date("2026-12-24T16:00:00Z"),
                                              finishedAt: date("2026-12-24T16:01:00Z"),
                                              attemptedFiles: 3, scannedFiles: 2,
                                              gaps: [CoverageGap(path: "/synthetic/unreadable", reason: "Unreadable")],
                                              excluded: ["/synthetic/cache"], interrupted: false)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let encoded = try encoder.encode(state)
        let restored = try decode(encoded)
        assertLegacyValues(restored)
        XCTAssertEqual(restored.downloadFailureGeneration, state.downloadFailureGeneration)
        XCTAssertEqual(restored.lastScanCoverage, state.lastScanCoverage)
        let keys = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        XCTAssertNotNil(keys["lastScanCoverage"])
        XCTAssertNotNil(keys["downloadFailureGeneration"])
        XCTAssertNil(keys["allowances"], "AllowStore remains a separate persistence boundary")
    }

    func testMalformedOrTypeInvalidDataThrowsInsteadOfResettingState() throws {
        XCTAssertThrowsError(try decode(Data("{malformed".utf8)))
        let original = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(legacyJSON.utf8)) as? [String: Any])
        let invalidFields: [(String, Any)] = [
            ("findings", "not an array"), ("settings", ["quickScanHour": "invalid"]),
            ("lastQuickScan", "not a date"), ("downloadFailureGeneration", "not a UUID"),
            ("lastScanCoverage", ["attemptedFiles": "invalid"])
        ]
        for (field, invalidValue) in invalidFields {
            var invalid = original
            invalid[field] = invalidValue
            XCTAssertThrowsError(try decode(JSONSerialization.data(withJSONObject: invalid)), field)
        }
    }

    private func assertLegacyValues(_ state: PersistedState, file: StaticString = #filePath, line: UInt = #line) {
        let expectedFinding = Finding(id: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
                                      title: "Synthetic fixture", summary: "Harmless migration evidence", recommendation: "Review",
                                      severity: .medium, evidence: Evidence(path: "/synthetic/example.txt", engine: .yara, ruleID: "fixture-rule"),
                                      foundAt: date("2026-12-24T10:00:00Z"))
        XCTAssertEqual(state.findings, [expectedFinding], file: file, line: line)
        XCTAssertEqual(state.startupBaseline, [StartupItem(plistPath: "/synthetic/LaunchAgents/example.plist", label: "example.fixture",
                                                         program: "/synthetic/example", arguments: ["/synthetic/example", "--fixture"],
                                                         runAtLoad: true, keepAlive: false, plistSHA256: "fixture-hash")], file: file, line: line)
        XCTAssertEqual(state.lastQuickScan, date("2026-12-24T11:00:00Z"), file: file, line: line)
        XCTAssertEqual(state.lastFullScan, date("2026-12-24T12:00:00Z"), file: file, line: line)
        XCTAssertEqual(state.lastClamAVCheck, date("2026-12-24T13:00:00Z"), file: file, line: line)
        XCTAssertEqual(state.lastDefinitionsUpdate, date("2026-12-24T14:00:00Z"), file: file, line: line)
        var settings = ScanSettings()
        settings.quickScanHour = 4; settings.fullScanWeekday = 3; settings.fullScanHour = 18
        settings.fullScanOnBattery = true; settings.fullScanEnabled = true; settings.liveActivityEnabled = true
        XCTAssertEqual(state.settings, settings, file: file, line: line)
        XCTAssertEqual(state.activity, [ActivityEntry(id: UUID(uuidString: "22222222-2222-2222-2222-222222222222")!,
                                                     date: date("2026-12-24T15:00:00Z"), text: "Synthetic activity")], file: file, line: line)
        XCTAssertEqual(state.lastScanProblems, ["retained scan problem"], file: file, line: line)
        XCTAssertEqual(state.downloadProblems, ["retained download problem"], file: file, line: line)
        XCTAssertTrue(state.engineSelfTestPassed, file: file, line: line)
    }
}
