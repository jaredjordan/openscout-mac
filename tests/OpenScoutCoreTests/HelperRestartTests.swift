import Foundation
import XCTest
@testable import OpenScoutCore

/// After an update, the old helper is replaced once, and the owner is told how it went.
final class HelperRestartTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 0)
    private func hear(_ state: inout HelperRestart, _ helper: String?, answered: Bool = true, scanning: Bool = false,
                      after seconds: TimeInterval = 0) -> HelperRestart.Step {
        state.next(window: "12", helper: helper, helperAnswered: answered, scanRunning: scanning, now: start + seconds)
    }

    func testAMatchingHelperIsLeftAlone() {
        var state = HelperRestart.idle
        XCTAssertEqual(hear(&state, "12"), .nothing)
        XCTAssertEqual(hear(&state, nil, answered: false, after: 99), .nothing, "silence is handled elsewhere")
        XCTAssertEqual(state, .idle)
        XCTAssertTrue(HelperRestart.matches(window: nil, helper: "11"))
        XCTAssertFalse(HelperRestart.matches(window: "12", helper: nil), "older helpers don't say their build")
    }

    func testAnOldHelperIsRestartedOnceAndTheOwnerIsTold() {
        var state = HelperRestart.idle
        XCTAssertEqual(hear(&state, nil, scanning: true), .restart)
        XCTAssertEqual(hear(&state, nil, after: 2), .nothing, "the old one can answer once more")
        XCTAssertEqual(hear(&state, nil, answered: false, after: 4), .nothing)
        XCTAssertEqual(hear(&state, "12", after: 6), .tellRestarted(scanWasRunning: true))
        XCTAssertEqual(hear(&state, "12", after: 8), .nothing, "said once")
        XCTAssertEqual(hear(&state, "11", after: 10), .nothing, "never restarted twice")
    }

    func testARestartThatDoesntWorkIsSaidOnce() {
        for (helper, answered) in [("11", true), (nil, false)] as [(String?, Bool)] {
            var state = HelperRestart.idle
            XCTAssertEqual(hear(&state, "11"), .restart)
            XCTAssertEqual(hear(&state, helper, answered: answered, after: 31), .tellStuck)
            XCTAssertEqual(hear(&state, helper, answered: answered, after: 60), .nothing)
            XCTAssertEqual(hear(&state, "12", after: 90), .tellRestarted(scanWasRunning: false), "and so is a late recovery")
        }
    }

    func testAStoppedScanIsMentioned() {
        XCTAssertTrue(OwnerMessages.helperRestarted(scanWasRunning: true).contains("scan was running"))
        XCTAssertFalse(OwnerMessages.helperRestarted(scanWasRunning: false).contains("scan"))
    }
}
