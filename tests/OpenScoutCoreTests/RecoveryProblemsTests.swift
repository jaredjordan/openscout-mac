import Foundation
import XCTest
@testable import OpenScoutCore

final class RecoveryProblemsTests: XCTestCase {
    func testLaterEventLossSurvivesOlderRecoveryCompletion() {
        let problems = RecoveryProblems()
        for channel in ["startup-gap", "downloads-gap"] {
            problems.record(channel, message: "events lost")
            let recovering = problems.generation(for: channel)
            // FSEvents repeats the same message; equal text is not equal generation.
            problems.record(channel, message: "events lost")
            XCTAssertFalse(problems.clear(channel, ifUnchangedSince: recovering))
            XCTAssertEqual(problems.get()[channel], "events lost")
            let nextRecovery = problems.generation(for: channel)
            XCTAssertTrue(problems.clear(channel, ifUnchangedSince: nextRecovery))
            XCTAssertNil(problems.get()[channel])
        }
    }

    func testLossDuringInitiallyHealthyScanSurvivesCompletion() {
        let problems = RecoveryProblems()
        let recovering = problems.generation(for: "startup-gap")
        XCTAssertNil(recovering)
        problems.record("startup-gap", message: "new loss")
        XCTAssertFalse(problems.clear("startup-gap", ifUnchangedSince: recovering))
        XCTAssertEqual(problems.get()["startup-gap"], "new loss")
    }

    func testRecoveryDoesNotClearOtherChannelOrMonitorErrors() {
        let problems = RecoveryProblems()
        problems.record("startup-gap", message: "startup loss")
        problems.record("startup-monitor", message: "monitor failed")
        problems.record("downloads-gap", message: "download loss")
        let recovering = problems.generation(for: "startup-gap")
        XCTAssertTrue(problems.clear("startup-gap", ifUnchangedSince: recovering))
        XCTAssertEqual(problems.get(), ["startup-monitor": "monitor failed", "downloads-gap": "download loss"])
    }
}
