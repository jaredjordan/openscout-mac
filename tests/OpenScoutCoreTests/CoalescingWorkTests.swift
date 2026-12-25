import Foundation
import XCTest
@testable import OpenScoutCore

final class CoalescingWorkTests: XCTestCase {
    func testOverflowBecomesOneRescanWhileWorkerIsBusy() {
        let started = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let finished = expectation(description: "overflow rescan")
        let calls = SharedValue<[(paths: [String], rescan: Bool)]>([])
        let overflowReported = SharedValue(false)
        let work = CoalescingPathWork(label: "test.bounded", limit: 2, onOverflow: { overflowReported.set(true) }) { paths, rescan in
            calls.set(calls.get() + [(paths, rescan)])
            if paths == ["first"] {
                started.signal()
                _ = release.wait(timeout: .now() + 5)
            } else if rescan { finished.fulfill() }
        }
        work.enqueue(["first"])
        XCTAssertEqual(started.wait(timeout: .now() + 2), .success)
        for index in 0..<1_000 { work.enqueue(["file-\(index)"]) }
        XCTAssertTrue(overflowReported.get(), "coverage loss must be visible before the slow worker completes")
        release.signal()
        wait(for: [finished], timeout: 3)
        let records = calls.get()
        XCTAssertEqual(records.count, 2)
        XCTAssertTrue(records[1].rescan)
        XCTAssertTrue(records[1].paths.isEmpty)
    }

    func testIndependentStartupQueueRunsWhileDownloadsAreBlocked() {
        let started = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let startupRan = expectation(description: "startup independent of download")
        let downloads = CoalescingPathWork(label: "test.downloads") { _, _ in
            started.signal(); _ = release.wait(timeout: .now() + 5)
        }
        let startups = CoalescingPathWork(label: "test.startups") { _, _ in startupRan.fulfill() }
        downloads.enqueue(["slow"])
        XCTAssertEqual(started.wait(timeout: .now() + 2), .success)
        startups.enqueue(rescanRequired: true)
        wait(for: [startupRan], timeout: 2)
        release.signal()
    }
}
