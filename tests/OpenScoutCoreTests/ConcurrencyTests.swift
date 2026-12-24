import Foundation
import XCTest
@testable import OpenScoutCore

/// OS-BUG-007. These pass under a normal run either way. CI also runs them with the thread
/// sanitizer, which fails the run on any unsynchronized access.
final class ConcurrencyTests: XCTestCase {
    func testSharedValueCanBeWrittenAndReadFromManyThreads() {
        let shared = SharedValue<[Int]>([])
        DispatchQueue.concurrentPerform(iterations: 2_000) { i in
            if i % 2 == 0 { shared.set([i]) } else { _ = shared.get() }
        }
        XCTAssertEqual(shared.get().count, 1)
    }
}
