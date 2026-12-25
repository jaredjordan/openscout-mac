import Foundation
import XCTest
@testable import OpenScoutCore

final class DownloadRecoveryGenerationTests: XCTestCase {
    func testFailurePublishedBeforeRecoveryCommitCannotBeCleared() {
        let state = SharedValue<(generation: UUID?, problems: [String])>((UUID(), ["older failure"]))
        let captured = state.get().generation
        // The download worker publishes between scan start and the completion mutation.
        state.update { $0 = (UUID(), ["new failure"]) }
        state.update {
            if ScanCompletion.clearsDownloadProblems(coverageComplete: true, scanProblems: [],
                                                     observedGeneration: captured, currentGeneration: $0.generation) {
                $0.problems = []
            }
        }
        XCTAssertEqual(state.get().problems, ["new failure"])
    }

    func testOnlyCompleteRecoveryOfUnchangedGenerationClearsProblems() {
        let generation = UUID()
        XCTAssertTrue(ScanCompletion.clearsDownloadProblems(coverageComplete: true, scanProblems: [],
                                                           observedGeneration: generation, currentGeneration: generation))
        XCTAssertFalse(ScanCompletion.clearsDownloadProblems(coverageComplete: false, scanProblems: [],
                                                            observedGeneration: generation, currentGeneration: generation))
        XCTAssertFalse(ScanCompletion.clearsDownloadProblems(coverageComplete: true, scanProblems: ["engine failed"],
                                                            observedGeneration: generation, currentGeneration: generation))
        XCTAssertFalse(ScanCompletion.clearsDownloadProblems(coverageComplete: true, scanProblems: [],
                                                            observedGeneration: nil, currentGeneration: generation))
        XCTAssertTrue(ScanCompletion.clearsDownloadProblems(coverageComplete: true, scanProblems: [],
                                                           observedGeneration: nil, currentGeneration: nil),
                      "Older saved state has no generation until its first new failure")
    }
}
