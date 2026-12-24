import Foundation
import XCTest
@testable import OpenScoutCore

final class DefinitionTests: XCTestCase {
    let fm = FileManager.default

    func makeDownload(_ files: [String: String]) throws -> (URL, [String: String]) {
        let dir = try makeTempDir()
        var hashes: [String: String] = [:]
        for (name, body) in files {
            let data = Data(body.utf8)
            try data.write(to: dir.appendingPathComponent(name))
            hashes[name] = Hashing.sha256(data: data)
        }
        return (dir, hashes)
    }

    func testInstallVerifiesSwapsAndKeepsPrevious() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let (v1, h1) = try makeDownload(["daily.cvd": "one"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: h1),
                          from: v1, corpusCheck: { _ in [] })
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "1")

        let (v2, h2) = try makeDownload(["daily.cvd": "two"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "2", files: h2),
                          from: v2, corpusCheck: { _ in [] })
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "2")
        let current = store.currentDirectory(source: "clamav").appendingPathComponent("daily.cvd")
        XCTAssertEqual(try String(contentsOf: current, encoding: .utf8), "two")

        try store.rollback(source: "clamav")
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "1")
    }

    func testHashMismatchNeverInstalls() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let (dir, _) = try makeDownload(["rules.yarc": "tampered"])
        let manifest = DefinitionManifest(source: "yara", version: "9",
                                          files: ["rules.yarc": String(repeating: "0", count: 64)])
        XCTAssertThrowsError(try store.install(manifest: manifest, from: dir, corpusCheck: { _ in [] })) {
            guard case .hashMismatch(let file, _, _)? = $0 as? DefinitionError else {
                return XCTFail("expected hashMismatch, got \($0)")
            }
            XCTAssertEqual(file, "rules.yarc")
        }
        XCTAssertNil(store.currentManifest(source: "yara"))
    }

    func testUnexpectedAndMissingFilesAreRejected() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let (dir, hashes) = try makeDownload(["a.cvd": "a", "extra.sh": "echo"])
        var listed = hashes
        listed.removeValue(forKey: "extra.sh")
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: listed),
                                               from: dir, corpusCheck: { _ in [] })) {
            XCTAssertEqual($0 as? DefinitionError, .unexpectedFile("extra.sh"))
        }
        let (dir2, h2) = try makeDownload(["a.cvd": "a"])
        var withMissing = h2
        withMissing["b.cvd"] = String(repeating: "1", count: 64)
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: withMissing),
                                               from: dir2, corpusCheck: { _ in [] })) {
            XCTAssertEqual($0 as? DefinitionError, .missingFile("b.cvd"))
        }
    }

    func testCorpusCheckHoldsUpdateThatFlagsNewCleanFiles() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let (v1, h1) = try makeDownload(["daily.cvd": "one"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: h1),
                          from: v1, corpusCheck: { _ in [] })
        let (v2, h2) = try makeDownload(["daily.cvd": "bad"])
        XCTAssertThrowsError(try store.install(
            manifest: DefinitionManifest(source: "clamav", version: "2", files: h2), from: v2,
            currentlyFlagged: ["/Applications/Old.app"],
            corpusCheck: { _ in ["/Applications/Old.app", "/Applications/Plexamp.app"] })) {
            XCTAssertEqual($0 as? DefinitionError, .corpusCheckFailed(newlyFlagged: ["/Applications/Plexamp.app"]))
        }
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "1", "held update must not replace current")
    }

    func testTimedOutCorpusTestInstallsNothing() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let runner = FakeRunner()
        runner.results["/opt/clamscan"] = CommandResult(exitCode: -1, stdout: "", timedOut: true)
        let corpus = ["/Applications/Example.app/Contents/MacOS/Example"]
        let staging = root.appendingPathComponent("clamav/staging")
        func timedOutCheck(_ staged: URL) throws -> Set<String> {
            try ClamAVEngine(clamscanPath: "/opt/clamscan", databaseDirectory: staged.path, runner: runner)
                .corpusCheck(paths: corpus)
        }
        func assertTimedOut(_ error: Error, file: StaticString = #filePath, line: UInt = #line) {
            guard case .failed(let tool, _, let detail)? = error as? EngineError else {
                return XCTFail("expected EngineError.failed, got \(error)", file: file, line: line)
            }
            XCTAssertEqual(tool, "clamscan", file: file, line: line)
            XCTAssertTrue(detail.contains("timed out"), detail, file: file, line: line)
        }

        // First install: nothing in use yet, and nothing gets put in use.
        let (first, firstHashes) = try makeDownload(["daily.cvd": "first"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: firstHashes),
                                               from: first, corpusCheck: timedOutCheck)) { assertTimedOut($0) }
        XCTAssertNil(store.currentManifest(source: "clamav"))
        XCTAssertFalse(fm.fileExists(atPath: store.currentDirectory(source: "clamav").path))
        XCTAssertFalse(fm.fileExists(atPath: staging.path), "the untested copy is removed")
        XCTAssertTrue(runner.calls.first?.1.contains { $0.hasPrefix("--database=") && $0.contains("staging") } == true,
                      "the test runs against the staged copy, never the set in use")

        // Update: the set in use stays exactly as it was, and no rollback copy is touched.
        let (v1, h1) = try makeDownload(["daily.cvd": "one"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: h1),
                          from: v1, corpusCheck: { _ in [] })
        let (v2, h2) = try makeDownload(["daily.cvd": "two"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "2", files: h2),
                                               from: v2, corpusCheck: timedOutCheck)) { assertTimedOut($0) }
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "1")
        let inUse = store.currentDirectory(source: "clamav").appendingPathComponent("daily.cvd")
        XCTAssertEqual(try String(contentsOf: inUse, encoding: .utf8), "one")
        XCTAssertFalse(fm.fileExists(atPath: staging.path))
        XCTAssertFalse(fm.fileExists(atPath: root.appendingPathComponent("clamav/previous").path),
                       "a failed test must not move the set in use aside")
        XCTAssertFalse(store.isInstalled(source: "clamav", files: h2),
                       "the next check must test this download again rather than skip it")
    }

    func testEveryFailedInstallRemovesTheStagedCopy() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let staging = root.appendingPathComponent("clamav/staging")
        let (dir, hashes) = try makeDownload(["daily.cvd": "x"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: hashes),
                                               from: dir, corpusCheck: { _ in ["/Applications/A.app"] }))
        XCTAssertFalse(fm.fileExists(atPath: staging.path))
        let (bad, _) = try makeDownload(["daily.cvd": "tampered"])
        XCTAssertThrowsError(try store.install(
            manifest: DefinitionManifest(source: "clamav", version: "2", files: ["daily.cvd": String(repeating: "0", count: 64)]),
            from: bad, corpusCheck: { _ in [] }))
        XCTAssertFalse(fm.fileExists(atPath: staging.path))
    }

    // MARK: Held first install

    func testFirstInstallThatFlagsAppsIsHeldNotDiscarded() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let (dir, hashes) = try makeDownload(["daily.cvd": "first", "main.cvd": "main"])
        XCTAssertThrowsError(try store.install(
            manifest: DefinitionManifest(source: "clamav", version: "1", files: hashes), from: dir,
            corpusCheck: { _ in ["/Applications/B.app/Contents/MacOS/B", "/Applications/A.app/Contents/MacOS/A"] })) {
            XCTAssertEqual($0 as? DefinitionError, .corpusCheckFailed(newlyFlagged: [
                "/Applications/A.app/Contents/MacOS/A", "/Applications/B.app/Contents/MacOS/B",
            ]))
        }
        XCTAssertFalse(fm.fileExists(atPath: store.currentDirectory(source: "clamav").path), "never installed on its own")
        XCTAssertFalse(fm.fileExists(atPath: root.appendingPathComponent("clamav/staging").path))
        let held = try XCTUnwrap(store.heldInstall(source: "clamav"))
        XCTAssertEqual(held.flagged, ["/Applications/A.app/Contents/MacOS/A", "/Applications/B.app/Contents/MacOS/B"])
        XCTAssertEqual(held.manifest.files, hashes)
        XCTAssertTrue(store.isHeld(source: "clamav", files: hashes), "a retry of the same download isn't tested again")
        XCTAssertFalse(store.isHeld(source: "clamav", files: ["daily.cvd": String(repeating: "a", count: 64)]))
    }

    func testReleasingAHeldSetInstallsItAfterCheckingEveryFileAgain() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let (dir, hashes) = try makeDownload(["daily.cvd": "first"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: hashes),
                                               from: dir, corpusCheck: { _ in ["/Applications/A.app"] }))
        let released = try store.releaseHeld(source: "clamav", version: "1")
        XCTAssertEqual(released.flagged, ["/Applications/A.app"])
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "1")
        XCTAssertTrue(store.isInstalled(source: "clamav", files: hashes))
        let inUse = store.currentDirectory(source: "clamav").appendingPathComponent("daily.cvd")
        XCTAssertEqual(try String(contentsOf: inUse, encoding: .utf8), "first")
        XCTAssertNil(store.heldInstall(source: "clamav"))
        XCTAssertFalse(fm.fileExists(atPath: root.appendingPathComponent("clamav/held.json").path))
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: "1")) {
            XCTAssertEqual($0 as? DefinitionError, .nothingHeld)
        }
    }

    func testAHeldSetChangedOnDiskIsDiscardedNeverInstalled() throws {
        let root = try makeTempDir()
        let held = root.appendingPathComponent("clamav/held")
        func holdOne() throws -> DefinitionStore {
            let store = DefinitionStore(root: root)
            let (dir, hashes) = try makeDownload(["daily.cvd": "first"])
            XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: hashes),
                                                   from: dir, corpusCheck: { _ in ["/Applications/A.app"] }))
            return store
        }

        var store = try holdOne()
        try Data("swapped".utf8).write(to: held.appendingPathComponent("daily.cvd"))
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: "1")) {
            guard case .hashMismatch(let file, _, _)? = $0 as? DefinitionError else {
                return XCTFail("expected hashMismatch, got \($0)")
            }
            XCTAssertEqual(file, "daily.cvd")
        }
        XCTAssertFalse(fm.fileExists(atPath: store.currentDirectory(source: "clamav").path))
        XCTAssertNil(store.heldInstall(source: "clamav"))
        XCTAssertFalse(fm.fileExists(atPath: held.path))

        store = try holdOne()
        try Data("echo".utf8).write(to: held.appendingPathComponent("extra.sh"))
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: "1")) {
            XCTAssertEqual($0 as? DefinitionError, .unexpectedFile("extra.sh"))
        }
        XCTAssertFalse(fm.fileExists(atPath: store.currentDirectory(source: "clamav").path))

        store = try holdOne()
        try fm.removeItem(at: held.appendingPathComponent("daily.cvd"))
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: "1")) {
            XCTAssertEqual($0 as? DefinitionError, .missingFile("daily.cvd"))
        }
        XCTAssertFalse(fm.fileExists(atPath: store.currentDirectory(source: "clamav").path))
    }

    func testOnlyAFirstInstallThatFinishedItsTestIsHeld() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        // A test that errors or times out holds nothing.
        let (a, ha) = try makeDownload(["daily.cvd": "a"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: ha), from: a,
            corpusCheck: { _ in throw EngineError.failed(tool: "clamscan", exitCode: -1, stderr: "timed out after 3600s") }))
        XCTAssertNil(store.heldInstall(source: "clamav"))
        // Files that don't match their fingerprints hold nothing.
        let (b, _) = try makeDownload(["daily.cvd": "b"])
        XCTAssertThrowsError(try store.install(
            manifest: DefinitionManifest(source: "clamav", version: "2", files: ["daily.cvd": String(repeating: "0", count: 64)]),
            from: b, corpusCheck: { _ in ["/Applications/A.app"] }))
        XCTAssertNil(store.heldInstall(source: "clamav"))
        // An update that flags apps is discarded as before. Only a first install is held.
        let (c, hc) = try makeDownload(["daily.cvd": "c"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "3", files: hc), from: c, corpusCheck: { _ in [] })
        let (d, hd) = try makeDownload(["daily.cvd": "d"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "4", files: hd), from: d,
                                               corpusCheck: { _ in ["/Applications/A.app"] }))
        XCTAssertNil(store.heldInstall(source: "clamav"))
        XCTAssertFalse(fm.fileExists(atPath: root.appendingPathComponent("clamav/held").path))
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "3")
    }

    func testAPassingInstallDiscardsAHeldSet() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let (a, ha) = try makeDownload(["daily.cvd": "a"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: ha), from: a,
                                               corpusCheck: { _ in ["/Applications/A.app"] }))
        XCTAssertNotNil(store.heldInstall(source: "clamav"))
        let (b, hb) = try makeDownload(["daily.cvd": "b"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "2", files: hb), from: b, corpusCheck: { _ in [] })
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "2")
        XCTAssertNil(store.heldInstall(source: "clamav"))
        XCTAssertFalse(fm.fileExists(atPath: root.appendingPathComponent("clamav/held").path))
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: "1")) {
            XCTAssertEqual($0 as? DefinitionError, .nothingHeld)
        }
    }

    func testReleaseIsRefusedOnceASetIsInUse() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let (a, ha) = try makeDownload(["daily.cvd": "a"])
        XCTAssertThrowsError(try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: ha), from: a,
                                               corpusCheck: { _ in ["/Applications/A.app"] }))
        // A set reaches current some other way, such as a crash recovery.
        let current = store.currentDirectory(source: "clamav")
        try fm.createDirectory(at: current, withIntermediateDirectories: true)
        XCTAssertThrowsError(try store.releaseHeld(source: "clamav", version: "1")) {
            XCTAssertEqual($0 as? DefinitionError, .alreadyHaveDefinitions)
        }
        XCTAssertNil(store.heldInstall(source: "clamav"))
        XCTAssertEqual(try fm.contentsOfDirectory(atPath: current.path), [], "the set in use is left alone")
    }

    func testUnsafeFileNamesRejected() {
        for bad in ["", ".", "..", "../x", "a/b", ".hidden", "manifest.json", "a\\b"] {
            XCTAssertFalse(DefinitionStore.isSafeFileName(bad), bad)
        }
        XCTAssertTrue(DefinitionStore.isSafeFileName("daily.cvd"))
    }

    func testRecoversWhenCrashLeftNoCurrentSet() throws {
        let root = try makeTempDir()
        let store = DefinitionStore(root: root)
        let (v1, h1) = try makeDownload(["daily.cvd": "one"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: h1), from: v1, corpusCheck: { _ in [] })
        let (v2, h2) = try makeDownload(["daily.cvd": "two"])
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "2", files: h2), from: v2, corpusCheck: { _ in [] })
        try fm.removeItem(at: store.currentDirectory(source: "clamav"))
        XCTAssertTrue(store.recoverIfNeeded(source: "clamav"))
        XCTAssertEqual(store.currentManifest(source: "clamav")?.version, "1")
        XCTAssertFalse(store.recoverIfNeeded(source: "clamav"))
    }

    func testRollbackWithNothingPrevious() throws {
        let store = DefinitionStore(root: try makeTempDir())
        XCTAssertThrowsError(try store.rollback(source: "clamav")) {
            XCTAssertEqual($0 as? DefinitionError, .nothingToRollBack)
        }
    }

    func testUpdatePolicy() {
        let now = date("2026-11-27T12:00:00Z")
        XCTAssertTrue(UpdatePolicy.shouldCheckClamAV(lastCheck: nil, now: now))
        XCTAssertFalse(UpdatePolicy.shouldCheckClamAV(lastCheck: now.addingTimeInterval(-30 * 60), now: now))
        XCTAssertFalse(UpdatePolicy.shouldCheckClamAV(lastCheck: now.addingTimeInterval(-3 * 3600), now: now))
        XCTAssertTrue(UpdatePolicy.shouldCheckClamAV(lastCheck: now.addingTimeInterval(-4 * 3600), now: now))
        // No definitions yet: retry hourly, never sooner.
        XCTAssertFalse(UpdatePolicy.shouldCheckClamAV(lastCheck: now.addingTimeInterval(-30 * 60), now: now, haveDefinitions: false))
        XCTAssertTrue(UpdatePolicy.shouldCheckClamAV(lastCheck: now.addingTimeInterval(-3600), now: now, haveDefinitions: false))
        XCTAssertFalse(UpdatePolicy.shouldCheckYARA(lastCheck: now.addingTimeInterval(-23 * 3600), now: now))
        XCTAssertTrue(UpdatePolicy.shouldCheckYARA(lastCheck: now.addingTimeInterval(-24 * 3600), now: now))
        XCTAssertFalse(UpdatePolicy.isStale(lastUpdate: now.addingTimeInterval(-2 * 86400), now: now))
        XCTAssertTrue(UpdatePolicy.isStale(lastUpdate: now.addingTimeInterval(-4 * 86400), now: now))
        XCTAssertTrue(UpdatePolicy.isStale(lastUpdate: nil, now: now))
    }

    func testIsInstalledComparesTheExactFileSet() throws {
        let store = DefinitionStore(root: try makeTempDir())
        let (v1, h1) = try makeDownload(["daily.cld": "one", "main.cvd": "main"])
        XCTAssertFalse(store.isInstalled(source: "clamav", files: h1), "nothing is installed yet")
        try store.install(manifest: DefinitionManifest(source: "clamav", version: "1", files: h1),
                          from: v1, corpusCheck: { _ in [] })
        XCTAssertTrue(store.isInstalled(source: "clamav", files: h1))

        var changed = h1
        changed["daily.cld"] = Hashing.sha256(data: Data("two".utf8))
        XCTAssertFalse(store.isInstalled(source: "clamav", files: changed), "a new daily file is an update")
        var extra = h1
        extra["bytecode.cvd"] = Hashing.sha256(data: Data("b".utf8))
        XCTAssertFalse(store.isInstalled(source: "clamav", files: extra), "an added file is an update")
        XCTAssertFalse(store.isInstalled(source: "clamav", files: [:]), "an empty download never counts as installed")
        XCTAssertFalse(store.isInstalled(source: "yara", files: h1), "another source is separate")
    }

    // MARK: Corpus for the pre-install test

    /// Builds a folder of fake apps. Keys are paths under the folder, values are sizes in bytes.
    func makeApps(_ files: [String: Int]) throws -> URL {
        let root = try makeTempDir()
        for (relative, size) in files {
            let url = root.appendingPathComponent(relative)
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data(count: size).write(to: url)
        }
        return root
    }

    func testCorpusIsTheProgramsInsideEachApp() throws {
        let apps = try makeApps([
            "Beta.app/Contents/MacOS/Beta": 10,
            "Beta.app/Contents/MacOS/BetaHelper": 10,
            "Beta.app/Contents/Resources/big.dat": 10,
            "Beta.app/Contents/Frameworks/Lib.framework/Lib": 10,
            "Alpha.app/Contents/MacOS/Alpha": 10,
            "Utilities/Tool.app/Contents/MacOS/Tool": 10,
            "Utilities/Deep/Hidden.app/Contents/MacOS/Hidden": 10,
            "Notes/readme.txt": 10,
            "NoPrograms.app/Contents/Info.plist": 10,
        ])
        let picked = DefinitionCorpus.select(
            applicationDirectories: [apps, apps.appendingPathComponent("Missing")])
        let expected = ["Alpha.app/Contents/MacOS/Alpha", "Beta.app/Contents/MacOS/Beta",
                        "Beta.app/Contents/MacOS/BetaHelper", "Utilities/Tool.app/Contents/MacOS/Tool"]
            .map { apps.appendingPathComponent($0).path }
        XCTAssertEqual(picked.files, expected)
        XCTAssertFalse(picked.truncated)
    }

    func testCorpusNeverFollowsSymbolicLinks() throws {
        let apps = try makeApps(["Real.app/Contents/MacOS/Real": 10])
        let outside = try makeApps(["Elsewhere.app/Contents/MacOS/Elsewhere": 10, "payload": 10])
        // A linked app, a linked programs folder and a linked program are all left out.
        try fm.createSymbolicLink(at: apps.appendingPathComponent("Linked.app"),
                                  withDestinationURL: outside.appendingPathComponent("Elsewhere.app"))
        try fm.createDirectory(at: apps.appendingPathComponent("Hollow.app/Contents"),
                               withIntermediateDirectories: true)
        try fm.createSymbolicLink(at: apps.appendingPathComponent("Hollow.app/Contents/MacOS"),
                                  withDestinationURL: outside.appendingPathComponent("Elsewhere.app/Contents/MacOS"))
        try fm.createSymbolicLink(at: apps.appendingPathComponent("Real.app/Contents/MacOS/alias"),
                                  withDestinationURL: outside.appendingPathComponent("payload"))
        let picked = DefinitionCorpus.select(applicationDirectories: [apps])
        XCTAssertEqual(picked.files, [apps.appendingPathComponent("Real.app/Contents/MacOS/Real").path])
        XCTAssertFalse(picked.truncated)
    }

    func testCorpusCapsFileCountAndTotalSize() throws {
        let apps = try makeApps([
            "A.app/Contents/MacOS/a": 40,
            "B.app/Contents/MacOS/b": 100,
            "C.app/Contents/MacOS/c": 40,
            "D.app/Contents/MacOS/d": 40,
        ])
        func names(_ selection: DefinitionCorpus.Selection) -> [String] {
            selection.files.map { URL(fileURLWithPath: $0).lastPathComponent }
        }
        let all = DefinitionCorpus.select(applicationDirectories: [apps])
        XCTAssertEqual(names(all), ["a", "b", "c", "d"])
        XCTAssertFalse(all.truncated)

        let byCount = DefinitionCorpus.select(applicationDirectories: [apps], maxFiles: 2)
        XCTAssertEqual(names(byCount), ["a", "b"])
        XCTAssertTrue(byCount.truncated)

        // b doesn't fit in 120 bytes after a, so it's left out and the smaller ones still go in.
        let bySize = DefinitionCorpus.select(applicationDirectories: [apps], maxTotalBytes: 120)
        XCTAssertEqual(names(bySize), ["a", "c", "d"])
        XCTAssertTrue(bySize.truncated)
    }
}
