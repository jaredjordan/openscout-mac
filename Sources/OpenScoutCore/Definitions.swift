import Foundation

/// One downloadable set of detection data: ClamAV databases or a YARA rule pack.
public struct DefinitionManifest: Codable, Equatable, Sendable {
    public var source: String
    public var version: String
    /// File name to expected SHA-256. Every file in the set must be listed.
    public var files: [String: String]

    public init(source: String, version: String, files: [String: String]) {
        self.source = source
        self.version = version
        self.files = files
    }
}

public enum DefinitionError: Error, Equatable {
    case invalidFileName(String)
    case missingFile(String)
    case unexpectedFile(String)
    case hashMismatch(file: String, expected: String, actual: String)
    case corpusCheckFailed(newlyFlagged: [String])
    case nothingToRollBack
    case nothingHeld
    case alreadyHaveDefinitions
    /// The held set is not the one the person reviewed: a newer download replaced it.
    case heldSetChanged
}

/// A first definitions set whose test flagged apps on this Mac. Every file matched its
/// fingerprint and the test finished, so the only thing between this set and use is a person's
/// decision. Kept in `<root>/<source>/held`, with this record beside it in `held.json`.
public struct HeldDefinitions: Codable, Equatable, Sendable {
    public var manifest: DefinitionManifest
    /// What the set flagged, so the person can see it before deciding.
    public var flagged: [String]
    public var heldAt: Date

    public init(manifest: DefinitionManifest, flagged: [String], heldAt: Date = Date()) {
        self.manifest = manifest
        self.flagged = flagged
        self.heldAt = heldAt
    }
}

/// Five steps, every update: verify, test against a clean corpus, swap, keep the previous set,
/// record the version. Layout per source:
///
///     <root>/<source>/current    in use
///     <root>/<source>/previous   one-click rollback
///     <root>/<source>/staging    being verified
///     <root>/<source>/held       a first set that flagged installed apps, waiting for a person
public final class DefinitionStore: @unchecked Sendable {
    public let root: URL
    private let fileManager: FileManager
    private let lock = NSLock()

    public init(root: URL, fileManager: FileManager = .default) {
        self.root = root
        self.fileManager = fileManager
    }

    public func currentDirectory(source: String) -> URL { dir(source, "current") }

    public func currentManifest(source: String) -> DefinitionManifest? {
        let url = dir(source, "current").appendingPathComponent("manifest.json")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder.openScout.decode(DefinitionManifest.self, from: data)
    }

    /// True when the set in use holds exactly these files, by name and SHA-256. A check that
    /// downloads nothing new has nothing to test or swap.
    public func isInstalled(source: String, files: [String: String]) -> Bool {
        guard let current = currentManifest(source: source), !files.isEmpty else { return false }
        return current.files == files
    }

    /// Installs a downloaded set.
    /// - Parameters:
    ///   - downloaded: folder holding exactly the files the manifest lists.
    ///   - corpusCheck: scans the clean corpus (installed apps) with the staged set and returns
    ///     paths it flags. Anything flagged that the current set didn't flag holds the update.
    ///   - currentlyFlagged: paths the current set already flags, so they don't count as new.
    public func install(manifest: DefinitionManifest, from downloaded: URL,
                        currentlyFlagged: Set<String> = [],
                        corpusCheck: (URL) throws -> Set<String>) throws {
        lock.lock(); defer { lock.unlock() }
        let staging = dir(manifest.source, "staging")
        let isFirstInstall = !fileManager.fileExists(atPath: dir(manifest.source, "current").path)
        try? fileManager.removeItem(at: staging)
        try fileManager.createDirectory(at: staging, withIntermediateDirectories: true)

        // Steps 1 and 2 run on the staged copy only. If either fails, a corpus test that errors or
        // times out included, the staged copy is removed and the current set is left as it was.
        do {
            // Step 1: verify every file against the manifest before anything is used.
            let present = Set(try fileManager.contentsOfDirectory(atPath: downloaded.path))
            for name in present where manifest.files[name] == nil {
                throw DefinitionError.unexpectedFile(name)
            }
            for (name, expected) in manifest.files.sorted(by: { $0.key < $1.key }) {
                guard Self.isSafeFileName(name) else { throw DefinitionError.invalidFileName(name) }
                let source = downloaded.appendingPathComponent(name)
                guard fileManager.fileExists(atPath: source.path) else { throw DefinitionError.missingFile(name) }
                let actual = try Hashing.sha256(fileAt: source)
                guard actual == expected.lowercased() else {
                    throw DefinitionError.hashMismatch(file: name, expected: expected, actual: actual)
                }
                try fileManager.copyItem(at: source, to: staging.appendingPathComponent(name))
            }
            try JSONEncoder.openScout.encode(manifest)
                .write(to: staging.appendingPathComponent("manifest.json"), options: .atomic)

            // Step 2: a new set that flags something the current one didn't is held for a person.
            let newlyFlagged = try corpusCheck(staging).subtracting(currentlyFlagged)
            guard newlyFlagged.isEmpty else {
                throw DefinitionError.corpusCheckFailed(newlyFlagged: newlyFlagged.sorted())
            }
        } catch DefinitionError.corpusCheckFailed(let flagged) where isFirstInstall {
            // With no set in use, the Mac has no ClamAV engine until a person decides. Keep this
            // verified, fully tested set so they can install it after seeing what it flagged.
            hold(staging: staging, record: HeldDefinitions(manifest: manifest, flagged: flagged))
            throw DefinitionError.corpusCheckFailed(newlyFlagged: flagged)
        } catch {
            try? fileManager.removeItem(at: staging)
            throw error
        }

        // Steps 3 and 4: swap by rename and keep the old set.
        let current = dir(manifest.source, "current")
        let previous = dir(manifest.source, "previous")
        try? fileManager.removeItem(at: previous)
        if fileManager.fileExists(atPath: current.path) {
            try fileManager.moveItem(at: current, to: previous)
        }
        do {
            try fileManager.moveItem(at: staging, to: current)
        } catch {
            // Never leave the source without a working set.
            if fileManager.fileExists(atPath: previous.path) {
                try? fileManager.moveItem(at: previous, to: current)
            }
            throw error
        }
        // A set that passed its test supersedes one waiting for a person.
        discardHeldLocked(source: manifest.source)
    }

    /// The first set waiting for a person, if there is one.
    public func heldInstall(source: String) -> HeldDefinitions? {
        lock.lock(); defer { lock.unlock() }
        return heldLocked(source: source)
    }

    /// True when exactly these files are already held, so a retry needn't test them again.
    public func isHeld(source: String, files: [String: String]) -> Bool {
        guard !files.isEmpty, let held = heldInstall(source: source) else { return false }
        return held.manifest.files == files
    }

    /// Puts the held first set in use. Call only after the person has seen what it flagged and
    /// confirmed, passing the version they saw. If a newer set has been held since, nothing is
    /// installed and the newer set waits for its own review. Every file is checked against its fingerprint again first, and a set that
    /// fails that check is discarded, never used. Only a first install can be released: once a
    /// set is in use, an update that flags apps is discarded as before.
    @discardableResult
    public func releaseHeld(source: String, version: String) throws -> HeldDefinitions {
        lock.lock(); defer { lock.unlock() }
        guard let held = heldLocked(source: source) else { throw DefinitionError.nothingHeld }
        guard held.manifest.version == version else { throw DefinitionError.heldSetChanged }
        let current = dir(source, "current")
        guard !fileManager.fileExists(atPath: current.path) else {
            discardHeldLocked(source: source)
            throw DefinitionError.alreadyHaveDefinitions
        }
        let heldDir = dir(source, "held")
        do {
            let present = Set(try fileManager.contentsOfDirectory(atPath: heldDir.path))
            for name in present where name != "manifest.json" && held.manifest.files[name] == nil {
                throw DefinitionError.unexpectedFile(name)
            }
            for (name, expected) in held.manifest.files.sorted(by: { $0.key < $1.key }) {
                guard Self.isSafeFileName(name) else { throw DefinitionError.invalidFileName(name) }
                let file = heldDir.appendingPathComponent(name)
                guard fileManager.fileExists(atPath: file.path) else { throw DefinitionError.missingFile(name) }
                let actual = try Hashing.sha256(fileAt: file)
                guard actual == expected.lowercased() else {
                    throw DefinitionError.hashMismatch(file: name, expected: expected, actual: actual)
                }
            }
            try JSONEncoder.openScout.encode(held.manifest)
                .write(to: heldDir.appendingPathComponent("manifest.json"), options: .atomic)
            try fileManager.moveItem(at: heldDir, to: current)
        } catch {
            discardHeldLocked(source: source)
            throw error
        }
        try? fileManager.removeItem(at: heldRecord(source))
        return held
    }

    /// Throws away a held set without using it.
    public func discardHeld(source: String) {
        lock.lock(); defer { lock.unlock() }
        discardHeldLocked(source: source)
    }

    private func hold(staging: URL, record: HeldDefinitions) {
        let source = record.manifest.source
        discardHeldLocked(source: source)
        do {
            try fileManager.moveItem(at: staging, to: dir(source, "held"))
            try JSONEncoder.openScout.encode(record).write(to: heldRecord(source), options: .atomic)
        } catch {
            try? fileManager.removeItem(at: staging)
            discardHeldLocked(source: source)
        }
    }

    private func heldLocked(source: String) -> HeldDefinitions? {
        guard fileManager.fileExists(atPath: dir(source, "held").path),
              let data = try? Data(contentsOf: heldRecord(source)) else { return nil }
        return try? JSONDecoder.openScout.decode(HeldDefinitions.self, from: data)
    }

    private func discardHeldLocked(source: String) {
        try? fileManager.removeItem(at: dir(source, "held"))
        try? fileManager.removeItem(at: heldRecord(source))
    }

    /// After a crash between the two renames of a swap, `current` can be missing while
    /// `previous` holds the last good set. Call at startup. Returns true if it restored one.
    @discardableResult
    public func recoverIfNeeded(source: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let current = dir(source, "current")
        let previous = dir(source, "previous")
        guard !fileManager.fileExists(atPath: current.path), fileManager.fileExists(atPath: previous.path) else {
            return false
        }
        return (try? fileManager.moveItem(at: previous, to: current)) != nil
    }

    /// One-click rollback to the previous set.
    public func rollback(source: String) throws {
        lock.lock(); defer { lock.unlock() }
        let current = dir(source, "current")
        let previous = dir(source, "previous")
        guard fileManager.fileExists(atPath: previous.path) else { throw DefinitionError.nothingToRollBack }
        let parked = dir(source, "rolled-back")
        try? fileManager.removeItem(at: parked)
        if fileManager.fileExists(atPath: current.path) {
            try fileManager.moveItem(at: current, to: parked)
        }
        try fileManager.moveItem(at: previous, to: current)
    }

    static func isSafeFileName(_ name: String) -> Bool {
        !name.isEmpty && name != "." && name != ".." && name != "manifest.json"
            && !name.contains("/") && !name.contains("\\") && !name.hasPrefix(".")
    }

    private func dir(_ source: String, _ slot: String) -> URL {
        sourceRoot(source).appendingPathComponent(slot, isDirectory: true)
    }

    private func heldRecord(_ source: String) -> URL {
        sourceRoot(source).appendingPathComponent("held.json", isDirectory: false)
    }

    private func sourceRoot(_ source: String) -> URL {
        let safe = source.filter { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" }
        return root.appendingPathComponent(safe, isDirectory: true)
    }
}

/// When to check each source for updates.
public struct UpdatePolicy: Sendable {
    /// ClamAV's CDN blocks clients that check more than once an hour for 24 hours.
    public static let clamAVMinimumInterval: TimeInterval = 60 * 60
    public static let clamAVCheckInterval: TimeInterval = 4 * 60 * 60
    public static let yaraCheckInterval: TimeInterval = 24 * 60 * 60
    /// Older than this and the menu bar mark changes.
    public static let staleAfter: TimeInterval = 3 * 24 * 60 * 60

    /// With no definitions installed yet, retry as often as ClamAV allows (hourly) rather than
    /// waiting the usual four hours, so a failed first download doesn't leave the Mac unprotected.
    public static func shouldCheckClamAV(lastCheck: Date?, now: Date, haveDefinitions: Bool = true) -> Bool {
        guard let lastCheck else { return true }
        let elapsed = now.timeIntervalSince(lastCheck)
        guard elapsed >= clamAVMinimumInterval else { return false }
        return !haveDefinitions || elapsed >= clamAVCheckInterval
    }

    public static func shouldCheckYARA(lastCheck: Date?, now: Date) -> Bool {
        guard let lastCheck else { return true }
        return now.timeIntervalSince(lastCheck) >= yaraCheckInterval
    }

    public static func isStale(lastUpdate: Date?, now: Date) -> Bool {
        guard let lastUpdate else { return true }
        return now.timeIntervalSince(lastUpdate) > staleAfter
    }
}
