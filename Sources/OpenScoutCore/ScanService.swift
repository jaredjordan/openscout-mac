import Foundation

public struct ScanReport: Equatable, Sendable {
    public var scannedFiles: Int
    public var findings: [Finding]
    /// Engines that failed. A failed engine is reported, never treated as "nothing found".
    public var engineErrors: [String]
    /// Files skipped by design, such as files over ClamAV's size limit. Shown, not hidden.
    public var skipped: [String] = []
    /// The same files with the reason for each.
    public var gaps: [ScanGap] = []
    /// The scan was stopped or paused partway. These files haven't all been scanned.
    public var interrupted = false

    public var isClean: Bool { findings.isEmpty && engineErrors.isEmpty && !interrupted }
}

/// Runs every engine over a set of files and turns matches into findings.
public struct ScanService: Sendable {
    public var engines: [ScanEngine]
    public var allowStore: AllowStore?
    public var definitionsVersion: String?
    /// Checks who made a flagged file. Without it, findings say the maker wasn't checked.
    public var signature: (@Sendable (String) -> SignatureInfo)?
    /// Most signature checks in one run, so a bad definitions set that flags thousands of files
    /// can't hold up a scan. Files past it read "Not checked".
    static let maxSignatureChecks = 50

    public init(engines: [ScanEngine], allowStore: AllowStore? = nil, definitionsVersion: String? = nil,
                signature: (@Sendable (String) -> SignatureInfo)? = nil) {
        self.signature = signature
        self.engines = engines
        self.allowStore = allowStore
        self.definitionsVersion = definitionsVersion
    }

    public static let noEnginesError = "No scan engine is available. Install ClamAV and download definitions."

    public func scan(paths: [String], now: Date = Date()) -> ScanReport {
        // With no engine, nothing was scanned. That must never read as clean.
        guard !engines.isEmpty else {
            return ScanReport(scannedFiles: 0, findings: [], engineErrors: [Self.noEnginesError])
        }
        var findings: [Finding] = []
        var errors: [String] = []
        var skipped: [String] = []
        var reasons: [String: GapReason] = [:]
        var hashes: [String: String] = [:]
        var signatures: [String: SignatureInfo] = [:]
        var interrupted = false
        for engine in engines where !interrupted {
            let result = engine.scan(paths: paths)
            errors += result.errors.map { "\(engine.engine.rawValue): \($0)" }
            skipped += result.skipped
            reasons.merge(result.skipReasons) { first, _ in first }
            interrupted = result.interrupted
            for match in result.matches {
                let sha = hashes[match.path] ?? (try? Hashing.sha256(fileAt: URL(fileURLWithPath: match.path)))
                hashes[match.path] = sha
                if let sha, allowStore?.isAllowed(path: match.path, sha256: sha) == true { continue }
                if signatures[match.path] == nil, signatures.count < Self.maxSignatureChecks {
                    signatures[match.path] = signature?(match.path)
                }
                findings.append(FindingBuilder.finding(for: match, sha256: sha, definitionsVersion: definitionsVersion,
                                                       signature: signatures[match.path], now: now))
            }
        }
        let unique = Array(Set(skipped)).sorted()
        return ScanReport(scannedFiles: paths.count, findings: findings, engineErrors: errors, skipped: unique,
                          gaps: unique.map { ScanGap(path: $0, reason: reasons[$0] ?? .unreadable) },
                          interrupted: interrupted)
    }
}

/// Splits a long list of files into engine runs. Each run loads the engine's whole database, so
/// small runs spend nearly all their time loading. Runs are still kept to a few minutes, because
/// stopping or pausing a scan gives up the run in progress.
public enum ScanBatches {
    public static let maxFiles = 4_000
    public static let maxBytes: Int64 = 400 * 1024 * 1024

    /// The next run, starting at `start`. It always holds at least one file, whatever its size.
    public static func next(in files: [String], from start: Int, maxFiles: Int = ScanBatches.maxFiles,
                            maxBytes: Int64 = ScanBatches.maxBytes, size: ((String) -> Int64)? = nil) -> Range<Int> {
        guard start < files.count else { return files.count..<files.count }
        let size = size ?? { fileByteCount(atPath: $0) ?? 0 }
        var end = start
        var total: Int64 = 0
        while end < files.count, end - start < maxFiles {
            total += size(files[end])
            if end > start && total > maxBytes { break }
            end += 1
        }
        return start..<end
    }
}

/// Which files a quick scan covers. Full scans walk the whole disk in the helper.
public enum ScanTargets {
    public static func quickScanRoots(home: URL) -> [URL] {
        [
            URL(fileURLWithPath: "/Applications", isDirectory: true),
            home.appendingPathComponent("Applications", isDirectory: true),
            home.appendingPathComponent("Downloads", isDirectory: true),
        ]
    }

    /// Partial downloads are skipped until the browser finishes writing them.
    /// True when `path` is one of `excluded` or inside one of them. A plain prefix test would
    /// also exclude a sibling such as `Caches2` next to `Caches`.
    public static func isExcluded(_ path: String, by excluded: [String]) -> Bool {
        excluded.contains { root in
            let trimmed = root.hasSuffix("/") ? String(root.dropLast()) : root
            return path == trimmed || path.hasPrefix(trimmed + "/")
        }
    }

    public static func isPartialDownload(_ path: String) -> Bool {
        let partial = [".crdownload", ".download", ".part", ".partial", ".opdownload"]
        return partial.contains { path.lowercased().hasSuffix($0) }
    }
}
