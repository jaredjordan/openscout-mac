import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Why a file or folder wasn't checked, or was only partly checked.
public enum GapReason: String, Codable, CaseIterable, Sendable {
    case notAllowed, tooLarge, hitLimit, folderNotAllowed, folderProblem, unreadable

    /// Shown to the owner next to the file or folder.
    public var plainWords: String {
        switch self {
        case .notAllowed: return "macOS didn't let OpenScout open this file."
        case .tooLarge: return "This file, or something packed inside it, is larger than the \(ClamAVEngine.maxFileSizeMiB) MB limit, so it was skipped or only partly checked."
        case .hitLimit: return "The virus checker reached one of its limits, so this file was only partly checked."
        case .folderNotAllowed: return "macOS didn't let OpenScout open this folder. Nothing inside it was checked."
        case .folderProblem: return "OpenScout couldn't look through this folder. Some or all of what's inside wasn't checked."
        case .unreadable: return "OpenScout couldn't read this file. It may have been moved or deleted during the scan."
        }
    }

    public var isFolder: Bool { self == .folderNotAllowed || self == .folderProblem }
}

/// One file or folder a scan couldn't check in full.
public struct ScanGap: Codable, Equatable, Hashable, Sendable {
    public var path: String
    public var reason: GapReason

    public init(path: String, reason: GapReason) {
        self.path = path
        self.reason = reason
    }
}

/// What one finished scan did, kept so the owner can see what it didn't check.
public struct ScanSummary: Codable, Equatable, Sendable {
    /// Most gaps kept by name. The two counts always cover every gap.
    public static let maxListedGaps = 500

    public var kind: ScanKind
    public var finishedAt: Date
    public var filesChecked: Int
    public var found: Int
    public var skippedFiles: Int
    public var skippedFolders: Int
    public var gaps: [ScanGap]
    /// False when the virus checker itself had a problem.
    public var complete: Bool

    public init(kind: ScanKind, finishedAt: Date, filesListed: Int, found: Int, gaps: [ScanGap], complete: Bool) {
        let unique = Array(Set(gaps)).sorted { ($0.reason.isFolder ? 0 : 1, $0.path) < ($1.reason.isFolder ? 0 : 1, $1.path) }
        self.kind = kind
        self.finishedAt = finishedAt
        self.found = found
        skippedFolders = Set(unique.filter { $0.reason.isFolder }.map(\.path)).count
        skippedFiles = Set(unique.filter { !$0.reason.isFolder }.map(\.path)).count
        filesChecked = max(0, filesListed - skippedFiles)
        self.gaps = Array(unique.prefix(Self.maxListedGaps))
        self.complete = complete
    }

    public var hasGaps: Bool { skippedFiles + skippedFolders > 0 }
    /// Gaps counted but not kept by name.
    public var unlistedGaps: Int { max(0, skippedFiles + skippedFolders - Set(gaps.map(\.path)).count) }
}

public struct FileWalk: Equatable, Sendable {
    public var files: [String] = []
    public var gaps: [ScanGap] = []
}

/// Lists the files a scan covers, and every folder it couldn't look inside.
public enum FileWalker {
    /// The path with every symbolic link in it followed, or nil when it can't be resolved.
    static func realPath(_ path: String) -> String? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    /// Folders that don't exist are left out, since there's nothing in them to miss. Symbolic
    /// links aren't followed.
    public static func walk(roots: [URL], excluding skip: [String], fileManager: FileManager = .default) -> FileWalk {
        var out = FileWalk()
        // One folder can have two names, such as /var and /private/var. Left-out folders are
        // matched by either, so a scan never looks inside one because of its name.
        let skip = skip + skip.compactMap(realPath)
        for root in roots {
            if isMissing(atPath: root.path) { continue }
            if isReadBlocked(atPath: root.path) {
                out.gaps.append(ScanGap(path: root.path, reason: .folderNotAllowed))
                continue
            }
            var failed: [ScanGap] = []
            guard let walker = fileManager.enumerator(
                at: root, includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey], options: [],
                errorHandler: { url, _ in
                    if !isMissing(atPath: url.path) {
                        failed.append(ScanGap(path: url.path, reason: isReadBlocked(atPath: url.path) ? .folderNotAllowed : .folderProblem))
                    }
                    return true
                }) else {
                out.gaps.append(ScanGap(path: root.path, reason: .folderProblem))
                continue
            }
            for case let url as URL in walker {
                if ScanTargets.isExcluded(url.path, by: skip) { walker.skipDescendants(); continue }
                guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey]) else {
                    if !isMissing(atPath: url.path) { out.gaps.append(ScanGap(path: url.path, reason: .unreadable)) }
                    continue
                }
                if values.isRegularFile == true {
                    out.files.append(url.path)
                } else if values.isDirectory == true, let real = realPath(url.path),
                          ScanTargets.isExcluded(real, by: skip) {
                    walker.skipDescendants()
                } else if values.isDirectory == true, isReadBlocked(atPath: url.path) {
                    out.gaps.append(ScanGap(path: url.path, reason: .folderNotAllowed))
                    walker.skipDescendants()
                }
            }
            let known = Set(out.gaps.map(\.path))
            out.gaps += failed.filter { !known.contains($0.path) }
        }
        return out
    }
}
