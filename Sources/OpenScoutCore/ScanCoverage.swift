import Foundation

public struct CoverageGap: Codable, Equatable, Sendable {
    public var path: String
    public var reason: String
    public init(path: String, reason: String) { self.path = path; self.reason = reason }
}

/// Durable coverage evidence. Exclusions are explicit policy, not unexpected read failures.
public struct ScanCoverage: Codable, Equatable, Sendable {
    public var startedAt: Date
    public var finishedAt: Date
    public var attemptedFiles: Int
    public var scannedFiles: Int
    public var gaps: [CoverageGap]
    public var excluded: [String]
    public var interrupted: Bool

    public init(startedAt: Date, finishedAt: Date, attemptedFiles: Int, scannedFiles: Int,
                gaps: [CoverageGap], excluded: [String], interrupted: Bool) {
        self.startedAt = startedAt; self.finishedAt = finishedAt
        self.attemptedFiles = attemptedFiles; self.scannedFiles = scannedFiles
        self.gaps = gaps; self.excluded = excluded; self.interrupted = interrupted
    }

    public var complete: Bool { !interrupted && gaps.isEmpty && attemptedFiles == scannedFiles }
}

public struct ScanEnumeration: Equatable, Sendable {
    public var files: [String] = []
    public var gaps: [CoverageGap] = []
    public var excluded: [String] = []
    public var interrupted = false
}

/// Enumeration failures remain evidence even if no files could be discovered.
public enum ScanFileEnumerator {
    /// Foundation can return /private/var for a root requested through /var on macOS.
    /// Policy comparisons use that canonical namespace; evidence retains the requested root.
    private static func canonical(_ url: URL) -> URL {
        url.resolvingSymlinksInPath().standardizedFileURL
    }

    public static func enumerate(roots: [URL], excluded: [String] = [], optionalRoots: Set<String> = [],
                                 shouldStop: () -> Bool = { false }, fileManager: FileManager = .default) -> ScanEnumeration {
        var result = ScanEnumeration()
        let canonicalExclusions = excluded.map { canonical(URL(fileURLWithPath: $0)).path }
        let canonicalOptionalRoots = Set(optionalRoots.map { canonical(URL(fileURLWithPath: $0)).path })
        for root in roots {
            if shouldStop() { result.interrupted = true; break }
            let canonicalRoot = canonical(root)
            func reportedPath(_ url: URL) -> String {
                let path = canonical(url).path
                let base = canonicalRoot.path
                if path == base { return root.path }
                let prefix = base == "/" ? "/" : base + "/"
                guard path.hasPrefix(prefix) else { return url.path }
                let relative = String(path.dropFirst(prefix.count))
                return root.appendingPathComponent(relative).path
            }
            do {
                // Validate the requested entry before traversal: do not turn an explicit
                // symlink root into permission to traverse its target.
                let attributes = try fileManager.attributesOfItem(atPath: root.path)
                guard attributes[.type] as? FileAttributeType == .typeDirectory else {
                    result.gaps.append(CoverageGap(path: root.path, reason: "Scan root is not a directory")); continue
                }
            } catch {
                let problem = error as NSError
                if canonicalOptionalRoots.contains(canonicalRoot.path), problem.domain == NSCocoaErrorDomain,
                   problem.code == NSFileNoSuchFileError || problem.code == NSFileReadNoSuchFileError {
                    result.excluded.append(root.path + " (optional folder absent)")
                } else {
                    result.gaps.append(CoverageGap(path: root.path, reason: "Scan root could not be read"))
                }
                continue
            }
            guard let walker = fileManager.enumerator(at: canonicalRoot, includingPropertiesForKeys: [.isRegularFileKey],
                    options: [], errorHandler: { url, _ in
                        result.gaps.append(CoverageGap(path: reportedPath(url), reason: "Folder could not be enumerated"))
                        return true
                    }) else {
                result.gaps.append(CoverageGap(path: root.path, reason: "Folder enumeration could not start")); continue
            }
            for case let url as URL in walker {
                if shouldStop() { result.interrupted = true; break }
                let path = reportedPath(url)
                if ScanTargets.isExcluded(canonical(url).path, by: canonicalExclusions) {
                    walker.skipDescendants(); result.excluded.append(path); continue
                }
                do {
                    if try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true {
                        result.files.append(path)
                    }
                } catch {
                    result.gaps.append(CoverageGap(path: path, reason: "File properties could not be read"))
                }
            }
            if result.interrupted { break }
        }
        result.files = Array(Set(result.files)).sorted()
        result.excluded = Array(Set(result.excluded)).sorted()
        return result
    }
}
