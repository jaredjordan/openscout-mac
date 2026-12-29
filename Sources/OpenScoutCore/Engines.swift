import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// One rule or signature that matched one file.
public struct EngineMatch: Equatable, Sendable {
    public var engine: Engine
    public var path: String
    public var ruleID: String
    public var detail: String?

    public init(engine: Engine, path: String, ruleID: String, detail: String? = nil) {
        self.engine = engine
        self.path = path
        self.ruleID = ruleID
        self.detail = detail
    }
}

public enum EngineError: Error, Equatable {
    case toolMissing(String)
    case timedOut(String)
    case failed(tool: String, exitCode: Int32, stderr: String)
}

/// What one engine found, plus anything that went wrong. Matches are never thrown away
/// because another file in the same batch failed.
public struct EngineScanResult: Equatable, Sendable {
    public var matches: [EngineMatch]
    /// Problems that mean some files weren't fully scanned. Never reported as clean.
    public var errors: [String]
    /// Files the engine skipped by design (for example over ClamAV's size limit).
    public var skipped: [String]
    /// Why each skipped file was skipped. A file missing here couldn't be read.
    public var skipReasons: [String: GapReason] = [:]
    /// The scan was stopped or paused partway, so these files still need scanning.
    public var interrupted = false

    public init(matches: [EngineMatch] = [], errors: [String] = [], skipped: [String] = []) {
        self.matches = matches
        self.errors = errors
        self.skipped = skipped
    }
}

public protocol ScanEngine: Sendable {
    var engine: Engine { get }
    /// - Parameter recursive: scan inside folders and app bundles passed in `paths`.
    func scan(paths: [String], recursive: Bool) -> EngineScanResult
}

public extension ScanEngine {
    func scan(paths: [String]) -> EngineScanResult { scan(paths: paths, recursive: false) }
}

/// True when `path` is one of the inputs, or inside one of them for a recursive scan.
func isWithin(_ path: String, inputs: Set<String>, recursive: Bool) -> Bool {
    if inputs.contains(path) { return true }
    guard recursive else { return false }
    return inputs.contains { path.hasPrefix($0.hasSuffix("/") ? $0 : $0 + "/") }
}

/// Size in bytes of the item at `path`, or nil when it can't be read. A symbolic link reports
/// its own size, never its target's. Foundation hands the number back as an NSNumber on macOS
/// and can hand back a plain integer on Linux.
func fileByteCount(atPath path: String, fileManager: FileManager = .default) -> Int64? {
    guard let size = (try? fileManager.attributesOfItem(atPath: path))?[.size] else { return nil }
    if let number = size as? NSNumber { return number.int64Value }
    if let number = size as? UInt64 { return Int64(clamping: number) }
    if let number = size as? Int64 { return number }
    if let number = size as? UInt { return Int64(clamping: number) }
    if let number = size as? Int { return Int64(number) }
    return nil
}

/// True only when nothing is at `path`. A file OpenScout isn't allowed to see isn't missing.
public func isMissing(atPath path: String) -> Bool {
    var info = stat()
    guard lstat(path, &info) != 0 else { return false }
    return errno == ENOENT || errno == ENOTDIR
}

/// True when the system refuses to let OpenScout read a file that's there: its permissions forbid
/// it, or macOS protects it. A missing file, or any other failure, is left for the engine to report.
func isReadBlocked(atPath path: String) -> Bool {
    let descriptor = open(path, O_RDONLY | O_NONBLOCK)
    guard descriptor < 0 else { close(descriptor); return false }
    return errno == EACCES || errno == EPERM
}

/// ClamAV, run as a separate process. The project is Apache 2.0 and ClamAV is GPLv2,
/// so OpenScout never links libclamav. See docs/decisions/0001-license-and-clamav.md.
public struct ClamAVEngine: ScanEngine {
    public let engine = Engine.clamAV
    public var clamscanPath: String
    public var databaseDirectory: String
    public var runner: CommandRunner
    public var timeout: TimeInterval

    /// Prefix of ClamAV's own "file too big to scan fully" alerts.
    static let limitsPrefix = "Heuristics.Limits.Exceeded"

    /// ClamAV's per-file size limit in MiB, passed as --max-filesize.
    public static let maxFileSizeMiB = 512
    /// Files larger than this are listed as skipped and never handed to clamscan. ClamAV 1.5
    /// exits 2 for a file over its size limit and, with --infected, prints nothing that explains
    /// the exit, so one large file read as an engine failure for its whole batch.
    public var sizeLimitBytes = Int64(ClamAVEngine.maxFileSizeMiB) * 1024 * 1024

    public init(clamscanPath: String, databaseDirectory: String,
                runner: CommandRunner = ProcessCommandRunner(), timeout: TimeInterval = 600) {
        self.clamscanPath = clamscanPath
        self.databaseDirectory = databaseDirectory
        self.runner = runner
        self.timeout = timeout
    }

    public static func arguments(databaseDirectory: String, recursive: Bool, paths: [String]) -> [String] {
        // Raised size limits plus --alert-exceeds-max, so a file padded past the limit is
        // reported as not fully scanned instead of passing silently. "--" ends options so a
        // file named like a flag can't change behavior.
        options(databaseDirectory: databaseDirectory) + (recursive ? ["--recursive"] : []) + ["--"] + paths
    }

    private static func options(databaseDirectory: String) -> [String] {
        ["--no-summary", "--infected", "--max-filesize=\(maxFileSizeMiB)M", "--max-scansize=1024M",
         "--alert-exceeds-max=yes", "--database=\(databaseDirectory)"]
    }

    public func scan(paths: [String], recursive: Bool) -> EngineScanResult {
        // OpenScout walks folders itself and hands clamscan only files, so every file gets the
        // checks below. clamscan walking a folder would read crafted names inside it unchecked.
        let files = recursive ? Self.expandFolders(paths) : paths
        guard !files.isEmpty else { return EngineScanResult() }
        // Files over the size limit are set aside before clamscan runs (see sizeLimitBytes).
        let oversized = files.filter { (fileByteCount(atPath: $0) ?? 0) > sizeLimitBytes }
        let oversizedSet = Set(oversized)
        // clamscan --infected prints nothing for a file its permissions forbid, so blocked files are
        // found here. Otherwise one could pass as clean, or fail its whole batch.
        let blocked = files.filter { !oversizedSet.contains($0) && isReadBlocked(atPath: $0) }
        let setAside = oversizedSet.union(blocked)
        let candidates = files.filter { !setAside.contains($0) }
        // An archive holding an entry over the limit is scanned, but only partly, so it's also
        // listed as not fully scanned unless something was found in it.
        let partial = candidates.filter { ArchiveInspector.hasEntry(atPath: $0, largerThan: sizeLimitBytes) }
        // A path with a newline can forge output lines for its neighbors, so each one is
        // scanned alone and any detection is attributed to it directly.
        let alone = candidates.filter { Self.canForgeOutputLines($0) || $0.utf8.count > Self.maxListedPathBytes }
        let aloneSet = Set(alone)
        let normal = candidates.filter { !aloneSet.contains($0) }
        var out = EngineScanResult()
        for start in stride(from: 0, to: normal.count, by: Self.batchSize) where !out.interrupted {
            let batch = scanBatch(Array(normal[start..<min(start + Self.batchSize, normal.count)]), recursive: false)
            out.matches += batch.matches
            out.errors += batch.errors
            out.skipped += batch.skipped
            out.skipReasons.merge(batch.skipReasons) { first, _ in first }
            out.interrupted = batch.interrupted
        }
        out.skipped += oversized + blocked
        for path in oversized { out.skipReasons[path] = .tooLarge }
        for path in blocked { out.skipReasons[path] = .notAllowed }
        for path in alone where !out.interrupted {
            let single = scanSingleUnsafe(path)
            out.interrupted = single.interrupted
            out.matches += single.matches
            out.errors += single.errors
            out.skipped += single.skipped
            out.skipReasons.merge(single.skipReasons) { first, _ in first }
        }
        for path in partial where !out.skipped.contains(path) && !out.matches.contains(where: { $0.path == path }) {
            out.skipped.append(path)
            out.skipReasons[path] = .tooLarge
        }
        return out
    }

    /// Most files per clamscan run. Each run loads the whole ClamAV database first, which takes
    /// 25 seconds or more in the background, so runs hold many files.
    static let batchSize = ScanBatches.maxFiles
    /// Most paths passed as arguments, well under the system's limit on command-line length.
    /// Longer batches go to clamscan as a file that lists them.
    static let maxArgumentPaths = 200
    /// clamscan reads its list into fixed-size lines, so a path near the system limit is passed
    /// as an argument, on its own.
    static let maxListedPathBytes = 1000

    /// Replaces each folder with the regular files under it. Symbolic links aren't followed.
    static func expandFolders(_ paths: [String]) -> [String] {
        var out: [String] = []
        for path in paths {
            var isDir: ObjCBool = false
            guard FileManager.default.fileExists(atPath: path, isDirectory: &isDir) else { out.append(path); continue }
            guard isDir.boolValue else { out.append(path); continue }
            // Paths are built from the folder as given, so results name files the way the
            // caller does (on macOS a URL walk would turn /var into /private/var).
            guard let walker = FileManager.default.enumerator(atPath: path) else { continue }
            let base = path.hasSuffix("/") ? String(path.dropLast()) : path
            for case let relative as String in walker {
                let full = base + "/" + relative
                let type = (try? FileManager.default.attributesOfItem(atPath: full))?[.type] as? FileAttributeType
                if type == .typeRegular { out.append(full) }
            }
        }
        return out.sorted()
    }

    /// True for a path that could split one clamscan output line into several. The parser splits
    /// on every line-break character Swift knows (\n, \r, VT, FF, NEL, U+2028, U+2029), so any of
    /// those, or any other control character, sends the file to be scanned alone.
    static func canForgeOutputLines(_ path: String) -> Bool {
        path.contains(where: \.isNewline) || path.unicodeScalars.contains { $0.properties.generalCategory == .control }
    }

    private func scanBatch(_ paths: [String], recursive: Bool) -> EngineScanResult {
        var args = Self.arguments(databaseDirectory: databaseDirectory, recursive: recursive, paths: paths)
        var listDirectory: URL?
        defer { if let listDirectory { try? FileManager.default.removeItem(at: listDirectory) } }
        if paths.count > Self.maxArgumentPaths {
            // Paths with line breaks never get here (see canForgeOutputLines), so one line is one file.
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("openscout-list-\(UUID().uuidString)", isDirectory: true)
            let list = directory.appendingPathComponent("files.txt")
            do {
                try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
                listDirectory = directory
                try Data((paths.joined(separator: "\n") + "\n").utf8).write(to: list)
            } catch {
                return EngineScanResult(errors: ["couldn't write the list of files to scan"])
            }
            args = Self.options(databaseDirectory: databaseDirectory) + ["--file-list=\(list.path)"]
        }
        let result = runner.run(clamscanPath, args, timeout: timeout)
        if result.interrupted { return Self.partial(result, inputs: Set(paths)) }
        if result.timedOut { return EngineScanResult(errors: ["clamscan timed out"]) }
        if result.exitCode == 127 { return EngineScanResult(errors: ["clamscan isn't installed at \(clamscanPath)"]) }
        // clamscan exits 0 for clean, 1 for found, 2 for errors. Matches are parsed in every
        // case: one unreadable file must not hide detections in the rest of the batch.
        let inputs = Set(paths)
        let parsed = Self.parse(result.stdout).filter { isWithin($0.path, inputs: inputs, recursive: recursive) }
        var out = EngineScanResult()
        for match in parsed {
            if match.ruleID.hasPrefix(Self.limitsPrefix) {
                out.skipped.append(match.path)
                out.skipReasons[match.path] = .hitLimit
            } else {
                out.matches.append(match)
            }
        }
        switch result.exitCode {
        case 0:
            break
        case 1:
            if parsed.isEmpty { out.errors.append("clamscan reported a detection OpenScout couldn't match to a file") }
            // clamscan exits 1 whenever anything is found, a limit alert included, even when other
            // files in the batch couldn't be read or the engine reported an error. Those still count.
            let (unreadable, other) = Self.classifyProblems(result.stdout + "\n" + result.stderr,
                                                            inputs: inputs, recursive: recursive)
            out.skipped += unreadable
            if !other.isEmpty {
                out.errors.append("clamscan reported a problem: \(other.joined(separator: "; ").prefix(300))")
            }
        default:
            // Files that vanished or can't be read are routine in Downloads and home folders.
            // They're listed as skipped. Anything else is a real engine failure.
            // ClamAV 1.5 also exits 2 when a file passes one of its limits (file size, scan size,
            // recursion, file count), and with --infected prints only the alert line. Those files
            // are already listed as skipped above, so an exit 2 explained by them alone isn't an
            // engine failure. Any other problem line still is.
            let limitAlerts = out.skipped
            let (unreadable, other) = Self.classifyProblems(result.stdout + "\n" + result.stderr,
                                                            inputs: inputs, recursive: recursive)
            out.skipped += unreadable
            if !other.isEmpty || (unreadable.isEmpty && limitAlerts.isEmpty) {
                out.errors.append("clamscan exited \(result.exitCode): \(other.joined(separator: "; ").prefix(300))")
            }
        }
        return out
    }

    /// What a run that was ended early had already found. Its files are scanned again later.
    private static func partial(_ result: CommandResult, inputs: Set<String>) -> EngineScanResult {
        var out = EngineScanResult(matches: parse(result.stdout).filter {
            inputs.contains($0.path) && !$0.ruleID.hasPrefix(limitsPrefix)
        })
        out.interrupted = true
        return out
    }

    private func scanSingleUnsafe(_ path: String) -> EngineScanResult {
        let args = Self.arguments(databaseDirectory: databaseDirectory, recursive: false, paths: [path])
        let result = runner.run(clamscanPath, args, timeout: timeout)
        if result.interrupted { return Self.partial(result, inputs: []) }
        if result.timedOut { return EngineScanResult(errors: ["clamscan timed out"]) }
        switch result.exitCode {
        case 0:
            return EngineScanResult()
        case 1:
            // One input, so any detection belongs to it. The signature is on the last FOUND line.
            let signature = Self.lastSignature(result.stdout) ?? "Unknown"
            if signature.hasPrefix(Self.limitsPrefix) { return Self.limited(path) }
            return EngineScanResult(matches: [EngineMatch(engine: .clamAV, path: path, ruleID: signature,
                                                          detail: "ClamAV signature \(signature)")])
        default:
            // Exit 2 with nothing but a limit alert means the file passed a ClamAV limit.
            if result.stderr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               let signature = Self.lastSignature(result.stdout), signature.hasPrefix(Self.limitsPrefix) {
                return Self.limited(path)
            }
            return EngineScanResult(errors: ["clamscan exited \(result.exitCode) on a file scanned on its own"])
        }
    }

    private static func limited(_ path: String) -> EngineScanResult {
        var out = EngineScanResult(skipped: [path])
        out.skipReasons[path] = .hitLimit
        return out
    }

    /// The signature on the last FOUND line of clamscan's output, if there is one.
    static func lastSignature(_ output: String) -> String? {
        let last = output.split(whereSeparator: \.isNewline).last { $0.hasSuffix(" FOUND") }
        return last.flatMap { line -> String? in
            guard let colon = line.range(of: ": ", options: .backwards) else { return nil }
            return String(line[colon.upperBound...].dropLast(" FOUND".count))
        }
    }

    /// Scans the definitions test set with this engine's database and returns the paths it flags.
    /// Any engine error, a timeout included, throws, so a set whose test didn't finish is never
    /// installed. Files ClamAV skips by design (size or other limits, unreadable) don't count.
    ///
    /// A clean probe file is always scanned too, so the set is loaded, and a set that fails to
    /// load fails its test, even when there's nothing else to test.
    public func corpusCheck(paths: [String]) throws -> Set<String> {
        let probeDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("openscout-probe-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: probeDirectory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: probeDirectory) }
        let probe = probeDirectory.appendingPathComponent("probe.txt")
        try Data("OpenScout definitions load check\n".utf8).write(to: probe)
        var check = scan(paths: paths + [probe.path])
        check.matches.removeAll { $0.path == probe.path }
        if !check.errors.isEmpty {
            throw EngineError.failed(tool: "clamscan", exitCode: 2, stderr: check.errors.joined(separator: "; "))
        }
        return Set(check.matches.map(\.path))
    }

    static let unreadableMarkers = ["Access denied", "Permission denied", "No such file or directory",
                                    "Can't open file or directory", "Can't access file", "Operation not permitted"]

    static let openFailurePrefix = "Can't open file "

    /// Splits clamscan's problem lines into per-file read problems (skipped) and everything else.
    public static func classifyProblems(_ output: String, inputs: Set<String>, recursive: Bool) -> (unreadable: [String], other: [String]) {
        var unreadable: [String] = []
        var other: [String] = []
        for raw in output.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasSuffix(" FOUND"), !line.hasSuffix(": OK") else { continue }
            // Warnings, such as the reminder that definitions are a week old, aren't failures.
            if line.hasPrefix("LibClamAV Warning") { continue }
            var body = line
            if body.hasPrefix("WARNING: ") { body.removeFirst("WARNING: ".count) }
            // A file macOS blocks is named inside the message: "Can't open file /path: Operation not permitted".
            // Only the reason after the path counts, so a file's name can't pass for one.
            let named = body.hasPrefix(openFailurePrefix)
            if named { body.removeFirst(openFailurePrefix.count) }
            let reason = named ? body.range(of: ": ", options: .backwards).map { String(body[$0.upperBound...]) } ?? body : line
            if unreadableMarkers.contains(where: { reason.contains($0) }) {
                if let colon = body.range(of: ": ", options: named ? .backwards : []), isWithin(String(body[..<colon.lowerBound]), inputs: inputs, recursive: recursive) {
                    // clamscan names a missing file twice (the error, then a WARNING line).
                    let path = String(body[..<colon.lowerBound])
                    if !unreadable.contains(path) { unreadable.append(path) }
                    continue
                }
            }
            other.append(line)
        }
        return (unreadable, other)
    }

    /// Lines look like: `/path/to/file: Osx.Trojan.Agent-12345 FOUND`.
    /// Only paths that match an input survive, so a crafted file name can't redirect a finding.
    public static func parse(_ output: String) -> [EngineMatch] {
        output.split(whereSeparator: \.isNewline).compactMap { raw in
            let line = String(raw)
            guard line.hasSuffix(" FOUND"), let colon = line.range(of: ": ", options: .backwards) else {
                return nil
            }
            let path = String(line[..<colon.lowerBound])
            let signature = line[colon.upperBound...].dropLast(" FOUND".count)
            guard !path.isEmpty, !signature.isEmpty else { return nil }
            return EngineMatch(engine: .clamAV, path: path, ruleID: String(signature),
                               detail: "ClamAV signature \(signature)")
        }
    }
}

/// YARA, run through the yara command-line tool with compiled macOS rules.
public struct YaraEngine: ScanEngine {
    public let engine = Engine.yara
    public var yaraPath: String
    public var rulesPath: String
    public var runner: CommandRunner
    public var timeout: TimeInterval

    public init(yaraPath: String, rulesPath: String,
                runner: CommandRunner = ProcessCommandRunner(), timeout: TimeInterval = 600) {
        self.yaraPath = yaraPath
        self.rulesPath = rulesPath
        self.runner = runner
        self.timeout = timeout
    }

    public func scan(paths: [String], recursive: Bool) -> EngineScanResult {
        var out = EngineScanResult()
        for path in paths {
            // -s prints matched strings with offsets, which the inspector shows as the match.
            // -C: the rules file is precompiled. -w: no warnings mixed into output.
            var args = ["-C", "-w", "-s"]
            if recursive { args.append("-r") }
            args += ["--", rulesPath, path]
            let result = runner.run(yaraPath, args, timeout: timeout)
            if result.interrupted { out.interrupted = true; break }
            if result.timedOut { out.errors.append("yara timed out on a file"); continue }
            if result.exitCode == 127 { out.errors.append("yara isn't installed at \(yaraPath)"); break }
            guard result.exitCode == 0 else {
                out.errors.append("yara exited \(result.exitCode): \(result.stderr.prefix(300))")
                continue
            }
            let matches = Self.parse(result.stdout, scannedPath: path, recursive: recursive)
            let printable = result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
            if matches.isEmpty && !printable.isEmpty {
                // Output we couldn't attribute, for example a file name with a newline in it.
                out.errors.append("yara output couldn't be matched to a file")
            }
            out.matches += matches
        }
        return out
    }

    /// Output looks like:
    ///
    ///     MacStealer_Generic /Users/me/Downloads/x.dmg
    ///     0x1a2b:$s1: keychain-dump
    public static func parse(_ output: String, scannedPath: String, recursive: Bool = false) -> [EngineMatch] {
        var matches: [EngineMatch] = []
        let inputs: Set<String> = [scannedPath]
        var lastWasMatch = false
        for raw in output.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            if line.hasPrefix("0x") {
                guard lastWasMatch, !matches.isEmpty else { continue }
                let index = matches.count - 1
                let existing = matches[index].detail.map { $0 + "\n" } ?? ""
                matches[index].detail = existing + line
            } else if let space = line.firstIndex(of: " ") {
                let rule = String(line[..<space])
                let path = String(line[line.index(after: space)...])
                guard !rule.isEmpty, isWithin(path, inputs: inputs, recursive: recursive) else {
                    lastWasMatch = false
                    continue
                }
                matches.append(EngineMatch(engine: .yara, path: path, ruleID: rule))
                lastWasMatch = true
            } else {
                lastWasMatch = false
            }
        }
        return matches
    }
}

/// Turns raw engine matches into findings people can read.
public enum FindingBuilder {
    public static func finding(for match: EngineMatch, sha256: String?, definitionsVersion: String?,
                               signature: SignatureInfo? = nil, now: Date = Date()) -> Finding {
        let name = URL(fileURLWithPath: match.path).lastPathComponent
        return Finding(
            title: "Known malware pattern in \(name)",
            summary: "\(name) matches \(match.engine.rawValue) rule \(match.ruleID).",
            recommendation: "Recommended: Quarantine. You can undo this.",
            severity: .high,
            evidence: Evidence(path: match.path, sha256: sha256, engine: match.engine, ruleID: match.ruleID,
                               matchDetail: match.detail, definitionsVersion: definitionsVersion,
                               signer: signature?.authority, teamID: signature?.teamID,
                               notarized: signature?.notarized, signatureStatus: signature?.status),
            foundAt: now)
    }

    /// A file in a watched folder that couldn't be read or fully scanned. Shown for review
    /// rather than passed as clean, since unreadable payloads are a way to hide.
    public static func finding(forUnscannable path: String, now: Date = Date()) -> Finding {
        let name = URL(fileURLWithPath: path).lastPathComponent
        return Finding(
            title: "Couldn't scan \(name)",
            summary: "OpenScout couldn't read all of \(name), so it hasn't been checked.",
            recommendation: "Recommended: Review it. Delete it yourself if you don't recognize it, or quarantine it.",
            severity: .low,
            evidence: Evidence(path: path, engine: .clamAV, ruleID: "OS-SCAN-0001",
                               matchDetail: "Unreadable or over the size limit"),
            foundAt: now)
    }

    public static func finding(forUnreadableStartupItem path: String, sha256: String? = nil,
                               now: Date = Date()) -> Finding {
        let name = URL(fileURLWithPath: path).lastPathComponent
        return Finding(
            title: "Couldn't read startup item \(name)",
            summary: "\(name) is in a folder macOS starts programs from, but OpenScout couldn't read it, so it hasn't been checked.",
            recommendation: "Recommended: Review it. Quarantine it if you don't recognize it.",
            severity: .medium,
            evidence: Evidence(path: path, sha256: sha256, engine: .startupWatcher, ruleID: "OS-STARTUP-0006",
                               matchDetail: "Unreadable or not a valid startup item"),
            foundAt: now)
    }

    /// An item the person allowed that now runs a different program than when they allowed it.
    public static func finding(forChangedProgram item: StartupItem, signature: SignatureInfo?,
                               programIdentity: String?, now: Date = Date()) -> Finding {
        var finding = finding(forNewStartupItem: item, signature: signature, now: now)
        finding.title = "Allowed startup item runs a different program"
        finding.summary = "You allowed \(item.label), but the program it runs has changed since then. "
            + finding.summary
        finding.severity = max(finding.severity, .medium)
        finding.recommendation = "Recommended: Quarantine. You can undo this."
        finding.evidence.ruleID = "OS-STARTUP-0005"
        finding.evidence.programIdentity = programIdentity
        return finding
    }

    public static func finding(forNewStartupItem item: StartupItem, signature: SignatureInfo?,
                               now: Date = Date()) -> Finding {
        let unsigned = signature?.isSigned == false
        let suspicious = item.programInSuspiciousLocation
        let severity: Severity = (unsigned && suspicious) ? .high : (unsigned || suspicious) ? .medium : .low
        let timedOut = signature?.problem == SignatureInfo.timedOutProblem
        let title = timedOut ? "Startup item OpenScout couldn't verify"
            : unsigned ? "Unsigned startup item" : "New startup item"
        var summary = "\(item.label) will run \(item.program ?? "a program") "
        summary += item.runAtLoad || item.keepAlive ? "every time you log in." : "when launchd starts it."
        if timedOut {
            summary += " The signature check didn't finish in time, so OpenScout can't confirm who made it."
        } else if unsigned {
            summary += signature?.problem.map { " It isn't validly signed: \($0)." } ?? " Nobody signed it."
        }
        if suspicious { summary += " It runs from a temporary or hidden folder." }
        let ruleID = unsigned ? "OS-STARTUP-0004" : (suspicious ? "OS-STARTUP-0002" : "OS-STARTUP-0001")
        return Finding(
            title: title,
            summary: summary,
            recommendation: severity >= .medium && !timedOut ? "Recommended: Quarantine. You can undo this."
                                                : "Recommended: Review it. Allow it if you installed it.",
            severity: severity,
            evidence: Evidence(path: item.plistPath, sha256: item.plistSHA256, engine: .startupWatcher,
                               ruleID: ruleID, matchDetail: item.program.map { "Runs \($0)" },
                               signer: signature?.authority, teamID: signature?.teamID,
                               notarized: signature?.notarized, signatureStatus: signature?.status),
            foundAt: now)
    }
}
