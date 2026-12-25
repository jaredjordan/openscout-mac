import Foundation

// Decisions the background helper makes, kept in the core so they can be tested.
// The helper only wires them to its queues, files and notifications.

public enum ScanCompletion {
    /// Call while holding the same state boundary used to publish download failures.
    /// Comparing and clearing in separate critical sections would lose a newer failure.
    public static func clearsDownloadProblems(coverageComplete: Bool, scanProblems: [String],
                                              observedGeneration: UUID?, currentGeneration: UUID?) -> Bool {
        coverageComplete && scanProblems.isEmpty && observedGeneration == currentGeneration
    }

    /// Whether a finished quick or full scan clears an earlier Downloads scan failure. Only a scan
    /// that ran to the end with every engine working says anything, and only about a failure from
    /// before it started: a failure during the scan may be about a file the scan never reached.
    public static func clearsDownloadProblems(cancelled: Bool, scanProblems: [String],
                                              scanStarted: Date, lastDownloadFailure: Date?) -> Bool {
        guard !cancelled, scanProblems.isEmpty else { return false }
        guard let failure = lastDownloadFailure else { return true }
        return failure < scanStarted
    }
}

public enum DefinitionMessages {
    /// What the status and the log say when an update is discarded because it flagged apps
    /// that the definitions in use don't flag. Nothing is kept, so nothing is offered for review.
    public static func discardedUpdate(flaggedCount: Int) -> (status: String, log: String) {
        ("ClamAV update not installed. The current definitions stay in use.",
         "Didn't install a ClamAV update: it flagged \(flaggedCount) installed apps the definitions in use don't flag. The current definitions stay in use.")
    }
}

/// A value that one thread writes and others read.
public final class SharedValue<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    public init(_ value: Value) { self.value = value }

    public func get() -> Value { lock.lock(); defer { lock.unlock() }; return value }
    public func set(_ newValue: Value) { lock.lock(); value = newValue; lock.unlock() }
    public func update(_ body: (inout Value) -> Void) {
        lock.lock(); defer { lock.unlock() }; body(&value)
    }
}

/// Runs one scan at a time on its own queue, so a long or paused scan never holds up the
/// helper's timer, definitions updates or replies.
public final class ScanRunner: @unchecked Sendable {
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var busy = false

    public init(label: String = "openscout.scans") {
        queue = DispatchQueue(label: label, qos: .utility)
    }

    /// Starts `job` unless a scan is already running. Returns at once either way.
    @discardableResult
    public func start(_ job: @escaping @Sendable () -> Void) -> Bool {
        lock.lock()
        if busy { lock.unlock(); return false }
        busy = true
        lock.unlock()
        queue.async { [self] in
            job()
            lock.lock(); busy = false; lock.unlock()
        }
        return true
    }
}

/// Adds a finding to the open list. A finding for the same file and rule replaces the open one
/// when what it found changed, and counts as new, since a changed item is news.
public enum FindingLog {
    public static func merge(_ finding: Finding, into findings: [Finding]) -> (findings: [Finding], isNew: Bool) {
        func sameItem(_ other: Finding) -> Bool {
            other.evidence.path == finding.evidence.path && other.evidence.ruleID == finding.evidence.ruleID
        }
        guard let open = findings.first(where: sameItem) else { return (findings + [finding], true) }
        let unchanged = open.evidence.sha256 == finding.evidence.sha256
            && open.evidence.matchDetail == finding.evidence.matchDetail
            && open.evidence.programIdentity == finding.evidence.programIdentity
        if unchanged { return (findings, false) }
        return (findings.filter { !sameItem($0) } + [finding], true)
    }
}

/// Checks the startup items found by a scan against the last scan and what the person allowed.
public enum StartupCheck {
    public struct Result: Equatable, Sendable {
        public var findings: [Finding]
        public var logLines: [String]
    }

    /// - Parameters:
    ///   - signature: checks a program's signature.
    ///   - programIdentity: what Allow remembers about the program an item runs.
    public static func evaluate(scan: StartupScanResult, baseline: [StartupItem], allowStore: AllowStore,
                                signature: (String) -> SignatureInfo,
                                programIdentity: (StartupItem, SignatureInfo?) -> String?,
                                now: Date = Date()) -> Result {
        let diff = StartupDiff.between(old: baseline, new: scan.items)
        let touched = Set((diff.added + diff.changed).map(\.plistPath))
        var findings: [Finding] = []
        for item in diff.added + diff.changed {
            let info = item.program.map(signature)
            let identity = programIdentity(item, info)
            if allowStore.isAllowed(path: item.plistPath, sha256: item.plistSHA256, programIdentity: identity) { continue }
            var finding = FindingBuilder.finding(forNewStartupItem: item, signature: info, now: now)
            finding.evidence.programIdentity = identity
            findings.append(finding)
        }
        // An item whose plist is unchanged can still start running something else: the program
        // it points at can be replaced in place. Allowed items are checked again for that.
        for item in scan.items where !touched.contains(item.plistPath) {
            guard let allowed = allowStore.entry(path: item.plistPath, sha256: item.plistSHA256) else { continue }
            let info = item.program.map(signature)
            let identity = programIdentity(item, info)
            if allowed.programIdentity != nil && allowed.programIdentity == identity { continue }
            // A program that's missing (for example mid-update) can't be running, so there's
            // nothing to flag yet. It's checked again on the next tick.
            if StartupApproval.programIsMissing(identity: identity) { continue }
            if info?.problem == SignatureInfo.timedOutProblem || allowed.programIdentity == nil {
                // A check that didn't finish is shown as one OpenScout couldn't verify, not as a
                // swap. An entry from before OpenScout kept the program is shown once to allow again.
                var finding = FindingBuilder.finding(forNewStartupItem: item, signature: info, now: now)
                finding.evidence.programIdentity = identity
                findings.append(finding)
            } else {
                findings.append(FindingBuilder.finding(forChangedProgram: item, signature: info,
                                                       programIdentity: identity, now: now))
            }
        }
        // A startup file OpenScout can't read can't be checked, which is itself worth a look.
        for path in scan.unreadable {
            let token = StartupApproval.unreadableToken(path: path)
            if allowStore.isAllowed(path: path, sha256: token) { continue }
            findings.append(FindingBuilder.finding(forUnreadableStartupItem: path, sha256: token, now: now))
        }
        return Result(findings: findings, logLines: [])
    }
}

/// What Allow remembers about the program a startup item runs, so a program swapped in behind
/// an allowed item is flagged again. See docs/decisions/0006-allowed-startup-items.md.
public enum StartupApproval {
    /// A validly signed program is known by its developer and signing identifier, which stay the
    /// same across that developer's signed updates. Anything else is known by its exact bytes.
    public static func programIdentity(item: StartupItem, signature: SignatureInfo?) -> String? {
        // launchd runs nothing for an item with no program, so there's nothing to swap.
        guard let program = item.program else { return "no-program" }
        if let info = signature, info.isSigned, let identifier = info.identifier {
            if let team = info.teamID { return "team:\(team):\(identifier)" }
            if let authority = info.authority { return "signer:\(authority):\(identifier)" }
        }
        guard let hash = try? Hashing.sha256(fileAt: URL(fileURLWithPath: program)) else {
            return "unreadable:\(program)"
        }
        return "sha256:\(hash)"
    }

    /// True only when the program isn't there at all. A program that's there but can't be read
    /// is treated as changed, since launchd may still run it.
    static func programIsMissing(identity: String?) -> Bool {
        guard let identity, identity.hasPrefix("unreadable:") else { return false }
        return !FileManager.default.fileExists(atPath: String(identity.dropFirst("unreadable:".count)))
    }

    /// What Allow remembers about a startup file OpenScout can't parse: its bytes when it can
    /// read them, or its size and modified time when it can't read the file at all, so a
    /// different unreadable file at the same path is flagged again.
    public static func unreadableToken(path: String) -> String {
        if let hash = try? Hashing.sha256(fileAt: URL(fileURLWithPath: path)) { return hash }
        let attributes = try? FileManager.default.attributesOfItem(atPath: path)
        let size = (attributes?[.size] as? NSNumber)?.int64Value ?? -1
        let modified = (attributes?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? -1
        return "unreadable:\(size):\(Int64(modified * 1000))"
    }
}

/// What a tap on a finding's notification asks the helper to do.
public enum NotificationCommand: Equatable, Sendable {
    case quarantine(findingID: String)
    case review(findingID: String?)
    case nothing
}

public enum NotificationRouting {
    public static let findingCategory = "OPENSCOUT_FINDING"
    public static let quarantineAction = "QUARANTINE"
    public static let reviewAction = "REVIEW"
    /// UNNotificationDefaultActionIdentifier and UNNotificationDismissActionIdentifier.
    public static let defaultAction = "com.apple.UNNotificationDefaultActionIdentifier"
    public static let dismissAction = "com.apple.UNNotificationDismissActionIdentifier"

    public static func command(actionIdentifier: String, userInfo: [AnyHashable: Any]) -> NotificationCommand {
        let id = (userInfo["findingID"] as? String).flatMap { UUID(uuidString: $0) }?.uuidString
        switch actionIdentifier {
        case quarantineAction:
            return id.map { .quarantine(findingID: $0) } ?? .nothing
        case reviewAction, defaultAction:
            return .review(findingID: id)
        default:
            return .nothing
        }
    }
}
