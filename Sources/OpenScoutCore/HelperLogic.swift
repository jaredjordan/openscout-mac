import Foundation

// Decisions the background helper makes, kept in the core so they can be tested.
// The helper only wires them to its queues, files and notifications.

public enum ScanCompletion {
    /// Whether a finished quick or full scan clears an earlier Downloads scan failure.
    public static func clearsDownloadProblems(cancelled: Bool, scanProblems: [String],
                                              scanStarted: Date, lastDownloadFailure: Date?) -> Bool {
        false
    }
}

public enum DefinitionMessages {
    /// What the status and the log say when an update is discarded because it flagged apps
    /// that the definitions in use don't flag.
    public static func discardedUpdate(flaggedCount: Int) -> (status: String, log: String) {
        ("Update held for review",
         "Held a ClamAV update: it flagged \(flaggedCount) installed apps it didn't flag before")
    }
}

/// A value that one thread writes and others read.
public final class SharedValue<Value>: @unchecked Sendable {
    private var value: Value

    public init(_ value: Value) { self.value = value }

    public func get() -> Value { value }
    public func set(_ newValue: Value) { value = newValue }
}

/// Runs scans. `start` is called from the helper's timer queue.
public final class ScanRunner: @unchecked Sendable {
    public init() {}

    public func start(_ job: @escaping @Sendable () -> Void) {
        job()
    }
}

/// Adds a finding to the open list unless an equivalent one is already there.
public enum FindingLog {
    public static func merge(_ finding: Finding, into findings: [Finding]) -> (findings: [Finding], isNew: Bool) {
        let duplicate = findings.contains {
            $0.evidence.path == finding.evidence.path && $0.evidence.ruleID == finding.evidence.ruleID
        }
        return duplicate ? (findings, false) : (findings + [finding], true)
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
        var findings: [Finding] = []
        for item in diff.added + diff.changed {
            if allowStore.isAllowed(path: item.plistPath, sha256: item.plistSHA256) { continue }
            let info = item.program.map(signature)
            findings.append(FindingBuilder.finding(forNewStartupItem: item, signature: info, now: now))
        }
        return Result(findings: findings, logLines: scan.unreadable.map { "Couldn't read startup item \($0)" })
    }
}

/// What Allow remembers about the program a startup item runs.
public enum StartupApproval {
    public static func programIdentity(item: StartupItem, signature: SignatureInfo?) -> String? {
        nil
    }
}
