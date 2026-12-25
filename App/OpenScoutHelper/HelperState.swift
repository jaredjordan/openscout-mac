import Foundation
import OpenScoutCore
import OpenScoutMac

/// Everything the helper persists between launches.
struct PersistedState: Codable {
    var findings: [Finding] = []
    var startupBaseline: [StartupItem] = []
    var lastQuickScan: Date?
    var lastFullScan: Date?
    var lastClamAVCheck: Date?
    var lastDefinitionsUpdate: Date?
    var settings = ScanSettings()
    var activity: [ActivityEntry] = []
    /// Engine problems from the most recent scheduled or manual scan. Cleared only when a
    /// scan completes with every engine working. Any problem means "Not fully protected".
    var lastScanProblems: [String] = []
    /// Engine problems from the most recent Downloads check, kept separately so a clean
    /// download can't hide a failed scan.
    var downloadProblems: [String] = []
    /// Changes atomically with download failures; recovery compares this inside StateStore.update.
    var downloadFailureGeneration: UUID?
    /// Result of the last `clamscan --version` self-test.
    var engineSelfTestPassed: Bool = false
    var lastScanCoverage: ScanCoverage?

    init() {}

    private enum CodingKeys: String, CodingKey {
        case findings, startupBaseline, lastQuickScan, lastFullScan, lastClamAVCheck, lastDefinitionsUpdate
        case settings, activity, lastScanProblems, downloadProblems, downloadFailureGeneration, engineSelfTestPassed, lastScanCoverage
    }

    /// Additive schema upgrades preserve existing findings rather than resetting the whole file.
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        findings = try values.decodeIfPresent([Finding].self, forKey: .findings) ?? []
        startupBaseline = try values.decodeIfPresent([StartupItem].self, forKey: .startupBaseline) ?? []
        lastQuickScan = try values.decodeIfPresent(Date.self, forKey: .lastQuickScan)
        lastFullScan = try values.decodeIfPresent(Date.self, forKey: .lastFullScan)
        lastClamAVCheck = try values.decodeIfPresent(Date.self, forKey: .lastClamAVCheck)
        lastDefinitionsUpdate = try values.decodeIfPresent(Date.self, forKey: .lastDefinitionsUpdate)
        settings = try values.decodeIfPresent(ScanSettings.self, forKey: .settings) ?? ScanSettings()
        activity = try values.decodeIfPresent([ActivityEntry].self, forKey: .activity) ?? []
        lastScanProblems = try values.decodeIfPresent([String].self, forKey: .lastScanProblems) ?? []
        downloadProblems = try values.decodeIfPresent([String].self, forKey: .downloadProblems) ?? []
        downloadFailureGeneration = try values.decodeIfPresent(UUID.self, forKey: .downloadFailureGeneration)
        engineSelfTestPassed = try values.decodeIfPresent(Bool.self, forKey: .engineSelfTestPassed) ?? false
        lastScanCoverage = try values.decodeIfPresent(ScanCoverage.self, forKey: .lastScanCoverage)
    }
}

/// Where OpenScout keeps its data. Owner-only.
enum Paths {
    static let fileManager = FileManager.default

    static var support: URL {
        let base = fileManager.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("OpenScout", isDirectory: true)
    }

    static var state: URL { support.appendingPathComponent("state.json") }
    static var allowList: URL { support.appendingPathComponent("allow.json") }
    static var quarantine: URL { support.appendingPathComponent("Quarantine", isDirectory: true) }
    static var definitions: URL { support.appendingPathComponent("Definitions", isDirectory: true) }
    static var home: URL { fileManager.homeDirectoryForCurrentUser }
    static var downloads: URL { home.appendingPathComponent("Downloads", isDirectory: true) }

    /// Version 1 uses ClamAV and YARA installed with Homebrew. Bundling them is tracked separately.
    static func tool(_ name: String) -> String? {
        ["/opt/homebrew/bin", "/usr/local/bin"].map { "\($0)/\(name)" }
            .first { fileManager.isExecutableFile(atPath: $0) }
    }

    static func ensure() throws {
        try fileManager.createDirectory(at: support, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
        try fileManager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: support.path)
    }
}

/// Serializes all state changes on one queue. Saved after every change.
final class StateStore: @unchecked Sendable {
    private let queue = DispatchQueue(label: "openscout.state")
    private var state: PersistedState
    private var writeProblem: String?
    private var loadProblem: String?

    init() {
        do {
            let data = try Data(contentsOf: Paths.state)
            state = try Self.decoder.decode(PersistedState.self, from: data)
        } catch {
            state = PersistedState()
            let problem = error as NSError
            if !(problem.domain == NSCocoaErrorDomain && problem.code == NSFileReadNoSuchFileError) {
                loadProblem = "Saved state could not be read. It has not been overwritten; restore a valid backup before continuing."
            }
        }
    }

    var persistenceProblem: String? { queue.sync { loadProblem ?? writeProblem } }

    func read<T>(_ body: (PersistedState) -> T) -> T { queue.sync { body(state) } }

    func update(_ body: (inout PersistedState) -> Void) {
        queue.sync {
            body(&state)
            state.activity = Array(state.activity.suffix(200))
            // Preserve malformed/unreadable original bytes for explicit recovery.
            guard loadProblem == nil else { return }
            do {
                let data = try Self.encoder.encode(state)
                try data.write(to: Paths.state, options: .atomic)
                writeProblem = nil
            } catch {
                writeProblem = "OpenScout could not save its state. Recent changes may be lost after a restart."
            }
        }
    }

    func log(_ text: String) {
        update { $0.activity.append(ActivityEntry(text: text)) }
    }

    static var encoder: JSONEncoder {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        return e
    }

    static var decoder: JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}
