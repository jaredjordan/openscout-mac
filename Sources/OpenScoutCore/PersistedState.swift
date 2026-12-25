import Foundation

/// Everything the helper persists between launches.
public struct PersistedState: Codable {
    public var findings: [Finding] = []
    public var startupBaseline: [StartupItem] = []
    public var lastQuickScan: Date?
    public var lastFullScan: Date?
    public var lastClamAVCheck: Date?
    public var lastDefinitionsUpdate: Date?
    public var settings = ScanSettings()
    public var activity: [ActivityEntry] = []
    /// Engine problems from the most recent scheduled or manual scan. Cleared only when a
    /// scan completes with every engine working. Any problem means "Not fully protected".
    public var lastScanProblems: [String] = []
    /// Engine problems from the most recent Downloads check, kept separately so a clean
    /// download can't hide a failed scan.
    public var downloadProblems: [String] = []
    /// Changes atomically with download failures; recovery compares this inside StateStore.update.
    public var downloadFailureGeneration: UUID?
    /// Result of the last `clamscan --version` self-test.
    public var engineSelfTestPassed: Bool = false
    public var lastScanCoverage: ScanCoverage?

    public init() {}

    private enum CodingKeys: String, CodingKey {
        case findings, startupBaseline, lastQuickScan, lastFullScan, lastClamAVCheck, lastDefinitionsUpdate
        case settings, activity, lastScanProblems, downloadProblems, downloadFailureGeneration, engineSelfTestPassed, lastScanCoverage
    }

    /// Additive schema upgrades preserve existing findings rather than resetting the whole file.
    public init(from decoder: Decoder) throws {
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

public struct ActivityEntry: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var date: Date
    public var text: String

    public init(id: UUID = UUID(), date: Date = Date(), text: String) {
        self.id = id
        self.date = date
        self.text = text
    }
}
