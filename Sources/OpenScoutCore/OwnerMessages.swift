import Foundation

// What the owner is told, in plain words. Kept in the core so the wording and the rules for
// showing it can be tested. The app only draws them.

/// A part of the menu. Each one is decided on its own, so one problem never hides another.
public enum MenuSection: String, CaseIterable, Sendable {
    case helperNotRunning, fullDiskAccessOff, fullDiskAccessUnknown, heldDefinitions, problems, scan, findings, lastScan
}

public enum MenuSections {
    public static func visible(helperAnswering: Bool, fullDiskAccess: Bool?, definitionsHeld: Bool, problems: Int,
                               scanRunning: Bool, findings: Int, hasLastScan: Bool) -> [MenuSection] {
        guard helperAnswering else { return [.helperNotRunning] }
        var out: [MenuSection] = []
        if scanRunning { out.append(.scan) }
        if findings > 0 { out.append(.findings) }
        if fullDiskAccess == false { out.append(.fullDiskAccessOff) }
        if fullDiskAccess == nil { out.append(.fullDiskAccessUnknown) }
        if definitionsHeld { out.append(.heldDefinitions) }
        if problems > 0 { out.append(.problems) }
        if hasLastScan { out.append(.lastScan) }
        return out
    }
}

public enum OwnerMessages {
    // MARK: Scans

    static func count(_ n: Int, _ one: String, _ many: String) -> String { "\(n) \(n == 1 ? one : many)" }

    /// "41 files and 2 folders", or nil when everything was checked.
    public static func gapCount(_ summary: ScanSummary) -> String? {
        var parts: [String] = []
        if summary.skippedFiles > 0 { parts.append(count(summary.skippedFiles, "file", "files")) }
        if summary.skippedFolders > 0 { parts.append(count(summary.skippedFolders, "folder", "folders")) }
        return parts.isEmpty ? nil : parts.joined(separator: " and ")
    }

    /// One line on how the last scan went. Never says "nothing found" without also saying
    /// what couldn't be checked.
    public static func scanResult(_ summary: ScanSummary) -> String {
        var line = summary.found == 0 ? "nothing found" : "\(summary.found) found"
        if !summary.complete { line = "it didn't finish properly, \(line) so far" }
        if let gaps = gapCount(summary) { line += ", but \(gaps) couldn't be fully checked" }
        return line
    }

    /// The same facts for Recent Activity.
    public static func activityLine(_ summary: ScanSummary) -> String {
        "\(summary.kind == .quick ? "Quick scan" : "Full scan"): \(scanResult(summary))"
    }

    public static let noFoldersOpened =
        "OpenScout couldn't open any of the folders it was meant to scan, so nothing was checked."

    // MARK: Full Disk Access

    public static let fullDiskAccessOff =
        "Full Disk Access is off, so OpenScout can't check Mail, Messages, Safari and some other private folders."
    public static let fullDiskAccessUnknown =
        "OpenScout can't tell whether Full Disk Access is on, so it may be missing some private folders."
    /// macOS ties the permission to the exact build that was allowed.
    public static let fullDiskAccessLooksOn =
        "Does System Settings already show OpenScout as on? Then the permission may belong to an older copy of OpenScout. Select OpenScout in that list, remove it with the minus button, then add it again with the plus button."

    // MARK: Privacy

    public static let filesStay = "OpenScout doesn't send your files, or their names, anywhere on its own."
    public static let updaterSends =
        "To get the newest list of known viruses, it contacts ClamAV's servers about every 4 hours, or every hour until it has a first list. ClamAV's updater tells them its version, what type of Mac this is, and a random ID number that stays the same each time. Like any website, they also see your internet address."
    public static let reportSends =
        "Report False Positive opens a public GitHub page. Pressing it sends GitHub this file's fingerprint, who made it, and the rule that flagged it. It becomes public only if you submit it there."

    // MARK: Quarantine

    public static let quarantineStartupItem =
        "Quarantine moves the small file that tells your Mac to start this program, and OpenScout tries to stop the program. The program itself stays on your Mac."
    public static let quarantineFile =
        "Quarantine moves this file somewhere safe. If it's a program that's already running, it keeps running until you quit it or restart your Mac."
    public static let fileGone =
        "This file is no longer where OpenScout found it. It may have been deleted or moved, or be on a disk that isn't connected. There's nothing here to quarantine."

    /// What happened after a startup item was quarantined.
    public static func startupQuarantined(name: String, program: String?, outcome: StartupStopOutcome) -> String {
        let stays = program.map { "The program itself is still on your Mac, at \($0)." }
            ?? "Any program it starts is still on your Mac."
        return "Moved \(name), so macOS won't start it at your next login. \(stays) \(stopLine(outcome))"
    }

    static func stopLine(_ outcome: StartupStopOutcome) -> String {
        switch outcome {
        case .stopped: return "OpenScout told macOS to stop running it, and macOS did."
        case .notLoaded: return "macOS wasn't running it as a startup item."
        case .stillRunning: return "OpenScout tried to stop it, but it may still be running. Restart your Mac to stop it."
        case .unknown: return "OpenScout couldn't tell whether it's running. Restart your Mac to be sure it's stopped."
        }
    }

    /// A quarantine that failed. Says so if the program was already stopped by then.
    public static func quarantineFailed(name: String, error: Error, outcome: StartupStopOutcome?) -> String {
        var text = "Couldn't quarantine \(name). \(explain(error))"
        if outcome == .stopped { text += " OpenScout did stop the program, but it can start again at your next login." }
        return text
    }

    public static func explain(_ error: Error) -> String {
        switch error {
        case QuarantineError.sourceMissing:
            return "The file isn't there any more, or OpenScout isn't allowed to see it."
        case QuarantineError.notARegularFile:
            return "It's a shortcut or folder, not an ordinary file."
        case QuarantineError.recordMissing:
            return "OpenScout's note about where it came from is missing or damaged."
        case QuarantineError.destinationOccupied(let path):
            return "There's already a file at \(path), and OpenScout never replaces a file."
        case QuarantineError.payloadChanged:
            return "The quarantined file has changed since it was moved, so putting it back may not be safe."
        default:
            return "macOS said: \((error as NSError).localizedDescription)"
        }
    }
}

public enum StartupStopOutcome: String, Codable, Sendable { case stopped, notLoaded, stillRunning, unknown }

/// Stops a startup job before its plist is quarantined, and checks whether that worked.
public enum StartupJob {
    /// Only stops the loaded job when it really comes from this plist. A hostile plist can claim
    /// any label, including OpenScout's own or another security tool's.
    public static func stop(plistPath: String, label: String, uid: UInt32, runner: CommandRunner,
                            wait: () -> Void = { Thread.sleep(forTimeInterval: 0.5) }) -> StartupStopOutcome {
        guard !label.hasPrefix("com.jaredjordan.openscout") else { return .unknown }
        // Jobs in LaunchDaemons belong to the whole Mac, so a lookup as this person can't see them.
        guard !plistPath.hasPrefix("/Library/LaunchDaemons/") else { return .unknown }
        let target = "gui/\(uid)/\(label)"
        func lookup() -> CommandResult { runner.run("/bin/launchctl", ["print", target], timeout: 15) }
        let before = lookup()
        if isNotFound(before) { return .notLoaded }
        guard before.exitCode == 0, before.stdout.split(whereSeparator: \.isNewline).contains(where: {
            $0.trimmingCharacters(in: .whitespaces) == "path = \(plistPath)"
        }) else { return .unknown }
        _ = runner.run("/bin/launchctl", ["bootout", target], timeout: 15)
        for attempt in 0..<4 {
            if attempt > 0 { wait() }
            let after = lookup()
            if isNotFound(after) { return .stopped }
            if after.exitCode != 0 || after.timedOut { return .unknown }
        }
        return .stillRunning
    }

    /// launchctl exits 113 when it has no such job. Any other failure proves nothing.
    static func isNotFound(_ result: CommandResult) -> Bool {
        !result.timedOut && (result.exitCode == 113 || (result.stdout + result.stderr).contains("Could not find service"))
    }
}

/// How a program's signature check went. A signature shows who made a program.
public enum SignatureStatus: String, Codable, Sendable { case valid, unsigned, noMaker, broken, unfinished }

public extension SignatureInfo {
    var status: SignatureStatus {
        if isSigned { return .valid }
        switch problem {
        case SignatureInfo.timedOutProblem: return .unfinished
        case SignatureInfo.invalidProblem: return .broken
        case SignatureInfo.adHocProblem: return .noMaker
        default: return .unsigned
        }
    }
}

public extension Evidence {
    /// Who made it, or that nobody looked. "Nobody" is only said after a check.
    var signerLine: String {
        // Findings saved by older versions have no status. Those with a notarization answer were checked.
        guard let status = signatureStatus else { return notarized == nil ? "Not checked" : signer ?? "Nobody" }
        switch status {
        case .valid: return signer ?? "Signed, but without a name"
        case .unsigned: return "Nobody"
        case .noMaker: return "Nobody. It has a signature, but one that doesn't name a maker"
        case .broken: return signer.map { "Not trusted. It was changed after \($0) signed it" } ?? "Not trusted. It was changed after it was signed"
        case .unfinished: return "Couldn't tell. The check didn't finish in time"
        }
    }

    var teamIDLine: String {
        if let teamID { return teamID }
        if signatureStatus == .unfinished { return "Couldn't tell" }
        return signatureStatus == nil && notarized == nil ? "Not checked" : "None"
    }

    /// nil when the check never ran or didn't finish, so "No" is only said after a check.
    var notarizedLine: String? {
        guard let notarized, signatureStatus != .unfinished else { return nil }
        return notarized ? "Yes" : "No"
    }
}
