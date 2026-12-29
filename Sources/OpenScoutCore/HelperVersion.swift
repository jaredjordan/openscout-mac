import Foundation

/// After an update, the helper from the old version can still be running. The window and the
/// helper only understand each other when both come from the same build.
public enum HelperRestart: Equatable, Sendable {
    case idle
    case restarting(since: Date, scanWasRunning: Bool)
    case finished
    case failed

    /// Longest to wait for the new helper to answer before telling the owner it didn't work.
    public static let patience: TimeInterval = 30

    public enum Step: Equatable, Sendable { case nothing, restart, tellRestarted(scanWasRunning: Bool), tellStuck }

    /// A helper too old to say its build doesn't match. A window that can't read its own build
    /// can't judge, so it leaves the helper alone.
    public static func matches(window: String?, helper: String?) -> Bool {
        guard let window else { return true }
        return window == helper
    }

    /// Decides what to do each time the window hears from the helper, or doesn't
    /// (`helperAnswered` false). Restarts at most once, so two copies of OpenScout can't keep
    /// replacing each other's helper.
    public mutating func next(window: String?, helper: String?, helperAnswered: Bool, scanRunning: Bool, now: Date) -> Step {
        let same = helperAnswered && Self.matches(window: window, helper: helper)
        switch self {
        case .idle:
            guard helperAnswered, !same else { return .nothing }
            self = .restarting(since: now, scanWasRunning: scanRunning)
            return .restart
        case .restarting(let since, let scanWasRunning):
            if same { self = .finished; return .tellRestarted(scanWasRunning: scanWasRunning) }
            guard now.timeIntervalSince(since) > Self.patience else { return .nothing }
            self = .failed
            return .tellStuck
        case .finished:
            return .nothing
        case .failed:
            // It came right after all, for example once the owner allowed it in Login Items.
            if same { self = .finished; return .tellRestarted(scanWasRunning: false) }
            return .nothing
        }
    }
}

public extension OwnerMessages {
    static func helperRestarted(scanWasRunning: Bool) -> String {
        "OpenScout was updated, so it restarted its background helper. The helper from the new version is running now."
            + (scanWasRunning ? " A scan was running and had to stop. If it was a scheduled scan, it starts again by itself. If you started it, press Scan Now." : "")
    }

    static let helperStuck =
        "OpenScout was updated, but the background helper from the new version isn't running. Your Mac may not be fully watched right now. Open System Settings > General > Login Items, turn OpenScout off and on again, then restart your Mac if this message comes back."

    static func waitingForHelper(_ action: String) -> String {
        "\(action) didn't happen, because this window hasn't heard from the matching version of its background helper yet. Wait a minute, then try again."
    }

    static func helperNowRunning(build: String) -> String { "The background helper started. It is from OpenScout build \(build)." }
}
