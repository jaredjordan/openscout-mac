import Foundation
import OpenScoutCore
import OpenScoutMac
import SwiftUI

/// Something the owner should know about an action they took. Stays until they dismiss it.
struct Notice: Identifiable, Equatable {
    let id = UUID()
    let text: String
    let isProblem: Bool
}

/// The app's view of the helper. Polls status every two seconds while open.
@MainActor
final class AppModel: ObservableObject {
    @Published var status: HelperStatus?
    @Published var quarantine: [QuarantineRecord] = []
    /// Trouble reaching the helper. Cleared as soon as it answers again.
    @Published var lastError: String?
    /// Results of the owner's own actions. Never cleared by a refresh.
    @Published private(set) var notices: [Notice] = []
    @Published var hidePaths = false
    @Published var selectedFindingID: Finding.ID?
    /// Set to open the main window on a section, for example from the menu.
    @Published var requestedSection: SidebarItem?
    private var lastGoodStatus = Date.distantPast

    private var connection: NSXPCConnection?
    private var timer: Timer?
    private var started = false
    private var helperRestart = HelperRestart.idle

    var mark: MarkState { status?.mark ?? .unprotected }

    func start() {
        guard !started else { return }
        started = true
        connect()
        refresh()
        scheduleRegistrationCheck()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    /// If the helper is registered but hasn't answered within ten seconds of launch, launchd is
    /// probably refusing a registration made by an older build. Refresh it once per launch.
    private func scheduleRegistrationCheck() {
        Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(10))
            guard let self, self.status == nil, self.helperRestart == .idle, HelperRegistration.status == .enabled else { return }
            do {
                try await HelperRegistration.refreshRegistration()
                self.connection?.invalidate()
                self.connect()
            } catch {
                self.lastError = "OpenScout's helper isn't running. Open System Settings > General > Login Items and allow OpenScout."
            }
        }
    }

    /// Replaces a helper left over from an older version, and tells the owner how it went.
    private func checkHelperBuild(answered: HelperStatus?) {
        switch helperRestart.next(window: HelperIdentity.build, helper: answered?.helperBuild, helperAnswered: answered != nil,
                                  scanRunning: answered?.scanProgress != nil, now: Date()) {
        case .nothing:
            break
        case .restart:
            Task { @MainActor [weak self] in
                // A failure here shows up as no answer from the new helper, which is told below.
                try? await HelperRegistration.refreshRegistration()
                guard let self else { return }
                self.connection?.invalidate()
                self.connect()
            }
        case .tellRestarted(let scanWasRunning):
            notices.removeAll { $0.text == OwnerMessages.helperStuck }
            addNotice(OwnerMessages.helperRestarted(scanWasRunning: scanWasRunning), isProblem: false)
        case .tellStuck:
            addNotice(OwnerMessages.helperStuck, isProblem: true)
        }
    }

    private func connect() {
        let connection = NSXPCConnection(machServiceName: HelperIdentity.machServiceName, options: [])
        connection.remoteObjectInterface = .openScoutHelper
        connection.invalidationHandler = { [weak self] in
            Task { @MainActor in self?.connection = nil }
        }
        connection.resume()
        self.connection = connection
    }

    private func helper() -> OpenScoutHelperProtocol? {
        if connection == nil { connect() }
        return connection?.remoteObjectProxyWithErrorHandler { [weak self] error in
            Task { @MainActor in
                // Drop the old status: a dead helper must never keep showing All clear.
                self?.status = nil
                self?.lastError = "The background helper isn't responding. \(error.localizedDescription)"
            }
        } as? OpenScoutHelperProtocol
    }

    func refresh() {
        if status != nil && Date().timeIntervalSince(lastGoodStatus) > 10 {
            status = nil
        }
        if status == nil { checkHelperBuild(answered: nil) }
        helper()?.status { [weak self] data, error in
            Task { @MainActor in
                guard let self else { return }
                if let data, let decoded = try? Self.makeDecoder().decode(HelperStatus.self, from: data) {
                    self.status = decoded
                    self.lastGoodStatus = Date()
                    self.lastError = nil
                    self.checkHelperBuild(answered: decoded)
                }
                if let error { self.lastError = error }
            }
        }
        helper()?.quarantineRecords { [weak self] data, _ in
            Task { @MainActor in
                guard let self, let data else { return }
                self.quarantine = (try? Self.makeDecoder().decode([QuarantineRecord].self, from: data)) ?? []
            }
        }
    }

    /// Runs one of the owner's actions. If it fails, or the helper never gets it, the reason stays
    /// on screen until they dismiss it.
    private func perform(_ action: String,
                         _ body: (OpenScoutHelperProtocol, @escaping (_ note: String?, _ problem: String?) -> Void) -> Void) {
        // An older helper can read a request differently, so nothing is sent until the right one answers.
        guard let status, HelperRestart.matches(window: HelperIdentity.build, helper: status.helperBuild) else {
            addNotice(OwnerMessages.waitingForHelper(action), isProblem: true)
            return
        }
        if connection == nil { connect() }
        let proxy = connection?.remoteObjectProxyWithErrorHandler { [weak self] _ in
            Task { @MainActor in
                self?.status = nil
                self?.addNotice("\(action) may not have worked, because OpenScout's background helper stopped answering.", isProblem: true)
            }
        } as? OpenScoutHelperProtocol
        guard let proxy else {
            addNotice("\(action) didn't work, because OpenScout's background helper isn't running.", isProblem: true)
            return
        }
        body(proxy) { [weak self] note, problem in
            Task { @MainActor in
                if let problem { self?.addNotice(problem, isProblem: true) }
                if let note { self?.addNotice(note, isProblem: false) }
                self?.refresh()
            }
        }
    }

    private func addNotice(_ text: String, isProblem: Bool) {
        notices.removeAll { $0.text == text }
        notices.append(Notice(text: text, isProblem: isProblem))
    }

    func dismiss(_ notice: Notice) { notices.removeAll { $0.id == notice.id } }

    func scanNow() { perform("Starting the scan") { h, done in h.startScan(kind: ScanKind.quick.rawValue) { done(nil, $0) } } }
    func pause() { perform("Pausing the scan") { h, done in h.pauseScan { done(nil, $0) } } }
    func resume() { perform("Resuming the scan") { h, done in h.resumeScan { done(nil, $0) } } }
    func stop() { perform("Stopping the scan") { h, done in h.stopScan { done(nil, $0) } } }
    func updateDefinitions() {
        perform("Getting the newest virus list") { h, done in h.updateDefinitions { done(nil, $0) } }
    }

    func updateSettings(_ change: (inout ScanSettings) -> Void) {
        var settings = status?.settings ?? ScanSettings()
        change(&settings)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(settings) else {
            addNotice("Your settings couldn't be saved.", isProblem: true)
            return
        }
        perform("Saving your settings") { h, done in h.updateSettings(data) { done(nil, $0) } }
    }

    func quarantine(_ finding: Finding) {
        perform("Quarantine") { h, done in h.quarantine(findingID: finding.id.uuidString) { done($0, $1) } }
    }

    /// Takes a finding off the list when its file is gone.
    func removeMissing(_ finding: Finding) {
        perform("Taking it off the list") { h, done in h.removeMissing(findingID: finding.id.uuidString) { done(nil, $0) } }
    }

    func isMissing(_ finding: Finding) -> Bool { status?.missingFindings?.contains(finding.id) ?? false }

    /// Only call after the confirmation dialog.
    func allowConfirmed(_ finding: Finding) {
        perform("Allow") { h, done in h.allow(findingID: finding.id.uuidString, confirmed: true) { done(nil, $0) } }
    }

    /// Only call after the confirmation dialog, which lists what the held set flagged.
    func releaseHeldDefinitionsConfirmed(_ held: HeldDefinitionsSummary) {
        perform("Installing the virus list") { h, done in
            h.releaseHeldDefinitions(version: held.version, confirmed: true) { done(nil, $0) }
        }
    }

    func restore(_ record: QuarantineRecord) {
        perform("Restore") { h, done in h.restore(recordID: record.id.uuidString) { done(nil, $0) } }
    }

    func display(_ path: String) -> String {
        guard hidePaths else { return path }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        return path.replacingOccurrences(of: home, with: "~").split(separator: "/").last.map { "…/\($0)" } ?? path
    }

    nonisolated static func makeDecoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return d
    }
}
