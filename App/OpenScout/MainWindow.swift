import OpenScoutCore
import OpenScoutMac
import SwiftUI

enum SidebarItem: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case findings = "Findings"
    case notChecked = "Not Checked"
    case startupItems = "Startup Items"
    case quarantine = "Quarantine"
    case changes = "Changes"

    var id: String { rawValue }

    var symbol: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.33percent"
        case .findings: return "exclamationmark.shield"
        case .notChecked: return "questionmark.folder"
        case .startupItems: return "power"
        case .quarantine: return "archivebox"
        case .changes: return "list.bullet.rectangle"
        }
    }
}

struct MainWindow: View {
    @EnvironmentObject var model: AppModel
    @State private var selection: SidebarItem? = .findings
    @State private var showInspector = true

    var body: some View {
        NavigationSplitView {
            List(SidebarItem.allCases, selection: $selection) { item in
                Label(item.rawValue, systemImage: item.symbol)
                    .badge(badge(for: item))
                    .tag(item)
            }
            .navigationSplitViewColumnWidth(min: 180, ideal: 200)
        } detail: {
            VStack(spacing: 0) {
            NoticeBar()
            switch selection ?? .findings {
            case .overview: OverviewView()
            case .findings: FindingsView(showInspector: $showInspector)
            case .notChecked: NotCheckedView()
            case .startupItems: StartupItemsView()
            case .quarantine: QuarantineView()
            case .changes: ChangesView()
            }
            }
        }
        .toolbar {
            ToolbarItemGroup {
                Toggle(isOn: $model.hidePaths) {
                    Label("Hide Paths", systemImage: model.hidePaths ? "eye.slash" : "eye")
                }
                .help("Hide home-folder paths while screen sharing")
                Button { model.scanNow() } label: { Label("Scan Now", systemImage: "magnifyingglass") }
                    .disabled(model.status == nil || model.status?.scanProgress != nil)
            }
        }
        .onChange(of: model.selectedFindingID) { _, id in
            if id != nil { selection = .findings }
        }
        .onChange(of: model.requestedSection) { _, section in
            if let section { selection = section; model.requestedSection = nil }
        }
        .onAppear {
            if let section = model.requestedSection { selection = section; model.requestedSection = nil }
        }
    }

    private func badge(for item: SidebarItem) -> Int {
        switch item {
        case .findings: return model.status?.findings.count ?? 0
        case .quarantine: return model.quarantine.count
        case .notChecked:
            return [model.status?.lastQuickResult, model.status?.lastFullResult].compactMap { $0 }
                .reduce(0) { $0 + $1.skippedFiles + $1.skippedFolders }
        default: return 0
        }
    }
}

struct OverviewView: View {
    @EnvironmentObject var model: AppModel
    @State private var confirmingHeldInstall = false
    /// The held set as it was when Install was pressed. The dialog installs this one, so a newer
    /// set that arrives while the dialog is open is never installed on this confirmation.
    @State private var heldUnderReview: HeldDefinitionsSummary?

    var body: some View {
        Form {
            if let held = model.status?.heldDefinitions {
                Section {
                    Text("OpenScout downloaded its first ClamAV definitions and tested them against the apps on this Mac. They flagged the programs below, so they weren't installed, and ClamAV isn't scanning yet.")
                    ForEach(held.flagged, id: \.self) { path in
                        Text(model.display(path)).font(.callout.monospaced()).textSelection(.enabled)
                    }
                    Text("A new set that flags a well-known app is usually a false alarm, but it can also be real malware. Installing them turns on ClamAV scanning and lists each flagged program as a finding, where you can allow, quarantine or report it. Nothing is deleted.")
                        .foregroundStyle(.secondary)
                    Button("Install Definitions…") {
                        heldUnderReview = model.status?.heldDefinitions
                        confirmingHeldInstall = heldUnderReview != nil
                    }
                } header: {
                    Text("Definitions held for your review")
                } footer: {
                    Text("Held \(held.heldAt.formatted(date: .abbreviated, time: .shortened))")
                }
            }
            if let progress = model.status?.scanProgress {
                Section("Scan running now") {
                    ProgressView(value: progress) {
                        Text("\(model.status?.scanPaused == true ? "Paused" : "Scanning"), \(Int(progress * 100))% done")
                    }
                    HStack {
                        if model.status?.scanPaused == true {
                            Button("Resume") { model.resume() }
                        } else {
                            Button("Pause") { model.pause() }
                        }
                        Button("Stop") { model.stop() }
                    }
                }
            }
            if let problems = model.status?.problems, !problems.isEmpty {
                Section("Problems") {
                    ForEach(problems, id: \.self) { Text($0).textSelection(.enabled) }
                }
            }
            if let status = model.status, status.fullDiskAccess != true {
                Section("Full Disk Access") {
                    Text(status.fullDiskAccess == false ? OwnerMessages.fullDiskAccessOff : OwnerMessages.fullDiskAccessUnknown)
                    if status.fullDiskAccess == false {
                        Text(OwnerMessages.fullDiskAccessLooksOn).foregroundStyle(.secondary)
                    }
                    Button("Open Privacy Settings…") { PrivacySettings.openFullDiskAccess() }
                }
            }
            Section("Protection") {
                LabeledContent("Status", value: model.mark.headline)
                LabeledContent("Full Disk Access", value: describe(model.status?.fullDiskAccess))
                LabeledContent("Last quick scan", value: describe(model.status?.lastQuickResult, model.status?.lastQuickScan))
                LabeledContent("Last full scan", value: describe(model.status?.lastFullResult, model.status?.lastFullScan))
                LabeledContent("Definitions", value: model.status?.definitionsVersion ?? "Not downloaded yet")
            }
            Section("Watched live") {
                Text("Startup item folders")
                Text("Downloads")
            }
            Section("macOS protections") {
                ForEach(model.status?.posture ?? [], id: \.check) { result in
                    LabeledContent(title(result.check), value: describe(result.enabled))
                }
            }
            if let error = model.lastError {
                Section { Text(error).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Overview")
        .confirmationDialog("Install the held ClamAV definitions?",
                            isPresented: $confirmingHeldInstall, titleVisibility: .visible) {
            if let held = heldUnderReview {
                Button("Install and List \(held.flagged.count) as Findings", role: .destructive) {
                    model.releaseHeldDefinitionsConfirmed(held)
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Each file is checked against its fingerprint again first. The flagged programs stay where they are until you act on each finding.")
        }
    }

    private func title(_ check: PostureCheckID) -> String {
        switch check {
        case .gatekeeper: return "Gatekeeper"
        case .sip: return "System Integrity Protection"
        case .fileVault: return "FileVault"
        case .firewall: return "Firewall"
        }
    }

    private func describe(_ value: Bool?) -> String {
        switch value {
        case .some(true): return "On"
        case .some(false): return "Off"
        case .none: return "Unknown"
        }
    }

    private func describe(_ result: ScanSummary?, _ date: Date?) -> String {
        if let result {
            return "\(result.finishedAt.formatted(date: .abbreviated, time: .shortened)), \(OwnerMessages.scanResult(result))"
        }
        return date.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "Never"
    }
}

struct FindingsView: View {
    @EnvironmentObject var model: AppModel
    @Binding var showInspector: Bool

    var body: some View {
        let findings = model.status?.findings ?? []
        List(findings, selection: $model.selectedFindingID) { finding in
            VStack(alignment: .leading, spacing: 2) {
                HStack {
                    Text(finding.title).font(.headline)
                    if model.isMissing(finding) { Text("File is gone").foregroundStyle(.secondary) }
                    Spacer()
                    Text(finding.foundAt.formatted(date: .omitted, time: .shortened))
                        .foregroundStyle(.secondary)
                }
                Text(finding.summary).foregroundStyle(.secondary).lineLimit(2)
            }
            .padding(.vertical, 4)
            .tag(finding.id)
        }
        .overlay {
            if findings.isEmpty {
                ContentUnavailableView("Nothing needs review", systemImage: "checkmark.shield",
                                       description: Text("Nothing has been deleted. Quarantined files are in Quarantine."))
            }
        }
        .navigationTitle("Findings")
        .inspector(isPresented: $showInspector) {
            if let id = model.selectedFindingID, let finding = findings.first(where: { $0.id == id }) {
                FindingInspector(finding: finding)
            } else {
                ContentUnavailableView("Select a finding", systemImage: "sidebar.right")
            }
        }
    }
}

/// Results of the owner's actions, above every section. Each one stays until it's dismissed.
struct NoticeBar: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ForEach(model.notices) { notice in
            HStack(alignment: .top) {
                Image(systemName: notice.isProblem ? "exclamationmark.triangle" : "info.circle")
                    .accessibilityLabel(notice.isProblem ? "Didn't work" : "Done")
                Text(notice.text).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Spacer()
                Button("Dismiss") { model.dismiss(notice) }.controlSize(.small)
            }
            .padding(10)
            .background(.quaternary)
            Divider()
        }
    }
}

/// Every file and folder the last scans couldn't check, and why.
struct NotCheckedView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        List {
            section("Last quick scan", model.status?.lastQuickResult)
            section("Last full scan", model.status?.lastFullResult)
            Section("Left out on purpose") {
                Text("Every scan skips cache folders, which hold temporary copies, OpenScout's own folder, and shortcuts that point to other files. The live check of Downloads waits until a download has finished.")
            }
        }
        .navigationTitle("Not Checked")
    }

    @ViewBuilder
    private func section(_ title: String, _ summary: ScanSummary?) -> some View {
        Section(title) {
            if let summary {
                Text("\(summary.finishedAt.formatted(date: .abbreviated, time: .shortened)): \(OwnerMessages.scanResult(summary)). \(summary.filesChecked.formatted()) files checked.")
                ForEach(summary.gaps, id: \.self) { gap in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.display(gap.path)).textSelection(.enabled)
                        Text(gap.reason.plainWords).foregroundStyle(.secondary)
                    }
                }
                if summary.unlistedGaps > 0 { Text("And \(summary.unlistedGaps) more that aren't listed here.") }
            } else {
                Text("No list yet. It appears after the next scan of this kind finishes.").foregroundStyle(.secondary)
            }
        }
    }
}

struct StartupItemsView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Table(model.status?.startupItems ?? []) {
            TableColumn("Label", value: \.label)
            TableColumn("Runs") { Text(model.display($0.program ?? "Unknown")) }
            TableColumn("At login") { Text($0.runAtLoad || $0.keepAlive ? "Yes" : "No") }
            TableColumn("Location") { item in
                Text(item.programInSuspiciousLocation ? "Temporary or hidden folder" : "Normal")
            }
        }
        .navigationTitle("Startup Items")
    }
}

extension StartupItem: Identifiable {
    public var id: String { plistPath }
}
