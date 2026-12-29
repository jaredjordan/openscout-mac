import OpenScoutCore
import OpenScoutMac
import SwiftUI

/// A real NSMenu: standard items, no per-row icons, one icon in the header only.
struct MenuContent: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let status = model.status
        Text(model.mark.headline)

        ForEach(model.notices) { notice in
            // The full text is in the window, since a menu line can't wrap.
            Button(notice.isProblem ? "Something didn't work. See Why…" : "News from OpenScout. See Details…") {
                openWindow(id: "main")
            }
        }

        // Every part is decided on its own, so one problem never hides another.
        ForEach(sections, id: \.self) { section in
            row(for: section)
        }
        if let defs = status?.lastDefinitionsUpdate {
            Text("Virus list checked \(defs.formatted(.relative(presentation: .named)))")
        } else if status != nil {
            Text("The virus list hasn't been downloaded yet")
        }

        Divider()
        if status != nil && status?.scanProgress == nil {
            Button("Scan Now") { model.scanNow() }.keyboardShortcut("s")
        }
        if status != nil {
            Button("Update Virus List") { model.updateDefinitions() }
        }
        Menu("Recent Activity") {
            ForEach(status?.recentActivity ?? []) { entry in
                Text("\(entry.date.formatted(date: .abbreviated, time: .shortened))  \(entry.text)")
            }
        }
        Button("Quarantine (\(model.quarantine.count))") { openWindow(id: "main") }
        Divider()
        Button("Open OpenScout") { openWindow(id: "main") }.keyboardShortcut("o")
        SettingsLink { Text("Settings…") }.keyboardShortcut(",")
        Divider()
        Button("Quit OpenScout") { NSApplication.shared.terminate(nil) }.keyboardShortcut("q")
    }

    private var sections: [MenuSection] {
        let status = model.status
        return MenuSections.visible(helperAnswering: status != nil, fullDiskAccess: status?.fullDiskAccess,
                                    definitionsHeld: status?.heldDefinitions != nil,
                                    problems: status?.problems?.count ?? 0,
                                    scanRunning: status?.scanProgress != nil,
                                    findings: status?.findings.count ?? 0,
                                    hasLastScan: status?.lastQuickResult != nil || status?.lastQuickScan != nil)
    }

    @ViewBuilder
    private func row(for section: MenuSection) -> some View {
        let status = model.status
        switch section {
        case .helperNotRunning:
            Text("The background helper isn't running")
            Button("Set Up OpenScout…") { openWindow(id: "setup") }
        case .fullDiskAccessOff:
            Text("Full Disk Access is off, so some private folders aren't checked")
            Button("Turn On Full Disk Access…") { PrivacySettings.openFullDiskAccess() }
            Button("Already on in System Settings? See Why…") { open(.overview) }
        case .fullDiskAccessUnknown:
            Text("Can't tell whether Full Disk Access is on")
        case .heldDefinitions:
            Text("The virus list is held: it flagged \(status?.heldDefinitions?.flagged.count ?? 0) of your apps")
            Button("Review Held Virus List…") { open(.overview) }
        case .problems:
            ForEach(status?.problems ?? [], id: \.self) { Text("Problem: \($0)") }
        case .scan:
            Text("\(status?.scanPaused == true ? "Scan paused" : "Scanning"), \(Int((status?.scanProgress ?? 0) * 100))% done")
            if status?.scanPaused == true {
                Button("Resume Scan") { model.resume() }
            } else {
                Button("Pause Scan") { model.pause() }
            }
            Button("Stop Scan") { model.stop() }
        case .findings:
            Text("Needs review. Nothing has been deleted")
            ForEach(status?.findings ?? []) { finding in
                Button(model.isMissing(finding) ? "\(finding.title) (file is gone)" : finding.title) {
                    model.selectedFindingID = finding.id
                    openWindow(id: "main")
                }
            }
        case .lastScan:
            if let result = status?.lastQuickResult {
                Text("Last scan \(result.finishedAt.formatted(date: .abbreviated, time: .shortened)): \(OwnerMessages.scanResult(result))")
                if result.hasGaps { Button("See What Couldn't Be Checked…") { open(.notChecked) } }
            } else if let last = status?.lastQuickScan {
                Text("Last scan \(last.formatted(date: .abbreviated, time: .shortened)). The next one will list anything it can't check")
            }
        }
    }

    private func open(_ section: SidebarItem) {
        model.requestedSection = section
        openWindow(id: "main")
    }
}
