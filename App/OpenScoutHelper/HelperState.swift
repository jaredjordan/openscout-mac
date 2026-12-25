import Foundation
import OpenScoutCore
import OpenScoutMac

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
