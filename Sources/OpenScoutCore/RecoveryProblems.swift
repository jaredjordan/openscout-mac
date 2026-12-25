import Foundation

/// A successful recovery may clear only the problem generation it actually covered.
/// A newer event loss must remain visible until a later recovery completes.
public final class RecoveryProblems: @unchecked Sendable {
    private struct Entry {
        var generation: UUID
        var message: String
    }
    private let lock = NSLock()
    private var entries: [String: Entry] = [:]

    public init() {}

    public func record(_ key: String, message: String) {
        lock.lock(); defer { lock.unlock() }
        entries[key] = Entry(generation: UUID(), message: message)
    }

    /// Capture before starting the work that could establish recovery.
    public func generation(for key: String) -> UUID? {
        lock.lock(); defer { lock.unlock() }
        return entries[key]?.generation
    }

    @discardableResult
    public func clear(_ key: String, ifUnchangedSince generation: UUID?) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard entries[key]?.generation == generation else { return false }
        entries.removeValue(forKey: key)
        return true
    }

    public func get() -> [String: String] {
        lock.lock(); defer { lock.unlock() }
        return entries.mapValues(\.message)
    }
}
