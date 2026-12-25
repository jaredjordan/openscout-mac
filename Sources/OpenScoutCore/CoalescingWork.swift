import Foundation

/// Bounded pending paths with one worker. Overflow becomes a rescan request, never silent loss.
/// The handler runs outside the lock. Repeated events while it works create at most one pending batch.
public final class CoalescingPathWork: @unchecked Sendable {
    private let lock = NSLock()
    private let queue: DispatchQueue
    private let limit: Int
    private let handler: @Sendable ([String], Bool) -> Void
    private let onOverflow: @Sendable () -> Void
    private var paths: Set<String> = []
    private var rescan = false
    private var scheduled = false

    public init(label: String, limit: Int = 4_096, onOverflow: @escaping @Sendable () -> Void = {},
                handler: @escaping @Sendable ([String], Bool) -> Void) {
        self.queue = DispatchQueue(label: label, qos: .utility)
        self.limit = max(1, limit)
        self.handler = handler
        self.onOverflow = onOverflow
    }

    public func enqueue(_ newPaths: [String] = [], rescanRequired: Bool = false) {
        lock.lock()
        var overflowed = false
        if rescanRequired { rescan = true; paths.removeAll() }
        if !rescan {
            for path in newPaths {
                paths.insert(path)
                if paths.count > limit { rescan = true; overflowed = true; paths.removeAll(); break }
            }
        }
        guard !scheduled else {
            lock.unlock()
            if overflowed { onOverflow() }
            return
        }
        scheduled = true
        lock.unlock()
        if overflowed { onOverflow() }
        queue.async { [self] in drain() }
    }

    private func drain() {
        while true {
            lock.lock()
            let next = paths.sorted()
            let needsRescan = rescan
            paths.removeAll(); rescan = false
            if next.isEmpty && !needsRescan { scheduled = false; lock.unlock(); return }
            lock.unlock()
            handler(next, needsRescan)
        }
    }
}
