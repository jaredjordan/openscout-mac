#if canImport(CoreServices)
import CoreServices
import Foundation

/// Watches folders with FSEvents. Used for startup item folders and Downloads.
/// FSEvents needs no special entitlement, which is why version 1 can watch these without
/// Apple's Endpoint Security approval.
public final class FileWatcher: @unchecked Sendable {
    public typealias Handler = @Sendable ([String], Bool) -> Void

    private var stream: FSEventStreamRef?
    private let paths: [String]
    private let handler: Handler
    private let onFailure: @Sendable (String) -> Void
    private let queue = DispatchQueue(label: "openscout.filewatcher")

    public init(paths: [String], onFailure: @escaping @Sendable (String) -> Void = { _ in },
                handler: @escaping Handler) {
        self.paths = paths
        self.handler = handler
        self.onFailure = onFailure
    }

    deinit { stop() }

    /// - Parameter latency: seconds FSEvents waits to batch changes. End-to-end
    ///   alert latency also includes queued work and must be measured on macOS.
    public func start(latency: CFTimeInterval = 1.0) {
        guard stream == nil else { return }
        var context = FSEventStreamContext(
            version: 0,
            info: Unmanaged.passUnretained(self).toOpaque(),
            retain: nil, release: nil, copyDescription: nil)
        let callback: FSEventStreamCallback = { _, info, count, eventPaths, eventFlags, _ in
            guard let info else { return }
            let watcher = Unmanaged<FileWatcher>.fromOpaque(info).takeUnretainedValue()
            let cfArray = Unmanaged<CFArray>.fromOpaque(eventPaths).takeUnretainedValue()
            let changed = (cfArray as? [String]) ?? []
            let lossFlags = UInt32(kFSEventStreamEventFlagMustScanSubDirs | kFSEventStreamEventFlagUserDropped
                | kFSEventStreamEventFlagKernelDropped | kFSEventStreamEventFlagEventIdsWrapped
                | kFSEventStreamEventFlagRootChanged)
            let requiresRescan = (0..<count).contains { eventFlags[$0] & lossFlags != 0 }
            if (0..<count).contains(where: { eventFlags[$0] & UInt32(kFSEventStreamEventFlagRootChanged) != 0 }) {
                watcher.onFailure("A watched folder changed location. Restart OpenScout to restore monitoring.")
            }
            if count > 0 { watcher.handler(changed, requiresRescan) }
        }
        let flags = UInt32(kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagFileEvents
                           | kFSEventStreamCreateFlagNoDefer | kFSEventStreamCreateFlagWatchRoot)
        guard let created = FSEventStreamCreate(kCFAllocatorDefault, callback, &context,
                                                paths as CFArray,
                                                FSEventStreamEventId(kFSEventStreamEventIdSinceNow),
                                                latency, flags) else {
            onFailure("File monitoring could not be created. Restart OpenScout to retry.")
            return
        }
        stream = created
        FSEventStreamSetDispatchQueue(created, queue)
        if !FSEventStreamStart(created) {
            FSEventStreamInvalidate(created)
            FSEventStreamRelease(created)
            stream = nil
            onFailure("File monitoring could not start. Restart OpenScout to retry.")
        }
    }

    public func stop() {
        guard let stream else { return }
        FSEventStreamStop(stream)
        FSEventStreamInvalidate(stream)
        FSEventStreamRelease(stream)
        self.stream = nil
    }
}
#endif
