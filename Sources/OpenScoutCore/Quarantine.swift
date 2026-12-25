import Foundation
import Crypto
#if canImport(Darwin)
import Darwin
#else
import Glibc

// renameat2 is provided by glibc on the supported Linux CI image. Swift's Glibc
// module does not expose it on every toolchain. RENAME_NOREPLACE = 1.
@_silgen_name("renameat2")
private func quarantineRenameAt2(_ oldDirectory: Int32, _ oldName: UnsafePointer<CChar>,
                                 _ newDirectory: Int32, _ newName: UnsafePointer<CChar>,
                                 _ flags: UInt32) -> Int32
#endif

/// A file OpenScout moved out of the way. The record remains until restore is durable.
public struct QuarantineRecord: Codable, Equatable, Identifiable, Sendable {
    public var id: UUID
    public var originalPath: String
    public var originalPermissions: Int
    public var sha256: String
    public var quarantinedAt: Date
    public var finding: Finding
    /// Optional for records written by older versions. New records bind recovery to an inode,
    /// not merely to matching bytes at an attacker-controlled path.
    public var device: UInt64?
    public var inode: UInt64?

    public init(id: UUID, originalPath: String, originalPermissions: Int, sha256: String,
                quarantinedAt: Date, finding: Finding, device: UInt64? = nil, inode: UInt64? = nil) {
        self.id = id
        self.originalPath = originalPath
        self.originalPermissions = originalPermissions
        self.sha256 = sha256
        self.quarantinedAt = quarantinedAt
        self.finding = finding
        self.device = device
        self.inode = inode
    }
}

public enum QuarantineError: Error, Equatable {
    case sourceMissing(String)
    case notARegularFile(String)
    case recordMissing(UUID)
    case destinationOccupied(String)
    case payloadChanged(UUID)
    case sourceChanged(String)
    case invalidRecord(UUID)
    case unsafePath(String)
    case multipleLinks(String)
    case crossVolumeMove(String)
    case operationFailed(String, Int32)
}

/// Owner-only directories; descriptor-relative traversal never follows user symlinks.
/// Moves refuse an existing destination atomically. Cross-volume moves fail safely.
/// This does not establish isolation from malicious software running as the same user (#40).
public final class QuarantineStore: @unchecked Sendable {
    public let root: URL
    private let rootFD: Int32
    private let lock = NSLock()

    public init(root: URL, fileManager: FileManager = .default) throws {
        self.root = root
        // Keep the argument for source compatibility; FileManager is not used for filesystem
        // mutations because path checks followed by path mutations leave a race.
        _ = fileManager
        let fd = try Self.openDirectory(root.path, create: true)
        do {
            let info = try Self.status(fd)
            guard info.st_uid == geteuid() else { throw QuarantineError.unsafePath(root.path) }
            guard fchmod(fd, 0o700) == 0 else { throw Self.failure("protect quarantine directory") }
            try Self.recoverInterruptedQuarantines(fd)
            rootFD = fd
        } catch { close(fd); throw error }
    }

    deinit { close(rootFD) }

    @discardableResult
    public func quarantine(fileAt url: URL, finding: Finding, now: Date = Date()) throws -> QuarantineRecord {
        lock.lock(); defer { lock.unlock() }
        let path = url.path
        let (parent, name) = try Self.parent(path)
        defer { close(parent) }
        let source: Int32
        do { source = try Self.openRegular(parent, name, display: path) }
        catch QuarantineError.operationFailed(_, let code) where code == ENOENT {
            throw QuarantineError.sourceMissing(path)
        }
        defer { close(source) }
        let before = try Self.status(source)
        guard before.st_nlink == 1 else { throw QuarantineError.multipleLinks(path) }
        let sha = try Self.hash(source)
        guard Self.unchanged(before, try Self.status(source)),
              try Self.namesSameFile(parent, name, before),
              finding.evidence.sha256.map({ $0.lowercased() == sha }) ?? true else {
            throw QuarantineError.sourceChanged(path)
        }
        let id = UUID()
        let folderName = id.uuidString
        guard mkdirat(rootFD, folderName, 0o700) == 0 else { throw Self.failure("create quarantine item") }
        let folder = try Self.openDirectoryAt(rootFD, folderName)
        defer { close(folder) }
        let record = QuarantineRecord(id: id, originalPath: path,
                                      originalPermissions: Int(before.st_mode & 0o777), sha256: sha,
                                      quarantinedAt: now, finding: finding,
                                      device: UInt64(before.st_dev), inode: UInt64(before.st_ino))
        // Journal first. Failed operations retain the journal; no error handler recursively
        // removes a directory which might now hold the user's only copy.
        try Self.writeNew(try JSONEncoder.openScout.encode(record), parent: folder, name: "record.json")
        try Self.sync(folder)
        try Self.sync(rootFD)
        // Strip execution on the pinned source before publishing the payload name. If moving
        // fails, restore permissions on that same descriptor, never through a replaced path.
        guard fchmod(source, 0o400) == 0 else { throw Self.failure("protect payload") }
        do {
            guard try Self.namesSameFile(parent, name, before) else { throw QuarantineError.sourceChanged(path) }
            try Self.moveExclusive(parent, name, folder, "payload", display: path)
        } catch {
            guard fchmod(source, mode_t(record.originalPermissions)) == 0 else {
                throw Self.failure("restore source permissions; retained journal requires recovery")
            }
            throw error
        }
        guard try Self.namesSameFile(folder, "payload", before) else {
            // A name changed just before rename. Preserve the moved entry; only put it back
            // if the original name is still free. Never chmod an unexpected moved inode.
            try? Self.moveExclusive(folder, "payload", parent, name, display: path)
            guard fchmod(source, mode_t(record.originalPermissions)) == 0 else {
                throw Self.failure("restore source permissions; retained journal requires recovery")
            }
            throw QuarantineError.sourceChanged(path)
        }
        guard try Self.hash(source) == sha else { throw QuarantineError.payloadChanged(id) }
        try Self.sync(source)
        try Self.sync(folder)
        try Self.sync(parent)
        return record
    }

    public func records() -> [QuarantineRecord] {
        lock.lock(); defer { lock.unlock() }
        return Self.names(rootFD).compactMap { name -> QuarantineRecord? in
            guard let id = UUID(uuidString: name), let folder = try? Self.openDirectoryAt(rootFD, name) else { return nil }
            defer { close(folder) }
            guard let record = try? Self.readRecord(folder, id: id) else { return nil }
            // Incomplete records remain visible. Restore can recover an interrupted move
            // only when the original file still has the journal's exact inode and bytes.
            return record
        }.sorted { $0.quarantinedAt > $1.quarantinedAt }
    }

    /// Restore uses an exclusive rename, then restores ordinary permissions via the pinned
    /// payload descriptor. restore.pending lets a retry finish after a crash after the rename.
    @discardableResult
    public func restore(id: UUID) throws -> QuarantineRecord {
        lock.lock(); defer { lock.unlock() }
        let folder: Int32
        do { folder = try Self.openDirectoryAt(rootFD, id.uuidString) }
        catch { throw QuarantineError.recordMissing(id) }
        defer { close(folder) }
        let record = try Self.readRecord(folder, id: id)
        let (parent, name) = try Self.parent(record.originalPath)
        defer { close(parent) }
        let payload: Int32
        do { payload = try Self.openRegular(folder, "payload", display: record.originalPath) }
        catch QuarantineError.operationFailed(_, let code) where code == ENOENT {
            // Only new records carry enough identity to recover this stage. A same-content
            // unrelated file must not be chmod'ed or mistaken for a completed restore.
            guard record.device != nil, record.inode != nil else { throw QuarantineError.payloadChanged(id) }
            // No marker means an interrupted quarantine before its move; the same pinned
            // identity checks below can restore the source's permissions in that case too.
            var markerInfo = stat()
            if fstatat(folder, "restore.pending", &markerInfo, AT_SYMLINK_NOFOLLOW) == 0 {
                guard (try? Self.readData(folder, "restore.pending")) == Data(id.uuidString.utf8) else {
                    throw QuarantineError.invalidRecord(id)
                }
            } else if errno != ENOENT { throw Self.failure("inspect recovery journal") }
            let restored = try Self.openRegular(parent, name, display: record.originalPath)
            defer { close(restored) }
            let restoredInfo = try Self.status(restored)
            guard restoredInfo.st_nlink == 1, Self.matches(record, restoredInfo),
                  try Self.namesSameFile(parent, name, restoredInfo), try Self.hash(restored) == record.sha256 else {
                throw QuarantineError.payloadChanged(id)
            }
            try Self.finishRestore(record, fd: restored, parent: parent, folder: folder)
            Self.cleanMetadata(rootFD, folder, id)
            return record
        }
        defer { close(payload) }
        let info = try Self.status(payload)
        guard info.st_nlink == 1, Self.matches(record, info), try Self.hash(payload) == record.sha256,
              try Self.namesSameFile(folder, "payload", info) else { throw QuarantineError.payloadChanged(id) }
        // Existing or dangling symlinks are occupied too. The rename is the authoritative
        // no-overwrite check; a preliminary fileExists check cannot provide that guarantee.
        let pending = Data(id.uuidString.utf8)
        if let prior = try? Self.readData(folder, "restore.pending") {
            guard prior == pending else { throw QuarantineError.invalidRecord(id) }
        } else {
            try Self.writeNew(pending, parent: folder, name: "restore.pending")
        }
        try Self.sync(folder)
        try Self.moveExclusive(folder, "payload", parent, name, display: record.originalPath)
        guard try Self.namesSameFile(parent, name, info), try Self.hash(payload) == record.sha256 else {
            throw QuarantineError.payloadChanged(id)
        }
        try Self.finishRestore(record, fd: payload, parent: parent, folder: folder)
        Self.cleanMetadata(rootFD, folder, id)
        return record
    }

    /// A crash after fchmod but before rename leaves the original inode in place. Recover
    /// only that verified state, never an unrelated file or a path followed through a link.
    private static func recoverInterruptedQuarantines(_ root: Int32) throws {
        for name in names(root) {
            guard let id = UUID(uuidString: name), let folder = try? openDirectoryAt(root, name) else { continue }
            defer { close(folder) }
            guard let record = try? readRecord(folder, id: id), record.device != nil, record.inode != nil else { continue }
            var info = stat()
            guard fstatat(folder, "payload", &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT,
                  fstatat(folder, "restore.pending", &info, AT_SYMLINK_NOFOLLOW) != 0, errno == ENOENT,
                  let (parentFD, sourceName) = try? parent(record.originalPath) else { continue }
            defer { close(parentFD) }
            guard let source = try? openRegular(parentFD, sourceName, display: record.originalPath) else { continue }
            defer { close(source) }
            let sourceInfo = try status(source)
            guard sourceInfo.st_nlink == 1, matches(record, sourceInfo),
                  try namesSameFile(parentFD, sourceName, sourceInfo), try hash(source) == record.sha256 else { continue }
            try finishRestore(record, fd: source, parent: parentFD, folder: folder)
            cleanMetadata(root, folder, id)
        }
    }

    private static func finishRestore(_ record: QuarantineRecord, fd: Int32, parent: Int32, folder: Int32) throws {
        guard fchmod(fd, mode_t(record.originalPermissions)) == 0 else { throw failure("restore permissions") }
        try sync(fd)
        try sync(parent)
        try sync(folder)
    }

    private static func cleanMetadata(_ root: Int32, _ folder: Int32, _ id: UUID) {
        // Only our metadata is removed. Unexpected entries make rmdir fail; they are retained.
        _ = unlinkat(folder, "restore.pending", 0)
        _ = unlinkat(folder, "record.json", 0)
        _ = fsync(folder)
        _ = unlinkat(root, id.uuidString, AT_REMOVEDIR)
        _ = fsync(root)
    }

    private static func readRecord(_ folder: Int32, id: UUID) throws -> QuarantineRecord {
        guard let data = try? readData(folder, "record.json"),
              let record = try? JSONDecoder.openScout.decode(QuarantineRecord.self, from: data) else {
            throw QuarantineError.recordMissing(id)
        }
        guard record.id == id, (0...0o777).contains(record.originalPermissions),
              record.sha256.count == 64, record.sha256.allSatisfy({ $0.isHexDigit }),
              (record.device == nil) == (record.inode == nil), validAbsolutePath(record.originalPath) else {
            throw QuarantineError.invalidRecord(id)
        }
        return record
    }

    private static func matches(_ record: QuarantineRecord, _ info: stat) -> Bool {
        (record.device == nil || record.device == UInt64(info.st_dev))
            && (record.inode == nil || record.inode == UInt64(info.st_ino))
    }

    private static func validAbsolutePath(_ path: String) -> Bool {
        path.hasPrefix("/") && !path.utf8.contains(0) && path != "/"
            && !path.split(separator: "/", omittingEmptySubsequences: false).contains(where: { $0 == "." || $0 == ".." })
    }

    private static func parent(_ path: String) throws -> (Int32, String) {
        guard validAbsolutePath(path), let slash = path.lastIndex(of: "/") else { throw QuarantineError.unsafePath(path) }
        let name = String(path[path.index(after: slash)...])
        guard !name.isEmpty else { throw QuarantineError.unsafePath(path) }
        let parent = String(path[..<slash])
        return (try openDirectory(parent.isEmpty ? "/" : parent), name)
    }

    private static func openDirectory(_ original: String, create: Bool = false) throws -> Int32 {
        guard original.hasPrefix("/"), !original.utf8.contains(0) else { throw QuarantineError.unsafePath(original) }
        var path = original
        #if canImport(Darwin)
        // macOS's root-owned standard aliases are canonicalized explicitly. User-controlled
        // symlinks anywhere below them are still rejected component by component.
        for alias in ["/tmp", "/var", "/etc"] where path == alias || path.hasPrefix(alias + "/") {
            path = "/private" + path
            break
        }
        #endif
        var fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard fd >= 0 else { throw failure("open filesystem root") }
        do {
            for component in path.split(separator: "/") {
                guard component != ".", component != ".." else { throw QuarantineError.unsafePath(original) }
                let name = String(component)
                if create, mkdirat(fd, name, 0o700) != 0 && errno != EEXIST { throw failure("create directory") }
                let next = try openDirectoryAt(fd, name)
                close(fd)
                fd = next
            }
            return fd
        } catch { close(fd); throw error }
    }

    private static func openDirectoryAt(_ parent: Int32, _ name: String) throws -> Int32 {
        let fd = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw failure("open directory without following links") }
        return fd
    }

    private static func openRegular(_ parent: Int32, _ name: String, display: String) throws -> Int32 {
        let fd = openat(parent, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else {
            if errno == ELOOP { throw QuarantineError.notARegularFile(display) }
            throw failure("open regular file")
        }
        do {
            guard try status(fd).st_mode & mode_t(S_IFMT) == mode_t(S_IFREG) else {
                throw QuarantineError.notARegularFile(display)
            }
            return fd
        } catch { close(fd); throw error }
    }

    private static func status(_ fd: Int32) throws -> stat {
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw failure("inspect open file") }
        return info
    }

    private static func namesSameFile(_ parent: Int32, _ name: String, _ expected: stat) throws -> Bool {
        var info = stat()
        guard fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return false }
            throw failure("inspect file name")
        }
        return info.st_dev == expected.st_dev && info.st_ino == expected.st_ino
            && info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG)
    }

    private static func unchanged(_ a: stat, _ b: stat) -> Bool {
        guard a.st_dev == b.st_dev, a.st_ino == b.st_ino, a.st_size == b.st_size else { return false }
        #if canImport(Darwin)
        return a.st_mtimespec.tv_sec == b.st_mtimespec.tv_sec && a.st_mtimespec.tv_nsec == b.st_mtimespec.tv_nsec
            && a.st_ctimespec.tv_sec == b.st_ctimespec.tv_sec && a.st_ctimespec.tv_nsec == b.st_ctimespec.tv_nsec
        #else
        return a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec
            && a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec
        #endif
    }

    private static func hash(_ fd: Int32) throws -> String {
        guard lseek(fd, 0, SEEK_SET) >= 0 else { throw failure("seek payload") }
        var digest = SHA256()
        var buffer = [UInt8](repeating: 0, count: 1 << 20)
        while true {
            let count = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if count == 0 { break }
            if count < 0 { if errno == EINTR { continue }; throw failure("read payload") }
            digest.update(data: Data(buffer.prefix(count)))
        }
        return digest.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private static func readData(_ parent: Int32, _ name: String) throws -> Data {
        let fd = try openRegular(parent, name, display: name)
        defer { close(fd) }
        let info = try status(fd)
        guard info.st_size >= 0, info.st_size <= 1 << 20 else { throw QuarantineError.unsafePath(name) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        let data = try handle.read(upToCount: (1 << 20) + 1) ?? Data()
        guard data.count <= 1 << 20 else { throw QuarantineError.unsafePath(name) }
        return data
    }

    private static func writeNew(_ data: Data, parent: Int32, name: String) throws {
        // Match readData's bound before any source mutation. An unreadable oversized record
        // must never be committed alongside a successfully moved user payload.
        guard data.count <= 1 << 20 else { throw QuarantineError.operationFailed("quarantine metadata exceeds 1 MiB", EFBIG) }
        let fd = openat(parent, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw failure("create journal") }
        defer { close(fd) }
        var offset = 0
        while offset < data.count {
            let count = data.withUnsafeBytes { write(fd, $0.baseAddress!.advanced(by: offset), data.count - offset) }
            if count < 0 { if errno == EINTR { continue }; throw failure("write journal") }
            guard count > 0 else { throw QuarantineError.operationFailed("write journal", EIO) }
            offset += count
        }
        try sync(fd)
    }

    private static func moveExclusive(_ from: Int32, _ old: String, _ to: Int32, _ new: String, display: String) throws {
        let result: Int32 = old.withCString { oldName in
            new.withCString { newName in
                #if canImport(Darwin)
                return renameatx_np(from, oldName, to, newName, UInt32(RENAME_EXCL))
                #else
                return quarantineRenameAt2(from, oldName, to, newName, 1)
                #endif
            }
        }
        guard result == 0 else {
            if errno == EEXIST || errno == ENOTEMPTY { throw QuarantineError.destinationOccupied(display) }
            if errno == EXDEV { throw QuarantineError.crossVolumeMove(display) }
            throw failure("exclusive move")
        }
    }

    private static func sync(_ fd: Int32) throws {
        guard fsync(fd) == 0 else { throw failure("sync quarantine transaction") }
    }

    private static func failure(_ operation: String) -> QuarantineError { .operationFailed(operation, errno) }

    private static func names(_ directory: Int32) -> [String] {
        let duplicate = dup(directory)
        guard duplicate >= 0 else { return [] }
        guard let stream = fdopendir(duplicate) else { close(duplicate); return [] }
        defer { closedir(stream) }
        rewinddir(stream)
        var result: [String] = []
        while let entry = readdir(stream) {
            let capacity = MemoryLayout.size(ofValue: entry.pointee.d_name)
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: capacity) {
                    String(cString: $0)
                }
            }
            if name != "." && name != ".." { result.append(name) }
        }
        return result
    }
}
