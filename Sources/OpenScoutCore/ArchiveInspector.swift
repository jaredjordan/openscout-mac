import Foundation

/// Reads a zip file's directory, never its contents, to find entries too large for ClamAV to
/// scan fully. ClamAV 1.5 scans only the first part of such an entry and reports nothing, so
/// without this an archive like that would read as clean.
public enum ArchiveInspector {
    /// This is a bounded ZIP directory check, not a guarantee that archive contents were scanned.
    public enum Inspection: Equatable, Sendable {
        case notIdentified
        case directoryChecked
        case incomplete(String)

        public var isIncomplete: Bool {
            if case .incomplete = self { return true }
            return false
        }
    }
    /// The most of a zip's directory that's read, so a hostile archive can't make this slow.
    static let maxDirectoryBytes = 32 * 1024 * 1024

    /// Compatibility entry point: oversized or incompletely inspected ZIPs both require review.
    public static func hasEntry(atPath path: String, largerThan limit: Int64) -> Bool {
        inspect(atPath: path, largerThan: limit).isIncomplete
    }

    public static func inspect(atPath path: String, largerThan limit: Int64) -> Inspection {
        guard let handle = FileHandle(forReadingAtPath: path) else { return .notIdentified }
        defer { try? handle.close() }
        let prefix = (try? handle.read(upToCount: 4)) ?? Data()
        let identifiedZIP = [Data([0x50, 0x4b, 0x03, 0x04]), Data([0x50, 0x4b, 0x05, 0x06]),
                             Data([0x50, 0x4b, 0x06, 0x06])].contains(prefix)
        func unreadDirectory() -> Inspection {
            identifiedZIP ? .incomplete("Recognized ZIP has no usable complete directory") : .notIdentified
        }
        // The directory is found from the end, the way ClamAV and unzip do, so a zip with other
        // data in front of it (a self-extracting archive, or padding) is still read.
        guard let size = try? handle.seekToEnd(), size >= 22 else { return unreadDirectory() }
        // The end-of-directory record sits in the last 22 bytes plus an optional comment. Every
        // scanned file comes through here, so the last 22 bytes are read first. Otherwise the
        // last 64 KB are searched with Foundation's search, which stays quick (OS-BUG-020). Any
        // file is searched, since a zip can carry any name and other data in front.
        let signature = Data([0x50, 0x4B, 0x05, 0x06])
        var tailLength: UInt64 = 22
        guard (try? handle.seek(toOffset: size - 22)) != nil,
              var tail = try? handle.read(upToCount: 22), tail.count == 22 else { return unreadDirectory() }
        if tail.prefix(4) != signature {
            guard size > 22 else { return unreadDirectory() }
            tailLength = min(size, 22 + 65_535)
            guard (try? handle.seek(toOffset: size - tailLength)) != nil,
                  let longer = try? handle.read(upToCount: Int(tailLength)), longer.count >= 22 else { return unreadDirectory() }
            tail = longer
        }
        guard let found = tail.subdata(in: 0..<(tail.count - 18)).range(of: signature, options: .backwards)
        else { return unreadDirectory() }
        let bytes = [UInt8](tail)
        let eocd = found.lowerBound
        guard eocd + 22 + Int(u16(bytes, eocd + 20)) == bytes.count else {
            return .incomplete("ZIP end record does not match the file boundary")
        }
        // A second end signature may be a forged end record inside the real comment. Do not
        // guess which directory the engine used. Keep this bounded and surface the ambiguity.
        if eocd > 0, tail.prefix(eocd).range(of: signature) != nil {
            return .incomplete("ZIP has ambiguous end records")
        }
        guard u16(bytes, eocd + 4) == 0, u16(bytes, eocd + 6) == 0,
              u16(bytes, eocd + 8) == u16(bytes, eocd + 10) else {
            return .incomplete("Multi-volume ZIP is not inspected")
        }
        let entries = Int(u16(bytes, eocd + 10))
        let directorySize = UInt64(u32(bytes, eocd + 12))
        let recordedOffset = UInt64(u32(bytes, eocd + 16))
        // 0xFFFFFFFF means the real values are in a zip64 record: only archives past 4 GB use it.
        if directorySize == 0xFFFF_FFFF || recordedOffset == 0xFFFF_FFFF || entries == 0xFFFF {
            return .incomplete("ZIP64 directory is not inspected")
        }
        guard directorySize <= UInt64(maxDirectoryBytes) else {
            return .incomplete("ZIP directory exceeds the inspection budget")
        }
        if entries == 0 && directorySize == 0 {
            // Only an actual empty archive is a verified empty directory. An empty-looking end
            // record appended to data is ambiguous and must not hide the earlier contents.
            return size == 22 + UInt64(u16(bytes, eocd + 20)) ? .directoryChecked
                : .incomplete("Empty ZIP directory follows other data")
        }
        // With data in front, offsets in the zip are short by that much. The directory ends where
        // the end record starts, so its real start is worked out from there.
        let eocdOffset = size - tailLength + UInt64(eocd)
        // Records that can sit between the directory and its end record (a zip64 locator or a
        // signature) move it, so the offset the zip records is tried when that one isn't it.
        var candidates: [UInt64] = []
        if directorySize <= eocdOffset { candidates.append(eocdOffset - directorySize) }
        candidates.append(recordedOffset)
        let readLength = Int(min(directorySize, UInt64(maxDirectoryBytes)))
        var dir: [UInt8] = []
        for offset in candidates where offset <= size && directorySize <= size - offset {
            guard (try? handle.seek(toOffset: offset)) != nil,
                  let data = try? handle.read(upToCount: readLength) else { continue }
            let bytes = [UInt8](data)
            if bytes.count >= 46, u32(bytes, 0) == 0x0201_4B50 { dir = bytes; break }
        }
        var at = 0
        var inspected = 0
        while at + 46 <= dir.count, u32(dir, at) == 0x0201_4B50 {
            let unpacked = u32(dir, at + 24)
            if unpacked == 0xFFFF_FFFF || Int64(unpacked) > limit {
                return .incomplete("ZIP entry exceeds the scan size limit")
            }
            let length = 46 + Int(u16(dir, at + 28)) + Int(u16(dir, at + 30)) + Int(u16(dir, at + 32))
            guard length <= dir.count - at else { return .incomplete("ZIP directory entry is truncated") }
            at += length
            inspected += 1
        }
        guard inspected == entries, at == dir.count, UInt64(dir.count) == directorySize else {
            return .incomplete("ZIP directory could not be fully inspected")
        }
        return .directoryChecked
    }

    private static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | UInt16(b[i + 1]) << 8 }
    private static func u32(_ b: [UInt8], _ i: Int) -> UInt32 {
        UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
    }
}
