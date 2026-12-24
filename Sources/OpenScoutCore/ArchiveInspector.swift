import Foundation

/// Reads a zip file's directory, never its contents, to find entries too large for ClamAV to
/// scan fully. ClamAV 1.5 scans only the first part of such an entry and reports nothing, so
/// without this an archive like that would read as clean.
public enum ArchiveInspector {
    /// The most of a zip's directory that's read, so a hostile archive can't make this slow.
    static let maxDirectoryBytes = 32 * 1024 * 1024

    /// True when `path` is a zip with an entry larger than `limit` bytes once unpacked, or one
    /// whose size is recorded in the zip64 form (which only entries past 4 GB need).
    public static func hasEntry(atPath path: String, largerThan limit: Int64) -> Bool {
        guard let handle = FileHandle(forReadingAtPath: path) else { return false }
        defer { try? handle.close() }
        // The directory is found from the end, the way ClamAV and unzip do, so a zip with other
        // data in front of it (a self-extracting archive, or padding) is still read.
        guard let size = try? handle.seekToEnd(), size >= 22 else { return false }
        // The end-of-directory record sits in the last 22 bytes plus an optional comment. Every
        // scanned file comes through here, so the last 22 bytes are read first, and the longer
        // search for a zip with a comment is only done for files that look like zips.
        let signature = Data([0x50, 0x4B, 0x05, 0x06])
        var tailLength: UInt64 = 22
        guard (try? handle.seek(toOffset: size - 22)) != nil,
              var tail = try? handle.read(upToCount: 22), tail.count == 22 else { return false }
        if tail.prefix(4) != signature {
            guard size > 22, looksLikeZip(path: path, handle: handle) else { return false }
            tailLength = min(size, 22 + 65_535)
            guard (try? handle.seek(toOffset: size - tailLength)) != nil,
                  let longer = try? handle.read(upToCount: Int(tailLength)), longer.count >= 22 else { return false }
            tail = longer
        }
        guard let found = tail.subdata(in: 0..<(tail.count - 18)).range(of: signature, options: .backwards)
        else { return false }
        let bytes = [UInt8](tail)
        let eocd = found.lowerBound
        let directorySize = UInt64(u32(bytes, eocd + 12))
        let recordedOffset = UInt64(u32(bytes, eocd + 16))
        // 0xFFFFFFFF means the real values are in a zip64 record: only archives past 4 GB use it.
        if directorySize == 0xFFFF_FFFF || recordedOffset == 0xFFFF_FFFF { return true }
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
        while at + 46 <= dir.count, u32(dir, at) == 0x0201_4B50 {
            let unpacked = u32(dir, at + 24)
            if unpacked == 0xFFFF_FFFF || Int64(unpacked) > limit { return true }
            at += 46 + Int(u16(dir, at + 28)) + Int(u16(dir, at + 30)) + Int(u16(dir, at + 32))
        }
        return false
    }

    static let zipExtensions: Set<String> = [
        "zip", "jar", "war", "ear", "apk", "aab", "aar", "ipa", "xpi", "crx", "epub", "nupkg", "whl",
        "docx", "xlsx", "pptx", "odt", "ods", "odp", "vsix", "appx", "msix",
    ]

    private static func looksLikeZip(path: String, handle: FileHandle) -> Bool {
        if zipExtensions.contains(URL(fileURLWithPath: path).pathExtension.lowercased()) { return true }
        guard (try? handle.seek(toOffset: 0)) != nil, let head = try? handle.read(upToCount: 2) else { return false }
        return head == Data([0x50, 0x4B])
    }

    private static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) | UInt16(b[i + 1]) << 8 }
    private static func u32(_ b: [UInt8], _ i: Int) -> UInt32 {
        UInt32(b[i]) | UInt32(b[i + 1]) << 8 | UInt32(b[i + 2]) << 16 | UInt32(b[i + 3]) << 24
    }
}
