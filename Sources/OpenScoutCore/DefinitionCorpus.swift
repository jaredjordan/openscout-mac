import Foundation

/// Which files a new definitions set is tested against before it's installed.
///
/// The test catches a bad update that flags software already on the Mac. Reading every file
/// inside every app can take hours on a Mac with large apps, so that test never finished and
/// no update was installed. The corpus is the programs each app runs: the files directly inside
/// its `Contents/MacOS` folder. See docs/decisions/0005-definitions-test-corpus.md.
public enum DefinitionCorpus {
    /// Caps keep the test bounded whatever is installed. The helper runs at background priority,
    /// where clamscan measured about 200 MB a minute, so 4 GB is roughly 20 minutes.
    public static let maxFiles = 500
    public static let maxTotalBytes: Int64 = 4 * 1024 * 1024 * 1024
    /// Longest one clamscan run over the corpus may take. Past this the test fails and the
    /// update is not installed.
    public static let scanTimeout: TimeInterval = 60 * 60

    public struct Selection: Equatable, Sendable {
        /// Absolute paths in a stable order.
        public var files: [String]
        /// True when a cap left some programs out.
        public var truncated: Bool

        public init(files: [String], truncated: Bool) {
            self.files = files
            self.truncated = truncated
        }
    }

    /// - Parameter applicationDirectories: folders that hold apps, such as `/Applications`.
    ///   Apps one folder down (`/Applications/Utilities`) are included. Symbolic links are
    ///   never followed, so a link in an apps folder can't pull the rest of the disk into the test.
    public static func select(applicationDirectories: [URL],
                              maxFiles: Int = DefinitionCorpus.maxFiles,
                              maxTotalBytes: Int64 = DefinitionCorpus.maxTotalBytes,
                              fileManager: FileManager = .default) -> Selection {
        var files: [String] = []
        var total: Int64 = 0
        var truncated = false
        apps: for app in appBundles(in: applicationDirectories, fileManager: fileManager) {
            let programs = app + "/Contents/MacOS"
            guard kind(of: programs, fileManager) == .typeDirectory else { continue }
            for name in sortedNames(in: programs, fileManager) {
                let path = programs + "/" + name
                guard kind(of: path, fileManager) == .typeRegular else { continue }
                guard files.count < maxFiles else { truncated = true; break apps }
                let size = byteCount(of: path, fileManager)
                // A file that doesn't fit is left out. Smaller ones after it can still go in.
                guard total + size <= maxTotalBytes else { truncated = true; continue }
                files.append(path)
                total += size
            }
        }
        return Selection(files: files, truncated: truncated)
    }

    /// App bundles directly in each folder and one folder down, sorted so the result is stable.
    static func appBundles(in directories: [URL], fileManager: FileManager) -> [String] {
        var bundles: [String] = []
        for directory in directories {
            let root = directory.path
            for name in sortedNames(in: root, fileManager) {
                let path = root + "/" + name
                guard kind(of: path, fileManager) == .typeDirectory else { continue }
                if name.hasSuffix(".app") {
                    bundles.append(path)
                    continue
                }
                for inner in sortedNames(in: path, fileManager) where inner.hasSuffix(".app") {
                    let innerPath = path + "/" + inner
                    if kind(of: innerPath, fileManager) == .typeDirectory { bundles.append(innerPath) }
                }
            }
        }
        return bundles
    }

    private static func sortedNames(in directory: String, _ fileManager: FileManager) -> [String] {
        ((try? fileManager.contentsOfDirectory(atPath: directory)) ?? []).sorted()
    }

    /// The item's own type. A symbolic link reports as a link, never as what it points to.
    private static func kind(of path: String, _ fileManager: FileManager) -> FileAttributeType? {
        (try? fileManager.attributesOfItem(atPath: path))?[.type] as? FileAttributeType
    }

    private static func byteCount(of path: String, _ fileManager: FileManager) -> Int64 {
        fileByteCount(atPath: path, fileManager: fileManager) ?? 0
    }
}
