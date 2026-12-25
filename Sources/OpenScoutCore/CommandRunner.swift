import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public struct CommandResult: Equatable, Sendable {
    public var exitCode: Int32
    public var stdout: String
    public var stderr: String
    public var timedOut: Bool
    /// The run was ended early on request (a scan was stopped or paused), so its output is partial.
    public var interrupted: Bool

    public init(exitCode: Int32, stdout: String, stderr: String = "", timedOut: Bool = false, interrupted: Bool = false) {
        self.exitCode = exitCode
        self.stdout = stdout
        self.stderr = stderr
        self.timedOut = timedOut
        self.interrupted = interrupted
    }
}

/// Runs external tools (clamscan, yara, codesign, spctl). A protocol so tests never touch the system.
public protocol CommandRunner: Sendable {
    func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult
}

public enum CommandError: Error, Equatable {
    case notExecutable(String)
}

/// Runs a real process. Arguments are passed as an array, never through a shell,
/// so file names can't inject commands.
public struct ProcessCommandRunner: CommandRunner {
    /// Hard cap on captured output, so a misbehaving tool can't exhaust memory.
    public static let maxOutputBytes = 4 * 1024 * 1024

    /// Asked about once a second while a tool runs. True ends the tool early.
    private let shouldInterrupt: (@Sendable () -> Bool)?

    public init(shouldInterrupt: (@Sendable () -> Bool)? = nil) { self.shouldInterrupt = shouldInterrupt }

    public func run(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
        // A scan makes many runs inside one block on a queue. runOnce closes its own pipes, and the
        // pool also frees what Foundation keeps for each run before the block ends.
        #if canImport(ObjectiveC)
        return autoreleasepool { runOnce(executable, arguments, timeout: timeout) }
        #else
        return runOnce(executable, arguments, timeout: timeout)
        #endif
    }

    private func runOnce(_ executable: String, _ arguments: [String], timeout: TimeInterval) -> CommandResult {
        guard FileManager.default.isExecutableFile(atPath: executable) else {
            return CommandResult(exitCode: 127, stdout: "", stderr: "not executable: \(executable)")
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let out = Pipe()
        let err = Pipe()
        process.standardOutput = out
        process.standardError = err
        // Close this side of both pipes on every way out, including a failed start, a timeout and a
        // stop. Linux has no autorelease pool, so without this two files stayed open for every run.
        defer {
            out.fileHandleForReading.readabilityHandler = nil
            err.fileHandleForReading.readabilityHandler = nil
            try? out.fileHandleForReading.close()
            try? err.fileHandleForReading.close()
        }

        let outCollector = OutputCollector(limit: Self.maxOutputBytes)
        let errCollector = OutputCollector(limit: Self.maxOutputBytes)
        out.fileHandleForReading.readabilityHandler = { outCollector.append($0.availableData) }
        err.fileHandleForReading.readabilityHandler = { errCollector.append($0.availableData) }

        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        do {
            try process.run()
        } catch {
            return CommandResult(exitCode: 126, stdout: "", stderr: "\(error)")
        }
        var timedOut = false
        var interrupted = false
        let deadline = DispatchTime.now() + timeout
        while finished.wait(timeout: shouldInterrupt == nil ? deadline : min(deadline, .now() + 1)) == .timedOut {
            if shouldInterrupt?() == true { interrupted = true } else if .now() >= deadline { timedOut = true } else { continue }
            process.terminate()
            if finished.wait(timeout: .now() + 5) == .timedOut {
                // The tool ignored SIGTERM. Kill it so it can't hold the helper's queue.
                kill(process.processIdentifier, SIGKILL)
                _ = finished.wait(timeout: .now() + 2)
            }
            break
        }
        out.fileHandleForReading.readabilityHandler = nil
        err.fileHandleForReading.readabilityHandler = nil
        if !timedOut && !interrupted {
            // Only read to the end when the process exited normally. Otherwise a
            // grandchild could still hold the pipe open and block this read forever.
            outCollector.append(out.fileHandleForReading.readDataToEndOfFile())
            errCollector.append(err.fileHandleForReading.readDataToEndOfFile())
        }
        return CommandResult(exitCode: timedOut || interrupted ? -1 : process.terminationStatus,
                             stdout: outCollector.string,
                             stderr: errCollector.string,
                             timedOut: timedOut,
                             interrupted: interrupted)
    }
}

final class OutputCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()
    private let limit: Int

    init(limit: Int) { self.limit = limit }

    func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        let room = limit - data.count
        if room > 0 { data.append(chunk.prefix(room)) }
    }

    var string: String {
        lock.lock()
        defer { lock.unlock() }
        return String(decoding: data, as: UTF8.self)
    }
}
