import Darwin
import Foundation

/// Process-group isolated command runner (`exec-pgroup`).
///
/// Establishes a dedicated process group (`pgid == getpid()`), spawns the child directly via
/// argv without a shell, and ensures the entire process group is terminated (`SIGTERM` -> grace
/// -> `SIGKILL`) on signal or parent death so no orphan descendants survive.
func runExecPgroup(args: [String], parentPid: pid_t) -> Int32 {
    guard let sepIdx = args.firstIndex(of: "--"), sepIdx + 1 < args.count else {
        fputs("wingwalk-helper exec-pgroup usage: exec-pgroup [--grace-ms 250] -- <program> [args...]\n", stderr)
        return 2
    }

    let flagArgs = Array(args[0..<sepIdx])
    let graceMs = max(50, min(Int(argValue(flagArgs, "--grace-ms") ?? "250") ?? 250, 5000))
    let cmdArgv = Array(args[(sepIdx + 1)...])
    let program = cmdArgv[0]
    let childArgs = Array(cmdArgv.dropFirst())

    // Become leader of a new process group so killing -pgid reaps all descendants.
    _ = setpgid(0, 0)
    let pgid = getpid()

    let process = Process()
    if program.contains("/") {
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = childArgs
    } else {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = [program] + childArgs
    }
    process.standardInput = FileHandle.standardInput
    process.standardOutput = FileHandle.standardOutput
    process.standardError = FileHandle.standardError

    let terminateGroup: @Sendable () -> Void = {
        // Ignore SIGTERM in ourselves while broadcasting SIGTERM to our entire process group.
        signal(SIGTERM, SIG_IGN)
        _ = kill(-pgid, SIGTERM)
        usleep(useconds_t(graceMs * 1000))
        _ = kill(-pgid, SIGKILL)
        _exit(143)
    }

    let watchdog = ParentWatchdog()
    watchdog.start(parentPid: parentPid, onParentExit: terminateGroup)

    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    let sigQueue = DispatchQueue(label: "io.wingwalk.pgroup-signals")
    let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
    termSrc.setEventHandler(handler: terminateGroup)
    termSrc.resume()
    let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
    intSrc.setEventHandler(handler: terminateGroup)
    intSrc.resume()

    do {
        try process.run()
    } catch {
        fputs("wingwalk-helper exec-pgroup: failed to spawn \(program): \(error.localizedDescription)\n", stderr)
        watchdog.stop()
        return 127
    }

    process.waitUntilExit()
    watchdog.stop()
    termSrc.cancel()
    intSrc.cancel()

    if process.terminationReason == .uncaughtSignal {
        return 128 + process.terminationStatus
    }
    return process.terminationStatus
}
