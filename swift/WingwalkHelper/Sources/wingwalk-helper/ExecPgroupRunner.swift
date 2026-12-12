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
    let pgidOk = setpgid(0, 0) == 0
    let pgid = pgidOk ? getpid() : getpgrp()

    let process = Process()
    if program.contains("/") {
        process.executableURL = URL(fileURLWithPath: program)
        process.arguments = childArgs
    } else {
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        // Use `--` so programs starting with `-` or containing `=` cannot inject env options/vars.
        process.arguments = ["--", program] + childArgs
    }
    process.standardInput = FileHandle.standardInput
    process.standardOutput = FileHandle.standardOutput
    process.standardError = FileHandle.standardError

    // Keep default SIGTERM/SIGINT disposition across posix_spawn/execve so the child NEVER
    // inherits SIG_IGN and can exit gracefully on `kill(-pgid, SIGTERM)`.
    signal(SIGTERM, SIG_DFL)
    signal(SIGINT, SIG_DFL)

    do {
        try process.run()
    } catch {
        fputs("wingwalk-helper exec-pgroup: failed to spawn \(program): \(error.localizedDescription)\n", stderr)
        return 127
    }

    let childPid = process.processIdentifier
    let terminateGroup: @Sendable () -> Void = {
        signal(SIGTERM, SIG_IGN)
        if pgidOk {
            _ = kill(-pgid, SIGTERM)
        } else {
            _ = kill(childPid, SIGTERM)
        }
        usleep(useconds_t(graceMs * 1000))
        if pgidOk {
            _ = kill(-pgid, SIGKILL)
        } else {
            _ = kill(childPid, SIGKILL)
        }
        _exit(143)
    }

    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    let sigQueue = DispatchQueue(label: "io.wingwalk.pgroup-signals")
    let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: sigQueue)
    termSrc.setEventHandler(handler: terminateGroup)
    termSrc.resume()
    let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: sigQueue)
    intSrc.setEventHandler(handler: terminateGroup)
    intSrc.resume()

    let watchdog = ParentWatchdog()
    watchdog.start(parentPid: parentPid, onParentExit: terminateGroup)

    process.waitUntilExit()
    watchdog.stop()
    termSrc.cancel()
    intSrc.cancel()

    // Gently notify any detached grandchildren still remaining in our dedicated process group.
    if pgidOk {
        _ = kill(-pgid, SIGTERM)
    }

    if process.terminationReason == .uncaughtSignal {
        return 128 + process.terminationStatus
    }
    return process.terminationStatus
}
