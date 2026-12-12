import Darwin
import Foundation
import WingwalkHelperCore

func printUsage() {
    let msg = """
    wingwalk-helper — native macOS Menu Bar, ScreenCaptureKit, WKWebView, VideoToolbox, On-Device STT & Process-Group helper

    USAGE:
      wingwalk-helper --help
      wingwalk-helper tray --bridge-url <url> --token-stdin [--parent-pid <pid>]
      wingwalk-helper tray --ipc-socket <0o600-uds-path> [--parent-pid <pid>]
      wingwalk-helper stream [--fps <1..30>] [--max-width <320..3840>] [--ipc-socket <path>] [--parent-pid <pid>]
      wingwalk-helper browser --url <http(s)://...> [--width 1280] [--height 800] [--fps 6] [--visible] [--allow-private-net] [--allow-loopback-port <port>] [--deny-loopback] [--parent-pid <pid>]
      wingwalk-helper studio-window --url <http://127.0.0.1:PORT> [--auth-port <port>] [--title "Wingwalk Studio"] [--parent-pid <pid>]
      wingwalk-helper video-mirror --url <http(s)://...> [--max-width 960] [--fps 15] [--start-ms 0] [--rate 1.0] [--paused] [--seekable] [--allow-private-net] [--deny-loopback] [--parent-pid <pid>]
      wingwalk-helper stt --wav <path> [--locale en-US] [--timeout-secs 18] [--parent-pid <pid>]
      wingwalk-helper exec-pgroup [--grace-ms 250] [--parent-pid <pid>] -- <program> [args...]
    """
    print(msg)
}

func argValue(_ args: [String], _ flag: String) -> String? {
    let limit = args.firstIndex(of: "--") ?? args.count
    let head = args[..<limit]
    guard let idx = head.firstIndex(of: flag), idx + 1 < limit else { return nil }
    return args[idx + 1]
}

func argValues(_ args: [String], _ flag: String) -> [String] {
    let limit = args.firstIndex(of: "--") ?? args.count
    var out: [String] = []
    var i = 0
    while i < limit {
        if args[i] == flag && i + 1 < limit {
            out.append(args[i + 1])
            i += 2
        } else {
            i += 1
        }
    }
    return out
}

func runStt(args: [String]) -> Int32 {
    let wavPath: String
    if let p = argValue(args, "--wav") {
        wavPath = p
    } else if let firstPositional = args.first(where: { !$0.hasPrefix("-") }) {
        wavPath = firstPositional
    } else {
        fputs("wingwalk-helper stt requires --wav <path> [--locale en-US]\n", stderr)
        return 1
    }

    let locale = argValue(args, "--locale") ?? "en-US"
    let timeout = Double(argValue(args, "--timeout-secs") ?? "18") ?? 18.0
    let policy = SpeechTranscriptionPolicy(requireOnDevice: true, timeoutSeconds: timeout)
    let payload = SpeechTranscriber.transcribeFile(
        wavURL: URL(fileURLWithPath: wavPath),
        localeId: locale,
        policy: policy
    )

    let enc = JSONEncoder()
    if let data = try? enc.encode(payload), let jsonStr = String(data: data, encoding: .utf8) {
        print(jsonStr)
    } else {
        print("{\"text\":\"\",\"segments\":[],\"warning\":\"encode error\",\"onDevice\":true}")
    }
    return 0
}

// MARK: - CLI Entry

let allArgs = Array(CommandLine.arguments.dropFirst())
let helperFlagLimit = allArgs.firstIndex(of: "--") ?? allArgs.count
let helperFlagPrefix = allArgs[..<helperFlagLimit]
if allArgs.isEmpty || helperFlagPrefix.contains("--help") || helperFlagPrefix.contains("-h") {
    printUsage()
    exit(0)
}

let subcommand = allArgs[0]
let subArgs = Array(allArgs.dropFirst())
let subFlagLimit = subArgs.firstIndex(of: "--") ?? subArgs.count
let subFlagPrefix = Array(subArgs[..<subFlagLimit])

let resolvedParentPid: pid_t = {
    if let raw = argValue(subFlagPrefix, "--parent-pid"), let parsed = Int32(raw), parsed > 1 {
        return pid_t(parsed)
    }
    return getppid()
}()

// Install parent-PID watchdog for all long-running subcommands (exec-pgroup installs its own group killer).
let globalWatchdog = ParentWatchdog()
if subcommand != "exec-pgroup" && subcommand != "stt" {
    globalWatchdog.start(parentPid: resolvedParentPid) {
        _exit(0)
    }
}

switch subcommand {
case "tray":
    exit(MainActor.assumeIsolated { runTray(args: subArgs, parentPid: resolvedParentPid) })
case "stream":
    exit(runStream(args: subArgs, parentPid: resolvedParentPid))
case "browser":
    exit(MainActor.assumeIsolated { runBrowser(args: subArgs) })
case "studio-window":
    exit(MainActor.assumeIsolated { runStudioWindow(args: subArgs) })
case "video-mirror":
    exit(runVideoMirror(args: subArgs))
case "stt":
    exit(runStt(args: subArgs))
case "exec-pgroup":
    exit(runExecPgroup(args: subArgs, parentPid: resolvedParentPid))
default:
    fputs("unknown subcommand: \(subcommand)\n", stderr)
    printUsage()
    exit(1)
}
