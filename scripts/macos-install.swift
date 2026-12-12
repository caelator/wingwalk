// Staged files are copied beside each destination before the first change.
// macOS RENAME_SWAP keeps the old inode reachable throughout the replacement.
// A private intent file permits rollback after an interrupted companion update.
import Darwin
import Foundation

struct InstallError: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

let fm = FileManager.default

func systemFailure(_ path: String) -> InstallError {
    InstallError("\(path): \(String(cString: strerror(errno)))")
}

func syncPath(_ path: String) throws {
    let fd = open(path, O_RDONLY | O_NOFOLLOW)
    guard fd >= 0 else { throw systemFailure(path) }
    defer { close(fd) }
    guard fsync(fd) == 0 else { throw systemFailure(path) }
}

func inode(_ path: String) throws -> UInt64? {
    var info = stat()
    if lstat(path, &info) != 0 {
        if errno == ENOENT { return nil }
        throw systemFailure(path)
    }
    let kind = info.st_mode & S_IFMT
    guard kind == S_IFREG || kind == S_IFDIR else {
        throw InstallError("Refusing symlink or special file at \(path)")
    }
    return info.st_ino
}

struct Replacement: Codable {
    let destination: String
    let token: UUID
    let previous: UInt64?
    let candidate: UInt64

    var parent: String { (destination as NSString).deletingLastPathComponent }
    var staged: String { Self.pendingPath(destination, token) }

    static func pendingPath(_ target: String, _ id: UUID) -> String {
        (target as NSString).deletingLastPathComponent + "/.wingwalk-swap-" + id.uuidString
    }

    init(source: String, target: String) throws {
        let token = UUID()
        let path = Self.pendingPath(target, token)
        let old = try inode(target)
        guard let sourceInode = try inode(source), sourceInode != old else {
            throw InstallError("Missing or duplicate candidate \(source)")
        }
        guard target.hasPrefix("/"), ["Wingwalk.app", "Wingwalk.app.prev", "wingwalk", "wingwalk-app",
                "wingwalk-nmh", "com.walkthewing.wingwalk.json"].contains((target as NSString).lastPathComponent)
        else { throw InstallError("Unexpected install target \(target)") }
        var sourceDir: ObjCBool = false
        var targetDir: ObjCBool = false
        _ = fm.fileExists(atPath: source, isDirectory: &sourceDir)
        if fm.fileExists(atPath: target, isDirectory: &targetDir), sourceDir.boolValue != targetDir.boolValue {
            throw InstallError("Type mismatch for \(target)")
        }
        try fm.copyItem(atPath: source, toPath: path)
        guard let new = try inode(path) else { throw InstallError("Staged file missing at \(path)") }
        destination = target
        self.token = token
        previous = old
        candidate = new
        try syncPath(path)
        try syncPath(parent)
    }

    func change(rollback: Bool) throws {
        let live = try inode(destination)
        if rollback && live == previous { return }
        guard live == (rollback ? candidate : previous),
              try inode(staged) == (rollback ? previous : candidate) else {
            throw InstallError("Concurrent edit at \(destination), preserving both copies for recovery")
        }
        let from = rollback ? destination : staged
        let to = rollback ? staged : destination
        let flags = previous == nil ? RENAME_EXCL : RENAME_SWAP
        guard renamex_np(from, to, UInt32(flags)) == 0 else { throw systemFailure(destination) }
        try syncPath(parent)
    }

    func cleanup(rollback: Bool) {
        guard let expected = rollback ? candidate : previous,
              (try? inode(staged)) == expected else { return }
        try? fm.removeItem(atPath: staged)
    }
}

func complete(_ plan: [Replacement], marker: String, rollback: Bool) throws {
    if rollback {
        for item in plan.reversed() { try item.change(rollback: true) }
    }
    try fm.removeItem(atPath: marker)
    try syncPath((marker as NSString).deletingLastPathComponent)
    for item in plan { item.cleanup(rollback: rollback) }
}

func install(_ args: [String]) throws {
    guard args.count >= 2, args.count % 2 == 0,
          (args[0] == "--recover" && args.count == 2) || (args[0] == "--install" && args.count >= 4)
    else { throw InstallError("Expected --recover directory or --install directory source destination [...]") }
    let base = args[1]
    let lock = open(base + "/.wingwalk-install.lock", O_RDWR | O_CREAT | O_NOFOLLOW | O_EXLOCK | O_NONBLOCK, 0o600)
    guard lock >= 0 else { throw systemFailure("Cannot lock \(base)") }
    defer { close(lock) }
    let marker = base + "/.wingwalk-install.json"
    if try inode(marker) != nil {
        let attrs = try fm.attributesOfItem(atPath: marker)
        guard (attrs[.ownerAccountID] as? NSNumber)?.uint32Value == getuid(),
              (attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600 else {
            throw InstallError("Refusing untrusted install record at \(marker)")
        }
        let plan = try JSONDecoder().decode([Replacement].self, from: Data(contentsOf: URL(fileURLWithPath: marker)))
        try complete(plan, marker: marker, rollback: true)
        print("Restored interrupted Wingwalk installation.")
    }
    if args[0] == "--recover" { return }
    let bundle = base + "/Wingwalk.app"
    guard args.last == bundle else { throw InstallError("App must be installed last") }
    var plan: [Replacement] = []
    do {
        if try inode(bundle) != nil {
            plan.append(try Replacement(source: bundle, target: bundle + ".prev"))
        }
        for i in stride(from: 2, to: args.count, by: 2) {
            plan.append(try Replacement(source: args[i], target: args[i+1]))
        }
        let previousMask = umask(0o077)
        defer { umask(previousMask) }
        try JSONEncoder().encode(plan).write(to: URL(fileURLWithPath: marker), options: .atomic)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: marker)
        try syncPath(marker)
        try syncPath(base)
    } catch {
        if !fm.fileExists(atPath: marker) {
            for item in plan { item.cleanup(rollback: true) }
        }
        throw error
    }
    do {
        for item in plan {
            try item.change(rollback: false)
            #if INSTALL_FIXTURE
            let name = (item.destination as NSString).lastPathComponent
            if ProcessInfo.processInfo.environment["STOP_AFTER"] == name { _exit(70) }
            if ProcessInfo.processInfo.environment["FAIL_AFTER"] == name { throw InstallError("Fixture failure") }
            #endif
        }
    } catch {
        try complete(plan, marker: marker, rollback: true)
        throw error
    }
    try complete(plan, marker: marker, rollback: false)
}

do {
    try install(Array(CommandLine.arguments.dropFirst()))
} catch {
    FileHandle.standardError.write(Data("Installation error: \(error)\n".utf8))
    exit(1)
}
