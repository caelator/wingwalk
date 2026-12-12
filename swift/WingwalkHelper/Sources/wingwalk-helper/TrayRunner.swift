import AppKit
import Carbon
import Darwin
import Foundation
import WingwalkHelperCore

enum TrayTransport: @unchecked Sendable {
    case http(bridgeURL: URL, token: String)
    case wwp2Uds(fd: Int32)
}

@MainActor
final class WingwalkTrayController: NSObject, NSApplicationDelegate {
    private let transport: TrayTransport
    private let ipcQueue = DispatchQueue(label: "io.wingwalk.tray-ipc", qos: .userInitiated)
    private let seqLock = NSLock()
    private var nextSeq: UInt64 = 1
    var statusItem: NSStatusItem?
    var hotKeyRefs: [EventHotKeyRef?] = []

    init(transport: TrayTransport) {
        self.transport = transport
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = item.button {
            if let img = NSImage(systemSymbolName: "airplane", accessibilityDescription: "Wingwalk") {
                img.isTemplate = true
                btn.image = img
            } else {
                btn.title = "WW"
            }
            btn.toolTip = "Wingwalk — Live App Repair"
        }

        let menu = NSMenu()
        menu.addItem(makeItem("Open Wingwalk", action: #selector(onOpen), key: ""))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(makeItem("Capture Screen Region  (⌘⇧⌥W)", action: #selector(onCapture), key: ""))
        menu.addItem(makeItem("Toggle Watch Me  (⌘⇧⌥R)", action: #selector(onWatch), key: ""))
        menu.addItem(makeItem("Remote Live View", action: #selector(onLiveView), key: ""))
        menu.addItem(makeItem("Clean & Consolidate", action: #selector(onClean), key: ""))
        menu.addItem(NSMenuItem.separator())
        menu.addItem(makeItem("Quit Wingwalk Tray", action: #selector(onQuit), key: "q"))
        item.menu = menu
        self.statusItem = item

        registerGlobalHotkeys()
    }

    private func makeItem(_ title: String, action: Selector, key: String) -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.target = self
        return item
    }

    @objc func onOpen() { sendTrigger("open") }
    @objc func onCapture() { sendTrigger("capture") }
    @objc func onWatch() { sendTrigger("watch") }
    @objc func onLiveView() { sendTrigger("live_view") }
    @objc func onClean() { sendTrigger("clean") }
    @objc func onQuit() {
        sendTrigger("quit")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
            NSApp.terminate(nil)
        }
    }

    func sendTrigger(_ action: String) {
        switch transport {
        case .http(let bridgeURL, let token):
            let endpoint = bridgeURL.appendingPathComponent("api/desktop/trigger")
            var req = URLRequest(url: endpoint)
            req.httpMethod = "POST"
            req.timeoutInterval = 5.0
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            req.httpBody = try? JSONSerialization.data(withJSONObject: ["action": action])
            URLSession.shared.dataTask(with: req) { _, resp, err in
                if let err {
                    fputs("wingwalk-helper tray: HTTP trigger '\(action)' failed: \(err.localizedDescription)\n", stderr)
                } else if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                    fputs("wingwalk-helper tray: HTTP trigger '\(action)' returned status \(http.statusCode)\n", stderr)
                }
            }.resume()
        case .wwp2Uds(let fd):
            seqLock.lock()
            let seq = nextSeq
            nextSeq &+= 1
            seqLock.unlock()
            guard let payload = try? JSONSerialization.data(withJSONObject: ["action": action]) else { return }
            let frame = Wwp2Frame(opcode: .trayTrigger, seq: seq, payload: payload)
            // Never block @MainActor on Darwin.write(); dispatch sequentially onto dedicated IPC queue.
            ipcQueue.async {
                do {
                    try Wwp2UnixSocket.writeFrame(fd: fd, frame: frame)
                } catch {
                    fputs("wingwalk-helper tray: UDS trigger '\(action)' write failed: \(error)\n", stderr)
                }
            }
        }
    }

    private func registerGlobalHotkeys() {
        var eventSpec = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )
        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        let installStatus = InstallEventHandler(
            GetApplicationEventTarget(),
            { _, eventRef, userData -> OSStatus in
                guard let userData, let eventRef else { return noErr }
                let controller = Unmanaged<WingwalkTrayController>.fromOpaque(userData).takeUnretainedValue()
                var hkID = EventHotKeyID()
                let status = GetEventParameter(
                    eventRef,
                    EventParamName(kEventParamDirectObject),
                    EventParamType(typeEventHotKeyID),
                    nil,
                    MemoryLayout<EventHotKeyID>.size,
                    nil,
                    &hkID
                )
                if status == noErr {
                    let id = hkID.id
                    MainActor.assumeIsolated {
                        if id == 1 {
                            controller.sendTrigger("capture")
                        } else if id == 2 {
                            controller.sendTrigger("watch")
                        }
                    }
                }
                return noErr
            },
            1,
            &eventSpec,
            selfPtr,
            nil
        )
        if installStatus != noErr {
            fputs("wingwalk-helper tray: InstallEventHandler failed (OSStatus=\(installStatus))\n", stderr)
        }

        let mods = UInt32(cmdKey | shiftKey | optionKey)
        var ref1: EventHotKeyRef?
        let id1 = EventHotKeyID(signature: 0x57574B31, id: 1)
        let rc1 = RegisterEventHotKey(UInt32(kVK_ANSI_W), mods, id1, GetApplicationEventTarget(), 0, &ref1)
        if rc1 != noErr {
            fputs("wingwalk-helper tray: RegisterEventHotKey(Cmd+Shift+Opt+W) failed (OSStatus=\(rc1))\n", stderr)
        }
        hotKeyRefs.append(ref1)

        var ref2: EventHotKeyRef?
        let id2 = EventHotKeyID(signature: 0x57574B32, id: 2)
        let rc2 = RegisterEventHotKey(UInt32(kVK_ANSI_R), mods, id2, GetApplicationEventTarget(), 0, &ref2)
        if rc2 != noErr {
            fputs("wingwalk-helper tray: RegisterEventHotKey(Cmd+Shift+Opt+R) failed (OSStatus=\(rc2))\n", stderr)
        }
        hotKeyRefs.append(ref2)
    }
}

@MainActor
func runTray(args: [String], parentPid: pid_t) -> Int32 {
    // Reject CLI --token explicitly so bearer secrets never leak via argv / ps aux.
    if args.contains("--token") {
        fputs("wingwalk-helper tray: --token in argv is forbidden; pass --token-stdin or --ipc-socket <path>\n", stderr)
        return 2
    }

    let transport: TrayTransport
    if let sockPath = argValue(args, "--ipc-socket") {
        do {
            let expectedPid: pid_t? = parentPid > 1 ? parentPid : nil
            let fd = try Wwp2UnixSocket.connectVerified(
                path: sockPath,
                expectedUid: getuid(),
                expectedPid: expectedPid
            )
            let hello = Wwp2Frame(
                opcode: .hello,
                seq: 0,
                payload: Data("{\"role\":\"tray\",\"pid\":\(getpid())}".utf8)
            )
            try Wwp2UnixSocket.writeFrame(fd: fd, frame: hello)
            transport = .wwp2Uds(fd: fd)
        } catch {
            fputs("wingwalk-helper tray: UDS handshake failed: \(error)\n", stderr)
            return 1
        }
    } else {
        guard let urlStr = argValue(args, "--bridge-url"),
              args.contains("--token-stdin")
        else {
            fputs("wingwalk-helper tray requires --ipc-socket <path> OR (--bridge-url <url> --token-stdin)\n", stderr)
            return 1
        }
        let bridgePolicy = StudioWindowPolicy()
        if case .block(let reason) = bridgePolicy.evaluate(urlString: urlStr, isMainFrame: true) {
            fputs("wingwalk-helper tray rejected non-loopback --bridge-url: \(reason)\n", stderr)
            return 2
        }
        guard let url = URL(string: urlStr.trimmingCharacters(in: .whitespacesAndNewlines)),
              let line = readLine(strippingNewline: true)
        else {
            fputs("wingwalk-helper tray: malformed --bridge-url or missing token on stdin\n", stderr)
            return 1
        }
        let token = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !token.isEmpty else {
            fputs("wingwalk-helper tray: empty token on stdin\n", stderr)
            return 1
        }
        transport = .http(bridgeURL: url, token: token)
    }

    let app = NSApplication.shared
    let delegate = WingwalkTrayController(transport: transport)
    app.delegate = delegate
    withExtendedLifetime(delegate) {
        app.run()
    }
    return 0
}
