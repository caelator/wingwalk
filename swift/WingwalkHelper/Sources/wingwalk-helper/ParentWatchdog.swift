import Darwin
import Foundation

/// Monitors the parent process and triggers deterministic termination within <= 500 ms if the parent dies.
final class ParentWatchdog: @unchecked Sendable {
    private let queue = DispatchQueue(label: "io.wingwalk.parent-watchdog", qos: .utility)
    private var procSource: DispatchSourceProcess?
    private var pollTimer: DispatchSourceTimer?
    private let lock = NSLock()
    private var stopped = false

    func start(parentPid: pid_t, onParentExit: @escaping @Sendable () -> Void) {
        guard parentPid > 1 else { return }

        // Immediate race check in case parent already exited before watchdog installed.
        if kill(parentPid, 0) != 0 && errno == ESRCH {
            onParentExit()
            return
        }

        let source = DispatchSource.makeProcessSource(
            identifier: parentPid,
            eventMask: .exit,
            queue: queue
        )
        source.setEventHandler { [weak self] in
            self?.triggerOnce(onParentExit)
        }
        source.resume()

        // Secondary 100 ms fallback poll guards against reparenting to PID 1 before kqueue attach.
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(100), repeating: .milliseconds(100))
        timer.setEventHandler { [weak self] in
            let currentPpid = getppid()
            if currentPpid == 1 || (kill(parentPid, 0) != 0 && errno == ESRCH) {
                self?.triggerOnce(onParentExit)
            }
        }
        timer.resume()

        lock.lock()
        procSource = source
        pollTimer = timer
        lock.unlock()
    }

    func stop() {
        lock.lock()
        stopped = true
        let src = procSource
        let tmr = pollTimer
        procSource = nil
        pollTimer = nil
        lock.unlock()
        src?.cancel()
        tmr?.cancel()
    }

    private func triggerOnce(_ handler: @Sendable () -> Void) {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        let src = procSource
        let tmr = pollTimer
        procSource = nil
        pollTimer = nil
        lock.unlock()
        src?.cancel()
        tmr?.cancel()
        handler()
    }
}
