import CoreImage
import CoreMedia
import CoreVideo
import Darwin
import Foundation
import ImageIO
import ScreenCaptureKit
import UniformTypeIdentifiers
import WingwalkHelperCore

enum FrameSinkTransport: @unchecked Sendable {
    case stdoutWwframe
    case wwp2Uds(fd: Int32)
}

final class CoalescingFrameEmitter: @unchecked Sendable {
    private let transport: FrameSinkTransport
    private let ciContext = CIContext(options: [.useSoftwareRenderer: false])
    private let maxWidth: Int
    private let lock = NSLock()
    private var pendingPixelBuffer: CVPixelBuffer?
    private var draining = false
    private var seq: UInt64 = 0
    private let encodeQueue = DispatchQueue(label: "io.wingwalk.stream-encode", qos: .userInitiated)

    init(transport: FrameSinkTransport, maxWidth: Int) {
        self.transport = transport
        self.maxWidth = maxWidth
    }

    func submit(pixelBuffer: CVPixelBuffer) {
        lock.lock()
        pendingPixelBuffer = pixelBuffer
        let shouldStart = !draining
        if shouldStart { draining = true }
        lock.unlock()

        if shouldStart {
            encodeQueue.async { [weak self] in
                self?.drainLoop()
            }
        }
    }

    private func drainLoop() {
        while true {
            lock.lock()
            guard let pb = pendingPixelBuffer else {
                draining = false
                lock.unlock()
                return
            }
            pendingPixelBuffer = nil
            seq &+= 1
            let currentSeq = seq
            lock.unlock()

            guard let jpeg = encodePixelBufferJpeg(pb, ciContext: ciContext, maxWidth: maxWidth) else {
                continue
            }
            if !emit(jpeg: jpeg, seq: currentSeq) {
                exit(0)
            }
        }
    }

    private func emit(jpeg: Data, seq: UInt64) -> Bool {
        switch transport {
        case .stdoutWwframe:
            let header = "WWFRAME \(jpeg.count)\n"
            guard let hData = header.data(using: .utf8) else { return false }
            let out = FileHandle.standardOutput
            do {
                try out.write(contentsOf: hData)
                try out.write(contentsOf: jpeg)
                return true
            } catch {
                return false
            }
        case .wwp2Uds(let fd):
            let frame = Wwp2Frame(opcode: .videoFrame, seq: seq, payload: jpeg)
            do {
                try Wwp2UnixSocket.writeFrame(fd: fd, frame: frame)
                return true
            } catch {
                return false
            }
        }
    }
}

final class ScreenStreamOutput: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private let emitter: CoalescingFrameEmitter
    private let onStopped: @Sendable () -> Void

    init(emitter: CoalescingFrameEmitter, onStopped: @escaping @Sendable () -> Void) {
        self.emitter = emitter
        self.onStopped = onStopped
    }

    func stream(
        _ stream: SCStream,
        didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
        of type: SCStreamOutputType
    ) {
        guard type == .screen,
              CMSampleBufferIsValid(sampleBuffer),
              let pb = CMSampleBufferGetImageBuffer(sampleBuffer)
        else { return }
        emitter.submit(pixelBuffer: pb)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        fputs("wingwalk-helper stream stopped: \(error.localizedDescription)\n", stderr)
        onStopped()
    }
}

func encodePixelBufferJpeg(_ pixelBuffer: CVPixelBuffer, ciContext: CIContext, maxWidth: Int) -> Data? {
    let w = CVPixelBufferGetWidth(pixelBuffer)
    let h = CVPixelBufferGetHeight(pixelBuffer)
    guard w > 0, h > 0 else { return nil }
    var ciImage = CIImage(cvPixelBuffer: pixelBuffer)
    if maxWidth > 0 && w > maxWidth {
        let scale = CGFloat(maxWidth) / CGFloat(w)
        ciImage = ciImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
    }
    let extent = ciImage.extent.integral
    guard extent.width > 0, extent.height > 0,
          let cgImage = ciContext.createCGImage(ciImage, from: extent)
    else { return nil }

    let data = NSMutableData()
    guard let dest = CGImageDestinationCreateWithData(
        data,
        UTType.jpeg.identifier as CFString,
        1,
        nil
    ) else { return nil }
    let opts: [CFString: Any] = [kCGImageDestinationLossyCompressionQuality: 0.72]
    CGImageDestinationAddImage(dest, cgImage, opts as CFDictionary)
    guard CGImageDestinationFinalize(dest) else { return nil }
    return data as Data
}

func streamScreenCaptureKit(fps: Int, maxWidth: Int, transport: FrameSinkTransport) async -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    do {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let display = content.displays.first else {
            fputs("wingwalk-helper stream: no active display found\n", stderr)
            return 1
        }

        let clampedFps = max(1, min(fps, 30))
        let clampedW = max(320, min(maxWidth, 3840))
        let dstW = min(display.width, clampedW)
        let dstH = max(2, Int((Double(display.height) * (Double(dstW) / Double(max(display.width, 1)))).rounded()))

        let filter = SCContentFilter(display: display, excludingWindows: [])
        let cfg = SCStreamConfiguration()
        cfg.width = dstW
        cfg.height = dstH
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(clampedFps))
        cfg.queueDepth = 3
        cfg.showsCursor = true
        cfg.pixelFormat = kCVPixelFormatType_32BGRA

        let stopSem = DispatchSemaphore(value: 0)
        let emitter = CoalescingFrameEmitter(transport: transport, maxWidth: clampedW)
        let output = ScreenStreamOutput(emitter: emitter) {
            stopSem.signal()
        }

        let stream = SCStream(filter: filter, configuration: cfg, delegate: output)
        let captureQueue = DispatchQueue(label: "io.wingwalk.sck-capture", qos: .userInitiated)
        try stream.addStreamOutput(output, type: .screen, sampleHandlerQueue: captureQueue)
        try await stream.startCapture()

        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            DispatchQueue.global(qos: .utility).async {
                stopSem.wait()
                cont.resume()
            }
        }
        try? await stream.stopCapture()
        return 0
    } catch {
        fputs("wingwalk-helper stream error: \(error)\n", stderr)
        return 1
    }
}

func runStream(args: [String], parentPid: pid_t) -> Int32 {
    let fps = Int(argValue(args, "--fps") ?? "10") ?? 10
    let maxWidth = Int(argValue(args, "--max-width") ?? "1440") ?? 1440

    let transport: FrameSinkTransport
    if let sockPath = argValue(args, "--ipc-socket") {
        do {
            let expectedPid: pid_t? = parentPid > 1 ? parentPid : nil
            let fd = try Wwp2UnixSocket.connectVerified(
                path: sockPath,
                expectedUid: getuid(),
                expectedPid: expectedPid
            )
            transport = .wwp2Uds(fd: fd)
        } catch {
            fputs("wingwalk-helper stream: UDS handshake failed: \(error)\n", stderr)
            return 1
        }
    } else {
        transport = .stdoutWwframe
    }

    let sem = DispatchSemaphore(value: 0)
    final class ExitBox: @unchecked Sendable { var code: Int32 = 0 }
    let box = ExitBox()
    Task {
        box.code = await streamScreenCaptureKit(fps: fps, maxWidth: maxWidth, transport: transport)
        sem.signal()
    }
    sem.wait()
    return box.code
}
