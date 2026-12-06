import AVFoundation
import CoreImage
import CoreMedia
import CoreVideo
import Darwin
import Foundation
import VideoToolbox
import WingwalkHelperCore

private let videoStdoutQueue = DispatchQueue(label: "io.wingwalk.video-stdout")

private func emitVideoFrame(_ jpeg: Data) {
    videoStdoutQueue.sync {
        let header = "WWFRAME \(jpeg.count)\n"
        guard let hData = header.data(using: .utf8) else { return }
        let out = FileHandle.standardOutput
        do {
            try out.write(contentsOf: hData)
            try out.write(contentsOf: jpeg)
        } catch {
            exit(0)
        }
    }
}

private func monotonicSeconds() -> Double {
    Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000.0
}

private final class VideoMirrorControl: @unchecked Sendable {
    let lock = NSLock()
    let cond = NSCondition()
    var paused: Bool
    var rate: Double
    var stopped: Bool = false
    var pendingSeekMs: Int64?
    var rateOrResumeEpoch: UInt64 = 0

    init(paused: Bool, rate: Double) {
        self.paused = paused
        self.rate = max(0.5, min(4.0, rate))
    }

    func snapshot() -> (paused: Bool, rate: Double, stopped: Bool, epoch: UInt64) {
        lock.lock()
        defer { lock.unlock() }
        return (paused, rate, stopped, rateOrResumeEpoch)
    }

    func takePendingSeek() -> Int64? {
        lock.lock()
        defer { lock.unlock() }
        let val = pendingSeekMs
        pendingSeekMs = nil
        return val
    }

    func applyCommand(_ dict: [String: Any]) {
        guard let cmd = dict["cmd"] as? String else { return }
        cond.lock()
        lock.lock()
        switch cmd {
        case "pause":
            if !paused {
                paused = true
                rateOrResumeEpoch &+= 1
            }
        case "resume":
            if paused {
                paused = false
                rateOrResumeEpoch &+= 1
            }
        case "rate":
            if let r = dict["rate"] as? Double {
                let clamped = max(0.5, min(4.0, r))
                if abs(clamped - rate) > 0.01 {
                    rate = clamped
                    rateOrResumeEpoch &+= 1
                }
            }
        case "seek":
            if let ms = dict["pos_ms"] as? NSNumber {
                pendingSeekMs = ms.int64Value
                rateOrResumeEpoch &+= 1
            }
        case "stop":
            stopped = true
        default:
            break
        }
        lock.unlock()
        cond.broadcast()
        cond.unlock()
    }

    func markStopped() {
        cond.lock()
        lock.lock()
        stopped = true
        lock.unlock()
        cond.broadcast()
        cond.unlock()
    }
}

private func startVideoMirrorStdinLoop(
    control: VideoMirrorControl,
    onCommand: (@Sendable () -> Void)? = nil
) {
    DispatchQueue.global(qos: .userInitiated).async {
        while let line = readLine(strippingNewline: true) {
            guard let data = line.data(using: .utf8),
                  let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            else { continue }
            control.applyCommand(dict)
            onCommand?()
            if control.snapshot().stopped {
                exit(0)
            }
        }
        control.markStopped()
        onCommand?()
        exit(0)
    }
}

private final class FragmentedMp4MirrorSession: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let url: URL
    private let maxWidth: Int
    private let targetFps: Int
    private let control: VideoMirrorControl
    private let ciContext = CIContext(options: [.useSoftwareRenderer: false])

    private let bufLock = NSLock()
    private let decodeQueue = DispatchQueue(label: "io.wingwalk.fmp4-decode")
    private var rxBuffer = Data()
    private var rxOffset: Int = 0
    private var rxSuspended = false
    private var urlSession: URLSession?
    private var dataTask: URLSessionDataTask?
    private var streamFinished = false
    private var decodeScheduled = false

    private var track: ParsedVideoTrack?
    private var formatDesc: CMVideoFormatDescription?
    private var vtSession: VTDecompressionSession?
    private var pendingMoof: ParsedMoof?
    private let reorderLock = NSLock()
    private var reorderedFrames: [(pts: Double, pb: CVPixelBuffer)] = []

    private var basePts: Double?
    private var baseMonoTime: Double = 0
    private var lastEpoch: UInt64 = 0
    private var lastEmitMonoTime: Double = 0
    private var emitCount: UInt64 = 0

    init(url: URL, maxWidth: Int, fps: Int, control: VideoMirrorControl) {
        self.url = url
        self.maxWidth = max(160, min(maxWidth, 1920))
        self.targetFps = max(1, min(fps, 30))
        self.control = control
        super.init()
    }

    func run() -> Int32 {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.timeoutIntervalForRequest = 15.0
        cfg.timeoutIntervalForResource = 0
        let session = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        urlSession = session
        var req = URLRequest(url: url)
        req.setValue("WingwalkVideoMirror/2.0", forHTTPHeaderField: "User-Agent")
        req.cachePolicy = .reloadIgnoringLocalCacheData
        let task = session.dataTask(with: req)
        dataTask = task
        task.resume()

        while !control.snapshot().stopped {
            bufLock.lock()
            let done = streamFinished && (rxBuffer.count - rxOffset) == 0
            bufLock.unlock()
            if done { break }
            Thread.sleep(forTimeInterval: 0.05)
        }

        dataTask?.cancel()
        session.invalidateAndCancel()
        if let vt = vtSession {
            VTDecompressionSessionInvalidate(vt)
            vtSession = nil
        }
        return 0
    }

    func wakeFlowControl() {
        bufLock.lock()
        let buffered = rxBuffer.count - rxOffset
        let shouldResume = rxSuspended && buffered < 4 * 1024 * 1024 && !control.snapshot().paused
        if shouldResume {
            rxSuspended = false
            dataTask?.resume()
        }
        bufLock.unlock()
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        bufLock.lock()
        if rxOffset > 0 && rxOffset == rxBuffer.count {
            rxBuffer.removeAll(keepingCapacity: true)
            rxOffset = 0
        }
        rxBuffer.append(data)
        let buffered = rxBuffer.count - rxOffset
        if !rxSuspended && buffered > 8 * 1024 * 1024 {
            rxSuspended = true
            dataTask.suspend()
        }
        let needSchedule = !decodeScheduled
        if needSchedule { decodeScheduled = true }
        bufLock.unlock()

        if needSchedule {
            decodeQueue.async { [weak self] in
                self?.drainBoxesLoop()
            }
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        bufLock.lock()
        streamFinished = true
        let needSchedule = !decodeScheduled
        if needSchedule { decodeScheduled = true }
        bufLock.unlock()

        if let error, !control.snapshot().stopped {
            fputs("wingwalk-helper video-mirror stream ended: \(error.localizedDescription)\n", stderr)
        }
        if needSchedule {
            decodeQueue.async { [weak self] in
                self?.drainBoxesLoop()
            }
        }
    }

    private func drainBoxesLoop() {
        while !control.snapshot().stopped {
            var extracted: (Data, BoxSpan)?
            var finishedNow = false
            var fatalParseErr: Error?

            bufLock.lock()
            do {
                if let span = try Fmp4Parser.peekTopLevelBox(
                    rxBuffer,
                    offset: rxOffset,
                    streamFinished: streamFinished
                ) {
                    let sIdx = rxBuffer.startIndex + span.start
                    let eIdx = rxBuffer.startIndex + span.end
                    let boxBytes = Data(rxBuffer[sIdx..<eIdx])
                    let normalizedSpan = BoxSpan(
                        type: span.type,
                        start: 0,
                        headerSize: span.headerSize,
                        totalSize: span.totalSize
                    )
                    rxOffset = span.end
                    if rxOffset == rxBuffer.count {
                        rxBuffer.removeAll(keepingCapacity: true)
                        rxOffset = 0
                    } else if rxOffset >= 2 * 1024 * 1024 && rxOffset * 2 >= rxBuffer.count {
                        rxBuffer.removeSubrange(0..<rxOffset)
                        rxOffset = 0
                    }
                    extracted = (boxBytes, normalizedSpan)
                }
            } catch {
                fatalParseErr = error
            }

            if extracted == nil {
                finishedNow = streamFinished
                decodeScheduled = false
            }
            let buffered = rxBuffer.count - rxOffset
            let shouldResume = rxSuspended && buffered < 4 * 1024 * 1024 && !control.snapshot().paused
            if shouldResume {
                rxSuspended = false
                dataTask?.resume()
            }
            bufLock.unlock()

            if let fatalParseErr {
                fputs("wingwalk-helper video-mirror malformed fMP4 box: \(fatalParseErr)\n", stderr)
                control.markStopped()
                break
            }

            guard let (box, span) = extracted else {
                if finishedNow {
                    flushRemainingFrames()
                }
                break
            }

            handleTopLevelBox(box, span: span)
        }
    }

    private func handleTopLevelBox(_ box: Data, span: BoxSpan) {
        switch span.type {
        case "moov":
            if let parsed = Fmp4Parser.parseMoovVideoTrack(box, payloadStart: span.headerSize, end: span.totalSize) {
                if setupVideoToolbox(for: parsed) {
                    track = parsed
                }
            }
        case "moof":
            if let trk = track {
                do {
                    pendingMoof = try Fmp4Parser.parseMoofForTrack(
                        box,
                        moofStart: 0,
                        moofPayloadStart: span.headerSize,
                        moofEnd: span.totalSize,
                        track: trk
                    )
                } catch {
                    fputs("wingwalk-helper video-mirror rejected moof: \(error)\n", stderr)
                    pendingMoof = nil
                }
            }
        case "mdat":
            if let moof = pendingMoof, let trk = track {
                pendingMoof = nil
                decodeMdat(box, headerSize: span.headerSize, totalSize: span.totalSize, moof: moof, track: trk)
            }
        default:
            if var moof = pendingMoof {
                moof.bytesSinceMoofStart += span.totalSize
                pendingMoof = moof
            }
        }
    }

    private func setupVideoToolbox(for parsed: ParsedVideoTrack) -> Bool {
        if let old = vtSession {
            VTDecompressionSessionInvalidate(old)
            vtSession = nil
        }
        formatDesc = nil
        let atoms: [String: Any] = [parsed.configAtomKey: parsed.configData as CFData]
        let exts: [CFString: Any] = [
            kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms: atoms as CFDictionary,
        ]
        var fmt: CMVideoFormatDescription?
        let st = CMVideoFormatDescriptionCreate(
            allocator: kCFAllocatorDefault,
            codecType: parsed.codecType,
            width: Int32(parsed.width),
            height: Int32(parsed.height),
            extensions: exts as CFDictionary,
            formatDescriptionOut: &fmt
        )
        guard st == noErr, let fmt else {
            fputs("wingwalk-helper video-mirror: CMVideoFormatDescriptionCreate failed (\(st))\n", stderr)
            return false
        }
        let pbAttrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA,
        ]
        var session: VTDecompressionSession?
        let vtStatus = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            formatDescription: fmt,
            decoderSpecification: nil,
            imageBufferAttributes: pbAttrs as CFDictionary,
            outputCallback: nil,
            decompressionSessionOut: &session
        )
        guard vtStatus == noErr, let session else {
            fputs("wingwalk-helper video-mirror: VTDecompressionSessionCreate failed (\(vtStatus))\n", stderr)
            return false
        }
        formatDesc = fmt
        vtSession = session
        return true
    }

    private func decodeMdat(
        _ mdat: Data,
        headerSize: Int,
        totalSize: Int,
        moof: ParsedMoof,
        track: ParsedVideoTrack
    ) {
        guard let session = vtSession, let fmt = formatDesc else { return }
        let payloadLen = totalSize - headerSize
        guard payloadLen > 0 else { return }

        var cursor: Int
        if let dataOff = moof.dataOffset {
            let rel = dataOff - moof.bytesSinceMoofStart - headerSize
            cursor = (rel >= 0 && rel < payloadLen) ? rel : 0
        } else {
            cursor = 0
        }

        var dtsTicks = moof.baseDecodeTime
        let ts = Double(max(1, track.timescale))

        for sample in moof.samples {
            if control.snapshot().stopped { break }
            let sz = Int(sample.size)
            if sz <= 0 || cursor + sz > payloadLen {
                break
            }
            let sampleStart = headerSize + cursor
            cursor += sz

            let ptsTicks = Int64(dtsTicks) + sample.ctsOffset
            let ptsSec = Double(ptsTicks) / ts
            let dtsSec = Double(dtsTicks) / ts
            let durSec = Double(max(1, sample.duration)) / ts
            dtsTicks &+= UInt64(sample.duration)

            var blockBuf: CMBlockBuffer?
            let bbStatus = CMBlockBufferCreateWithMemoryBlock(
                allocator: kCFAllocatorDefault,
                memoryBlock: nil,
                blockLength: sz,
                blockAllocator: kCFAllocatorDefault,
                customBlockSource: nil,
                offsetToData: 0,
                dataLength: sz,
                flags: 0,
                blockBufferOut: &blockBuf
            )
            guard bbStatus == kCMBlockBufferNoErr, let blockBuf else { continue }
            let copyOk = mdat.withUnsafeBytes { rawPtr -> OSStatus in
                guard let base = rawPtr.baseAddress else { return -1 }
                return CMBlockBufferReplaceDataBytes(
                    with: base.advanced(by: sampleStart),
                    blockBuffer: blockBuf,
                    offsetIntoDestination: 0,
                    dataLength: sz
                )
            }
            guard copyOk == kCMBlockBufferNoErr else { continue }

            var timing = CMSampleTimingInfo(
                duration: CMTime(seconds: durSec, preferredTimescale: CMTimeScale(track.timescale)),
                presentationTimeStamp: CMTime(seconds: ptsSec, preferredTimescale: CMTimeScale(track.timescale)),
                decodeTimeStamp: CMTime(seconds: dtsSec, preferredTimescale: CMTimeScale(track.timescale))
            )
            var sampleSizeArr = [sz]
            var sampleBuf: CMSampleBuffer?
            let sbStatus = CMSampleBufferCreateReady(
                allocator: kCFAllocatorDefault,
                dataBuffer: blockBuf,
                formatDescription: fmt,
                sampleCount: 1,
                sampleTimingEntryCount: 1,
                sampleTimingArray: &timing,
                sampleSizeEntryCount: 1,
                sampleSizeArray: &sampleSizeArr,
                sampleBufferOut: &sampleBuf
            )
            guard sbStatus == noErr, let sampleBuf else { continue }

            var flagsOut = VTDecodeInfoFlags()
            let decStatus = VTDecompressionSessionDecodeFrame(
                session,
                sampleBuffer: sampleBuf,
                flags: [],
                infoFlagsOut: &flagsOut
            ) { [weak self] status, _, imageBuffer, _, _ in
                guard status == noErr, let pb = imageBuffer, let self else { return }
                self.reorderLock.lock()
                self.reorderedFrames.append((pts: ptsSec, pb: pb))
                self.reorderLock.unlock()
            }
            if decStatus != noErr { continue }

            reorderLock.lock()
            let ready = reorderedFrames.count >= 6
            reorderLock.unlock()
            if ready {
                emitNextReorderedFrame()
            }
        }
    }

    private func flushRemainingFrames() {
        if let session = vtSession {
            VTDecompressionSessionWaitForAsynchronousFrames(session)
        }
        while !control.snapshot().stopped {
            reorderLock.lock()
            let empty = reorderedFrames.isEmpty
            reorderLock.unlock()
            if empty { break }
            emitNextReorderedFrame()
        }
    }

    private func emitNextReorderedFrame() {
        reorderLock.lock()
        guard !reorderedFrames.isEmpty else {
            reorderLock.unlock()
            return
        }
        var minIdx = 0
        for i in 1..<reorderedFrames.count where reorderedFrames[i].pts < reorderedFrames[minIdx].pts {
            minIdx = i
        }
        let item = reorderedFrames.remove(at: minIdx)
        reorderLock.unlock()

        // Monotonic DispatchTime pacing (immune to NTP wall-clock jumps).
        while true {
            let snap = control.snapshot()
            if snap.stopped { return }
            if snap.paused {
                control.cond.lock()
                while true {
                    let s2 = control.snapshot()
                    if s2.stopped || !s2.paused { break }
                    control.cond.wait(until: Date(timeIntervalSinceNow: 0.1))
                }
                control.cond.unlock()
                let sAfter = control.snapshot()
                basePts = item.pts
                baseMonoTime = monotonicSeconds()
                lastEpoch = sAfter.epoch
                continue
            }

            let now = monotonicSeconds()
            if basePts == nil || snap.epoch != lastEpoch
                || item.pts < (basePts ?? item.pts) - 1.0
                || item.pts > (basePts ?? item.pts) + 12.0
            {
                basePts = item.pts
                baseMonoTime = now
                lastEpoch = snap.epoch
            }
            let targetMono = baseMonoTime + ((item.pts - (basePts ?? item.pts)) / snap.rate)
            let waitSec = targetMono - now
            if waitSec <= 0.004 {
                break
            }
            control.cond.lock()
            _ = control.cond.wait(until: Date(timeIntervalSinceNow: min(waitSec, 0.1)))
            control.cond.unlock()
        }

        let now = monotonicSeconds()
        let minInterval = 1.0 / Double(targetFps)
        if emitCount > 0 && (now - lastEmitMonoTime) < minInterval {
            return
        }
        if let jpeg = encodePixelBufferJpeg(item.pb, ciContext: ciContext, maxWidth: maxWidth) {
            emitVideoFrame(jpeg)
            lastEmitMonoTime = now
            emitCount &+= 1
        }
    }
}

private func runSeekableVideoMirror(
    url: URL,
    maxWidth: Int,
    fps: Int,
    startMs: Int64,
    control: VideoMirrorControl
) -> Int32 {
    let ciContext = CIContext(options: [.useSoftwareRenderer: false])
    let asset = AVURLAsset(url: url)
    let item = AVPlayerItem(asset: asset)
    let pbAttrs: [String: any Sendable] = [
        kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
    ]
    let output = AVPlayerItemVideoOutput(pixelBufferAttributes: pbAttrs)
    item.add(output)

    let player = AVPlayer(playerItem: item)
    player.isMuted = true
    player.automaticallyWaitsToMinimizeStalling = true

    if startMs > 0 {
        let t = CMTime(value: startMs, timescale: 1000)
        player.seek(to: t, toleranceBefore: .zero, toleranceAfter: .zero)
    }

    let initialSnap = control.snapshot()
    player.rate = initialSnap.paused ? 0.0 : Float(initialSnap.rate)

    let intervalSec = 1.0 / Double(max(1, min(fps, 30)))
    var lastEmitted = false

    while !control.snapshot().stopped {
        let snap = control.snapshot()
        if let seekMs = control.takePendingSeek() {
            let t = CMTime(value: max(0, seekMs), timescale: 1000)
            player.seek(to: t, toleranceBefore: .zero, toleranceAfter: .zero)
            lastEmitted = false
        }

        let wantRate: Float = snap.paused ? 0.0 : Float(snap.rate)
        if abs(player.rate - wantRate) > 0.01 {
            player.rate = wantRate
        }

        let curTime = item.currentTime()
        if item.status == .readyToPlay && curTime.isValid {
            if output.hasNewPixelBuffer(forItemTime: curTime) || !lastEmitted {
                if let pb = output.copyPixelBuffer(forItemTime: curTime, itemTimeForDisplay: nil),
                   let jpeg = encodePixelBufferJpeg(pb, ciContext: ciContext, maxWidth: maxWidth)
                {
                    emitVideoFrame(jpeg)
                    lastEmitted = true
                }
            }
        } else if item.status == .failed {
            fputs("wingwalk-helper video-mirror AVPlayer failed: \(item.error?.localizedDescription ?? "unknown")\n", stderr)
            return 1
        }

        Thread.sleep(forTimeInterval: intervalSec)
    }

    player.pause()
    return 0
}

func runVideoMirror(args: [String]) -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    guard let rawUrl = argValue(args, "--url"),
          let url = URL(string: rawUrl),
          let scheme = url.scheme?.lowercased(),
          scheme == "http" || scheme == "https"
    else {
        fputs("wingwalk-helper video-mirror requires a valid http:// or https:// --url\n", stderr)
        return 1
    }
    let maxWidth = Int(argValue(args, "--max-width") ?? "960") ?? 960
    let fps = Int(argValue(args, "--fps") ?? "15") ?? 15
    let startMs = Int64(argValue(args, "--start-ms") ?? "0") ?? 0
    let rate = Double(argValue(args, "--rate") ?? "1.0") ?? 1.0
    let paused = args.contains("--paused")
    let seekable = args.contains("--seekable")

    let control = VideoMirrorControl(paused: paused, rate: rate)

    if seekable {
        startVideoMirrorStdinLoop(control: control)
        return runSeekableVideoMirror(
            url: url,
            maxWidth: maxWidth,
            fps: fps,
            startMs: startMs,
            control: control
        )
    } else {
        let session = FragmentedMp4MirrorSession(
            url: url,
            maxWidth: maxWidth,
            fps: fps,
            control: control
        )
        startVideoMirrorStdinLoop(control: control) {
            session.wakeFlowControl()
        }
        return session.run()
    }
}
