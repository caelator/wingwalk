import AVFoundation
import CoreImage
import CoreMedia
import CoreVideo
import Darwin
import Foundation
import UniformTypeIdentifiers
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
    private static let baseSuspendBytes = 8 * 1024 * 1024
    private static let baseResumeBytes = 4 * 1024 * 1024

    private let url: URL
    private let policy: BrowserNavigationPolicy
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

    init(url: URL, policy: BrowserNavigationPolicy, maxWidth: Int, fps: Int, control: VideoMirrorControl) {
        self.url = url
        self.policy = policy
        self.maxWidth = max(160, min(maxWidth, 1920))
        self.targetFps = max(1, min(fps, 30))
        self.control = control
        super.init()
    }

    /// Computes dynamic flow-control thresholds from the next pending top-level box size so valid
    /// boxes between 8 MiB and `Fmp4Limits.maxTopLevelBoxBytes` (64 MiB) never deadlock suspended.
    private func flowControlHighWaterLocked() -> (suspendAt: Int, resumeBelow: Int, sizeZeroExceeded: Bool) {
        let avail = rxBuffer.count - rxOffset
        guard avail >= 8 else {
            return (Self.baseSuspendBytes, Self.baseResumeBytes, false)
        }
        let size32 = Fmp4Parser.readU32BE(rxBuffer, rxOffset)
        if size32 == 0 {
            let cap = Fmp4Limits.maxTopLevelBoxBytes
            return (cap + 1024 * 1024, cap, avail > cap)
        }
        let declared: UInt64
        if size32 == 1 {
            guard avail >= 16 else {
                return (Self.baseSuspendBytes, Self.baseResumeBytes, false)
            }
            declared = Fmp4Parser.readU64BE(rxBuffer, rxOffset + 8)
        } else {
            declared = UInt64(size32)
        }
        let clampedNeeded = Int(min(declared, UInt64(Fmp4Limits.maxTopLevelBoxBytes)))
        if clampedNeeded > Self.baseSuspendBytes {
            let suspendAt = clampedNeeded + 1024 * 1024
            return (suspendAt, clampedNeeded, false)
        }
        return (Self.baseSuspendBytes, Self.baseResumeBytes, false)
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
            let done = streamFinished && !decodeScheduled
            bufLock.unlock()
            if done { break }
            Thread.sleep(forTimeInterval: 0.05)
        }

        control.markStopped()
        dataTask?.cancel()
        session.invalidateAndCancel()
        // Synchronize VideoToolbox teardown with decodeQueue to prevent concurrent use-after-invalidate.
        decodeQueue.sync {
            if let vt = vtSession {
                VTDecompressionSessionInvalidate(vt)
                vtSession = nil
            }
            formatDesc = nil
        }
        return 0
    }

    func wakeFlowControl() {
        bufLock.lock()
        let buffered = rxBuffer.count - rxOffset
        let water = flowControlHighWaterLocked()
        let shouldResume = rxSuspended && buffered < water.resumeBelow && !control.snapshot().paused
        if shouldResume {
            rxSuspended = false
            dataTask?.resume()
        }
        bufLock.unlock()
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        guard let targetUrl = request.url else {
            completionHandler(nil)
            return
        }
        switch policy.evaluate(targetUrl, isMainFrame: true) {
        case .allow:
            completionHandler(request)
        case .block(let reason):
            fputs("wingwalk-helper video-mirror blocked HTTP redirect (\(targetUrl.absoluteString)): \(reason)\n", stderr)
            control.markStopped()
            completionHandler(nil)
        }
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        bufLock.lock()
        if rxOffset > 0 && rxOffset == rxBuffer.count {
            rxBuffer.removeAll(keepingCapacity: true)
            rxOffset = 0
        }
        rxBuffer.append(data)
        let buffered = rxBuffer.count - rxOffset
        let water = flowControlHighWaterLocked()
        if water.sizeZeroExceeded {
            bufLock.unlock()
            fputs("wingwalk-helper video-mirror: open-ended fMP4 box exceeded \(Fmp4Limits.maxTopLevelBoxBytes) bytes\n", stderr)
            control.markStopped()
            dataTask.cancel()
            return
        }
        if !rxSuspended && buffered > water.suspendAt {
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
            let water = flowControlHighWaterLocked()
            let shouldResume = rxSuspended && buffered < water.resumeBelow && !control.snapshot().paused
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
        let clampedTimescaleU32 = min(max(1, track.timescale), UInt32(Int32.max))
        let cmTimescale = CMTimeScale(clampedTimescaleU32)
        let ts = Double(clampedTimescaleU32)

        for sample in moof.samples {
            if control.snapshot().stopped { break }
            if let overrideOff = sample.dataOffsetOverride {
                let rel = overrideOff - moof.bytesSinceMoofStart - headerSize
                if rel >= 0 && rel < payloadLen {
                    cursor = rel
                }
            }
            let sz = Int(sample.size)
            if sz <= 0 || cursor + sz > payloadLen {
                break
            }
            let sampleStart = headerSize + cursor
            cursor += sz

            let dtsSigned = dtsTicks > UInt64(Int64.max) ? Int64.max : Int64(dtsTicks)
            let (ptsSum, ptsOverflow) = dtsSigned.addingReportingOverflow(sample.ctsOffset)
            let ptsTicks = ptsOverflow ? (sample.ctsOffset >= 0 ? Int64.max : Int64.min) : ptsSum
            let ptsSec = Double(ptsTicks) / ts
            let dtsSec = Double(dtsSigned) / ts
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
                duration: CMTime(seconds: durSec, preferredTimescale: cmTimescale),
                presentationTimeStamp: CMTime(seconds: ptsSec, preferredTimescale: cmTimescale),
                decodeTimeStamp: CMTime(seconds: dtsSec, preferredTimescale: cmTimescale)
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

private func resolveContentTypeIdentifier(mimeType: String?, url: URL) -> String {
    if let mimeType {
        let base = mimeType.split(separator: ";", maxSplits: 1)[0]
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if let ut = UTType(mimeType: base), ut.conforms(to: .audiovisualContent) {
            return ut.identifier
        }
    }
    let ext = url.pathExtension.lowercased()
    if !ext.isEmpty, let ut = UTType(filenameExtension: ext), ut.conforms(to: .audiovisualContent) {
        return ut.identifier
    }
    return UTType.mpeg4Movie.identifier
}

/// Routes every `AVURLAsset` media/range request through `SeekableMediaFetcher` so HTTP redirects
/// on GET/Range requests cannot bypass `BrowserNavigationPolicy` after HEAD preflight.
private final class SeekableAssetResourceLoader: NSObject, AVAssetResourceLoaderDelegate, @unchecked Sendable {
    private let fetcher: SeekableMediaFetcher
    private let lock = NSLock()
    private var activeHandles: [ObjectIdentifier: SeekableMediaRequestHandle] = [:]

    init(
        policy: BrowserNavigationPolicy,
        onSecurityFailure: @escaping @Sendable (SeekableVideoGuardError) -> Void
    ) {
        self.fetcher = SeekableMediaFetcher(
            policy: policy,
            onSecurityFailure: onSecurityFailure
        )
        super.init()
    }

    var securityFailure: SeekableVideoGuardError? {
        fetcher.securityFailure
    }

    func invalidateAndCancel() {
        lock.lock()
        let handles = Array(activeHandles.values)
        activeHandles.removeAll()
        lock.unlock()
        for handle in handles {
            handle.cancel()
        }
        fetcher.invalidateAndCancel()
    }

    func resourceLoader(
        _ resourceLoader: AVAssetResourceLoader,
        shouldWaitForLoadingOfRequestedResource loadingRequest: AVAssetResourceLoadingRequest
    ) -> Bool {
        guard let customUrl = loadingRequest.request.url,
              let originalUrl = SeekableVideoURLRewriter.toOriginalURL(customUrl)
        else {
            loadingRequest.finishLoading(
                with: SeekableVideoGuardError.blocked(reason: "disallowed resource loader URL scheme")
            )
            return true
        }

        let contentInfo = loadingRequest.contentInformationRequest
        let dataRequest = loadingRequest.dataRequest
        let requestedOffset = dataRequest?.requestedOffset ?? 0
        let requestedLength: Int64?
        if let dataRequest {
            if dataRequest.requestsAllDataToEndOfResource {
                requestedLength = nil
            } else {
                requestedLength = Int64(max(0, dataRequest.requestedLength))
            }
        } else if contentInfo != nil {
            requestedLength = 2
        } else {
            requestedLength = nil
        }

        let reqKey = ObjectIdentifier(loadingRequest)
        let handle = fetcher.startRequest(
            url: originalUrl,
            requestedOffset: requestedOffset,
            requestedLength: requestedLength,
            onMetadata: { meta in
                if let contentInfo {
                    contentInfo.contentType = resolveContentTypeIdentifier(
                        mimeType: meta.contentType,
                        url: meta.finalURL
                    )
                    contentInfo.isByteRangeAccessSupported = meta.isByteRangeAccessSupported
                    if let totalLen = meta.contentLength {
                        contentInfo.contentLength = totalLen
                    }
                }
            },
            onData: { chunk in
                dataRequest?.respond(with: chunk)
            },
            onComplete: { [weak self] result in
                self?.removeHandle(for: reqKey)
                switch result {
                case .success:
                    loadingRequest.finishLoading()
                case .failure(let err):
                    loadingRequest.finishLoading(with: err)
                }
            }
        )

        lock.lock()
        activeHandles[reqKey] = handle
        lock.unlock()
        return true
    }

    func resourceLoader(
        _ resourceLoader: AVAssetResourceLoader,
        didCancel loadingRequest: AVAssetResourceLoadingRequest
    ) {
        let reqKey = ObjectIdentifier(loadingRequest)
        lock.lock()
        let handle = activeHandles.removeValue(forKey: reqKey)
        lock.unlock()
        handle?.cancel()
    }

    private func removeHandle(for key: ObjectIdentifier) {
        lock.lock()
        activeHandles.removeValue(forKey: key)
        lock.unlock()
    }
}

private func runSeekableVideoMirror(
    url: URL,
    policy: BrowserNavigationPolicy,
    maxWidth: Int,
    fps: Int,
    startMs: Int64,
    control: VideoMirrorControl
) -> Int32 {
    let customUrl: URL
    do {
        customUrl = try SeekableVideoURLRewriter.toCustomSchemeURL(url)
    } catch {
        fputs("wingwalk-helper video-mirror seekable URL rewrite failed: \(error.localizedDescription)\n", stderr)
        return 1
    }

    let ciContext = CIContext(options: [.useSoftwareRenderer: false])
    let loaderQueue = DispatchQueue(label: "io.wingwalk.video-resource-loader")
    let loader = SeekableAssetResourceLoader(policy: policy) { err in
        fputs("wingwalk-helper video-mirror seekable SSRF guard blocked fetch: \(err.localizedDescription)\n", stderr)
        control.markStopped()
    }
    defer { loader.invalidateAndCancel() }

    let asset = AVURLAsset(url: customUrl)
    asset.resourceLoader.setDelegate(loader, queue: loaderQueue)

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
            player.pause()
            fputs("wingwalk-helper video-mirror AVPlayer failed: \(item.error?.localizedDescription ?? "unknown")\n", stderr)
            return 1
        }

        Thread.sleep(forTimeInterval: intervalSec)
    }

    player.pause()
    if loader.securityFailure != nil {
        return 1
    }
    return 0
}

func runVideoMirror(args: [String]) -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    guard let rawUrl = argValue(args, "--url"),
          let url = URL(string: rawUrl.trimmingCharacters(in: .whitespacesAndNewlines))
    else {
        fputs("wingwalk-helper video-mirror requires a valid http:// or https:// --url\n", stderr)
        return 1
    }

    let allowPrivate = args.contains("--allow-private-net")
    let denyLoopback = args.contains("--deny-loopback")
    let probe = BrowserNavigationPolicy(allowLoopback: true, allowPrivateNetwork: allowPrivate)
    let initialIsLoopback = probe.isLoopbackURL(url)
    let policy: BrowserNavigationPolicy
    if denyLoopback {
        policy = BrowserNavigationPolicy(allowLoopback: false, allowPrivateNetwork: allowPrivate)
    } else if initialIsLoopback {
        let initialPort = url.port ?? ((url.scheme?.lowercased() == "https") ? 443 : 80)
        policy = BrowserNavigationPolicy(
            allowLoopback: true,
            allowedLoopbackPorts: [initialPort],
            allowPrivateNetwork: allowPrivate
        )
    } else {
        policy = BrowserNavigationPolicy(allowLoopback: false, allowPrivateNetwork: allowPrivate)
    }

    if case .block(let reason) = policy.evaluate(urlString: rawUrl, isMainFrame: true) {
        fputs("wingwalk-helper video-mirror blocked --url: \(reason)\n", stderr)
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
        let resolvedUrl: URL
        switch preflightSeekableRedirects(url: url, policy: policy) {
        case .success(let u):
            resolvedUrl = u
        case .failure(let err):
            fputs("wingwalk-helper video-mirror seekable SSRF check failed: \(err.localizedDescription)\n", stderr)
            return 1
        }
        startVideoMirrorStdinLoop(control: control)
        return runSeekableVideoMirror(
            url: resolvedUrl,
            policy: policy,
            maxWidth: maxWidth,
            fps: fps,
            startMs: startMs,
            control: control
        )
    } else {
        let session = FragmentedMp4MirrorSession(
            url: url,
            policy: policy,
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
