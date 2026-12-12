import { CHUNK_STORE, META_STORE, deleteRecordingMedia, openMediaDb } from './media-db.ts';

const MAX_RECORDING_BYTES = 50 * 1024 * 1024; // 50 MiB hard ceiling
const MAX_PCM_BYTES = 16 * 1024 * 1024; // 16 MiB bounded PCM16 audio ring
const IDLE_CLOSE_MS = 10_000;

interface RecorderState {
  readonly recordingId: string;
  readonly mimeType: string;
  readonly recorder: MediaRecorder;
  readonly audioCtx: AudioContext | null;
  readonly stream: MediaStream;
  readonly pcmChunks: ArrayBuffer[];
  pcmBytes: number;
  chunkIndex: number;
  totalBytes: number;
  stopped: boolean;
}

declare const chrome:
  | {
      runtime?: {
        id?: string;
        onMessage?: {
          addListener: (
            cb: (
              msg: Record<string, unknown>,
              sender: { id?: string; tab?: unknown },
              sendResponse: (resp: unknown) => void
            ) => boolean
          ) => void;
        };
      };
    }
  | undefined;

const sessions = new Map<string, RecorderState>();
let dbPromise: Promise<IDBDatabase> | null = null;
let idleCloseTimer: ReturnType<typeof setTimeout> | null = null;

function getDb(): Promise<IDBDatabase> {
  if (!dbPromise) {
    dbPromise = openMediaDb().catch((err) => {
      dbPromise = null;
      throw err;
    });
  }
  return dbPromise;
}

async function appendChunk(recordingId: string, chunkIndex: number, blob: Blob): Promise<void> {
  const db = await getDb();
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(CHUNK_STORE, 'readwrite');
    tx.objectStore(CHUNK_STORE).put({ recordingId, chunkIndex, blob });
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('Chunk write failed'));
  });
}

function scheduleIdleClose(): void {
  if (idleCloseTimer) clearTimeout(idleCloseTimer);
  if (sessions.size > 0) return;
  idleCloseTimer = setTimeout(() => {
    if (sessions.size === 0 && typeof window !== 'undefined' && typeof window.close === 'function') {
      window.close();
    }
  }, IDLE_CLOSE_MS);
}

export async function startOffscreenCapture(opts: {
  readonly recordingId: string;
  readonly stream: MediaStream;
  readonly workletUrl?: string;
}): Promise<{ readonly recordingId: string; readonly mimeType: string }> {
  if (idleCloseTimer) {
    clearTimeout(idleCloseTimer);
    idleCloseTimer = null;
  }
  const pcmChunks: ArrayBuffer[] = [];
  let pcmBytes = 0;
  let audioCtx: AudioContext | null = null;
  if (opts.workletUrl && typeof AudioContext === 'function' && opts.stream.getAudioTracks().length > 0) {
    audioCtx = new AudioContext();
    await audioCtx.audioWorklet.addModule(opts.workletUrl);
    const src = audioCtx.createMediaStreamSource(opts.stream);
    const node = new AudioWorkletNode(audioCtx, 'wingwalk-pcm16');
    node.port.onmessage = (ev: MessageEvent) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      if (pcmBytes + ev.data.byteLength > MAX_PCM_BYTES) return;
      pcmChunks.push(ev.data);
      pcmBytes += ev.data.byteLength;
    };
    src.connect(node);
  }

  const mimeType = MediaRecorder.isTypeSupported('video/webm;codecs=vp9,opus')
    ? 'video/webm;codecs=vp9,opus'
    : 'video/webm';
  const recorder = new MediaRecorder(opts.stream, { mimeType, videoBitsPerSecond: 1_500_000 });
  const rec: RecorderState = {
    recordingId: opts.recordingId,
    mimeType,
    recorder,
    audioCtx,
    stream: opts.stream,
    pcmChunks,
    pcmBytes,
    chunkIndex: 0,
    totalBytes: 0,
    stopped: false,
  };

  recorder.ondataavailable = (ev) => {
    if (!ev.data || ev.data.size === 0 || rec.stopped) return;
    if (rec.totalBytes + ev.data.size > MAX_RECORDING_BYTES) {
      void stopOffscreenCapture(rec.recordingId, false);
      return;
    }
    const idx = rec.chunkIndex++;
    rec.totalBytes += ev.data.size;
    void appendChunk(rec.recordingId, idx, ev.data).catch(() => {});
  };
  recorder.onerror = () => {
    void stopOffscreenCapture(rec.recordingId, true);
  };

  sessions.set(opts.recordingId, rec);
  recorder.start(1000);
  return { recordingId: opts.recordingId, mimeType };
}

export async function purgeDiscardedRecording(
  recordingId: string,
  knownChunkCount = 0,
  idb?: IDBFactory
): Promise<void> {
  const db = idb ? await openMediaDb(idb) : await getDb();
  try {
    await deleteRecordingMedia(db, recordingId, knownChunkCount);
  } finally {
    if (idb) db.close();
  }
}

export async function stopOffscreenCapture(recordingId: string, discard: boolean): Promise<void> {
  const rec = sessions.get(recordingId);
  if (!rec) {
    if (discard) {
      await purgeDiscardedRecording(recordingId).catch(() => {});
    }
    scheduleIdleClose();
    return;
  }
  rec.stopped = true;
  sessions.delete(recordingId);
  rec.pcmChunks.length = 0;
  rec.pcmBytes = 0;
  try {
    if (rec.recorder.state !== 'inactive') rec.recorder.stop();
  } catch {
    // ignore
  }
  rec.stream.getTracks().forEach((t) => t.stop());
  if (rec.audioCtx) {
    await rec.audioCtx.close().catch(() => {});
  }
  const db = await getDb();
  if (discard) {
    // Panic Discard: purge ALL recorded media_chunks & metadata from IndexedDB immediately.
    await deleteRecordingMedia(db, recordingId, rec.chunkIndex);
  } else {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(META_STORE, 'readwrite');
      tx.objectStore(META_STORE).put({
        recordingId,
        mimeType: rec.mimeType,
        chunks: rec.chunkIndex,
        bytes: rec.totalBytes,
        createdAtMs: Date.now(),
      });
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('Metadata write failed'));
    });
  }
  scheduleIdleClose();
}

export async function handleOffscreenMessage(msg: Record<string, unknown>): Promise<unknown> {
  const type = typeof msg['type'] === 'string' ? msg['type'] : '';
  const recordingId = typeof msg['recordingId'] === 'string' ? msg['recordingId'].trim() : '';
  switch (type) {
    case 'OFFSCREEN_PING':
      return { ok: true, activeSessions: sessions.size };
    case 'OFFSCREEN_STOP_CAPTURE':
      if (!recordingId) throw new Error('Missing recordingId');
      await stopOffscreenCapture(recordingId, Boolean(msg['discard']));
      return { ok: true, stopped: recordingId, discarded: Boolean(msg['discard']) };
    case 'OFFSCREEN_DISCARD_CAPTURE':
      if (!recordingId) throw new Error('Missing recordingId');
      await stopOffscreenCapture(recordingId, true);
      return { ok: true, discarded: recordingId };
    default:
      throw new Error(`Unsupported offscreen message: ${type}`);
  }
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  const ownId = chrome.runtime.id;
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || msg['target'] !== 'offscreen') return false;
    if (sender.id !== ownId || sender.tab != null) {
      sendResponse({ ok: false, error: 'Unauthorized offscreen sender' });
      return false;
    }
    void handleOffscreenMessage(msg)
      .then((result) => sendResponse({ ok: true, result }))
      .catch((err) =>
        sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) })
      );
    return true;
  });
}
