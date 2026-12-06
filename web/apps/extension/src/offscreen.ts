const DB_NAME = 'wingwalkMediaV2';
const CHUNK_STORE = 'media_chunks';
const META_STORE = 'media_meta';
const MAX_RECORDING_BYTES = 50 * 1024 * 1024; // 50 MiB hard ceiling
const IDLE_CLOSE_MS = 10_000;

interface RecorderState {
  readonly recordingId: string;
  readonly mimeType: string;
  readonly recorder: MediaRecorder;
  readonly audioCtx: AudioContext | null;
  readonly stream: MediaStream;
  chunkIndex: number;
  totalBytes: number;
  stopped: boolean;
}

const sessions = new Map<string, RecorderState>();
let dbPromise: Promise<IDBDatabase> | null = null;
let idleCloseTimer: ReturnType<typeof setTimeout> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(CHUNK_STORE)) {
        db.createObjectStore(CHUNK_STORE, { keyPath: ['recordingId', 'chunkIndex'] });
      }
      if (!db.objectStoreNames.contains(META_STORE)) {
        db.createObjectStore(META_STORE, { keyPath: 'recordingId' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
  return dbPromise;
}

async function appendChunk(recordingId: string, chunkIndex: number, blob: Blob): Promise<void> {
  const db = await openDb();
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
    if (sessions.size === 0 && typeof window !== 'undefined') {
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
  let audioCtx: AudioContext | null = null;
  if (opts.workletUrl && typeof AudioContext === 'function' && opts.stream.getAudioTracks().length > 0) {
    audioCtx = new AudioContext();
    await audioCtx.audioWorklet.addModule(opts.workletUrl);
    const src = audioCtx.createMediaStreamSource(opts.stream);
    const node = new AudioWorkletNode(audioCtx, 'wingwalk-pcm16');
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

export async function stopOffscreenCapture(recordingId: string, discard: boolean): Promise<void> {
  const rec = sessions.get(recordingId);
  if (!rec) return;
  rec.stopped = true;
  sessions.delete(recordingId);
  try {
    if (rec.recorder.state !== 'inactive') rec.recorder.stop();
  } catch {
    // ignore
  }
  rec.stream.getTracks().forEach((t) => t.stop());
  if (rec.audioCtx) {
    await rec.audioCtx.close().catch(() => {});
  }
  const db = await openDb();
  if (!discard) {
    await new Promise<void>((resolve) => {
      const tx = db.transaction(META_STORE, 'readwrite');
      tx.objectStore(META_STORE).put({
        recordingId,
        mimeType: rec.mimeType,
        chunks: rec.chunkIndex,
        bytes: rec.totalBytes,
        createdAtMs: Date.now(),
      });
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  }
  scheduleIdleClose();
}
