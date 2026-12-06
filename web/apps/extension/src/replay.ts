const DB_NAME = 'wingwalkMediaV2';
const CHUNK_STORE = 'media_chunks';
const META_STORE = 'media_meta';

/**
 * Extension-origin replay loader reading chunked WebM/WAV blobs directly from IndexedDB.
 * Avoids Chromium's 64 MiB `sendMessage` base64 IPC limit and host-page `media-src` CSP blocks.
 */
export async function loadRecordingBlob(recordingId: string): Promise<Blob | null> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open failed'));
  });
  try {
    const meta = await new Promise<{ mimeType?: string; chunks?: number } | null>((resolve) => {
      const tx = db.transaction(META_STORE, 'readonly');
      const req = tx.objectStore(META_STORE).get(recordingId);
      req.onsuccess = () => resolve((req.result as { mimeType?: string; chunks?: number }) ?? null);
      req.onerror = () => resolve(null);
    });
    if (!meta || !meta.chunks) return null;
    const parts: Blob[] = [];
    for (let i = 0; i < meta.chunks; i++) {
      const row = await new Promise<{ blob?: Blob } | null>((resolve) => {
        const tx = db.transaction(CHUNK_STORE, 'readonly');
        const req = tx.objectStore(CHUNK_STORE).get([recordingId, i]);
        req.onsuccess = () => resolve((req.result as { blob?: Blob }) ?? null);
        req.onerror = () => resolve(null);
      });
      if (row?.blob) parts.push(row.blob);
    }
    return new Blob(parts, { type: meta.mimeType ?? 'video/webm' });
  } finally {
    db.close();
  }
}

if (typeof document !== 'undefined' && typeof window !== 'undefined') {
  const id = new URLSearchParams(window.location.search).get('recordingId');
  const video = document.getElementById('replay-video') as HTMLVideoElement | null;
  if (id && video) {
    void loadRecordingBlob(id).then((blob) => {
      if (!blob) return;
      const url = URL.createObjectURL(blob);
      video.src = url;
      window.addEventListener('unload', () => URL.revokeObjectURL(url), { once: true });
    });
  }
}
