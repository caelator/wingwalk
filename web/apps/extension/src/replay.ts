import { CHUNK_STORE, META_STORE, openMediaDb } from './media-db.ts';

/**
 * Extension-origin replay loader reading chunked WebM/WAV blobs directly from IndexedDB.
 * Shares `openMediaDb()` (with `onupgradeneeded`) with `offscreen.ts` so cold opens never
 * initialize an empty v1 database missing object stores.
 */
export async function loadRecordingBlob(
  recordingId: string,
  idb: IDBFactory = globalThis.indexedDB
): Promise<Blob | null> {
  const db = await openMediaDb(idb);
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
    return parts.length > 0 ? new Blob(parts, { type: meta.mimeType ?? 'video/webm' }) : null;
  } finally {
    db.close();
  }
}

function showReplayNotice(doc: Document, message: string): void {
  const root = doc.getElementById('replay-root');
  if (!root) return;
  const p = doc.createElement('p');
  p.setAttribute('role', 'status');
  p.textContent = message;
  root.appendChild(p);
}

if (typeof document !== 'undefined' && typeof window !== 'undefined') {
  const id = new URLSearchParams(window.location.search).get('recordingId')?.trim();
  const video = document.getElementById('replay-video') as HTMLVideoElement | null;
  if (!id) {
    showReplayNotice(document, 'Missing recordingId query parameter.');
  } else if (video) {
    void loadRecordingBlob(id)
      .then((blob) => {
        if (!blob) {
          showReplayNotice(document, `Recording "${id}" not found or was discarded.`);
          return;
        }
        const url = URL.createObjectURL(blob);
        video.src = url;
        window.addEventListener('pagehide', () => URL.revokeObjectURL(url), { once: true });
      })
      .catch((err) => {
        showReplayNotice(
          document,
          `Failed to load recording: ${err instanceof Error ? err.message : String(err)}`
        );
      });
  }
}
