export const MEDIA_DB_NAME = 'wingwalkMediaV2';
export const MEDIA_DB_VERSION = 1;
export const CHUNK_STORE = 'media_chunks';
export const META_STORE = 'media_meta';

/**
 * Shared IndexedDB schema initializer used by BOTH `offscreen.ts` and `replay.ts`
 * so opening `replay.html` on a cold profile never creates an empty v1 database missing stores.
 */
export function openMediaDb(idb: IDBFactory = globalThis.indexedDB): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = idb.open(MEDIA_DB_NAME, MEDIA_DB_VERSION);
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
}

/**
 * Atomically deletes ALL `media_chunks` rows and `media_meta` for `recordingId`.
 * Invoked by Panic Discard (`discard: true`) so discarded audio/video never lingers on disk.
 */
export async function deleteRecordingMedia(
  db: IDBDatabase,
  recordingId: string,
  knownChunkCount = 0
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction([CHUNK_STORE, META_STORE], 'readwrite');
    const chunks = tx.objectStore(CHUNK_STORE);
    const meta = tx.objectStore(META_STORE);

    if (typeof IDBKeyRange !== 'undefined' && typeof IDBKeyRange.bound === 'function') {
      chunks.delete(IDBKeyRange.bound([recordingId, 0], [recordingId, Number.MAX_SAFE_INTEGER]));
    } else if (knownChunkCount > 0) {
      for (let i = 0; i < knownChunkCount; i++) {
        chunks.delete([recordingId, i]);
      }
    } else if (typeof chunks.openCursor === 'function') {
      const cursorReq = chunks.openCursor();
      cursorReq.onsuccess = () => {
        const cur = cursorReq.result;
        if (!cur) return;
        const k = cur.key;
        if (Array.isArray(k) && k[0] === recordingId) {
          cur.delete();
        }
        cur.continue();
      };
    }

    meta.delete(recordingId);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('Failed to purge discarded recording media'));
  });
}
