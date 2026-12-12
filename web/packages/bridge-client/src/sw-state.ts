import type {
  ActiveRecordingMeta,
  PendingCaptureMeta,
  PendingCeremonyMeta,
} from '@wingwalk/protocol';

export interface StorageAreaLike {
  get(keys: Record<string, unknown>): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  setAccessLevel?: (opts: { accessLevel: 'TRUSTED_CONTEXTS' | 'TRUSTED_AND_UNTRUSTED_CONTEXTS' }) => Promise<void>;
}

export interface SwSessionSnapshot {
  readonly sessionToken: string;
  readonly site: string;
  readonly bridgeId: string;
  readonly bridgeUrl: string;
  readonly allowedSiteOrigins: readonly string[];
  readonly activeRecordings: Readonly<Record<string, ActiveRecordingMeta>>;
  readonly lastWatchReceipt: {
    readonly tabId: number;
    readonly origin: string;
    readonly recordingId: string;
    readonly discard: boolean;
  } | null;
  readonly pendingCaptures: Readonly<Record<string, PendingCaptureMeta>>;
  readonly pendingCeremonies: Readonly<Record<string, PendingCeremonyMeta>>;
}

const DEFAULT_SW_STATE: SwSessionSnapshot = {
  sessionToken: '', site: '', bridgeId: '', bridgeUrl: '',
  allowedSiteOrigins: [],
  activeRecordings: {},
  lastWatchReceipt: null,
  pendingCaptures: {},
  pendingCeremonies: {},
};

/**
 * Durable MV3 Service Worker state store backed strictly by `chrome.storage.session`
 * (`TRUSTED_CONTEXTS` only). Survives SW idle termination and 5-minute port resets.
 */
export class DurableSwSessionStore {
  private readonly storage: StorageAreaLike;
  private readonly now: () => number;

  constructor(storage: StorageAreaLike, now: () => number = () => Date.now()) {
    this.storage = storage;
    this.now = now;
  }

  async hardenAccessLevel(): Promise<void> {
    if (typeof this.storage.setAccessLevel === 'function') {
      await this.storage.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    }
  }

  async load(): Promise<SwSessionSnapshot> {
    const raw = await this.storage.get({ ...DEFAULT_SW_STATE });
    return {
      sessionToken: typeof raw['sessionToken'] === 'string' ? raw['sessionToken'] : '',
      site: typeof raw['site'] === 'string' ? raw['site'] : '',
      bridgeId: typeof raw['bridgeId'] === 'string' ? raw['bridgeId'] : '',
      bridgeUrl: typeof raw['bridgeUrl'] === 'string' ? raw['bridgeUrl'] : '',
      allowedSiteOrigins: Array.isArray(raw['allowedSiteOrigins'])
        ? raw['allowedSiteOrigins'].filter((x): x is string => typeof x === 'string')
        : [],
      activeRecordings:
        typeof raw['activeRecordings'] === 'object' && raw['activeRecordings'] !== null
          ? (raw['activeRecordings'] as Record<string, ActiveRecordingMeta>)
          : {},
      lastWatchReceipt: typeof raw['lastWatchReceipt'] === 'object' && raw['lastWatchReceipt'] !== null
        ? raw['lastWatchReceipt'] as SwSessionSnapshot['lastWatchReceipt'] : null,
      pendingCaptures:
        typeof raw['pendingCaptures'] === 'object' && raw['pendingCaptures'] !== null
          ? (raw['pendingCaptures'] as Record<string, PendingCaptureMeta>)
          : {},
      pendingCeremonies:
        typeof raw['pendingCeremonies'] === 'object' && raw['pendingCeremonies'] !== null
          ? (raw['pendingCeremonies'] as Record<string, PendingCeremonyMeta>)
          : {},
    };
  }

  async setSessionToken(token: string, site = '', bridgeId = '', bridgeUrl = ''): Promise<void> {
    await this.storage.set({ ...DEFAULT_SW_STATE, sessionToken: token, site, bridgeId, bridgeUrl });
  }

  async allowOrigin(origin: string): Promise<void> {
    const norm = origin.trim().replace(/\/+$/, '').toLowerCase();
    if (!/^https?:\/\//i.test(norm)) return;
    const state = await this.load();
    if (state.allowedSiteOrigins.includes(norm)) return;
    const next = [...state.allowedSiteOrigins, norm].slice(-64);
    await this.storage.set({ allowedSiteOrigins: next });
  }

  async isOriginAllowed(origin: string): Promise<boolean> {
    const norm = origin.trim().replace(/\/+$/, '').toLowerCase();
    if (!norm) return false;
    const state = await this.load();
    return state.allowedSiteOrigins.includes(norm);
  }

  async putRecording(meta: ActiveRecordingMeta): Promise<void> {
    const state = await this.load();
    await this.storage.set({
      activeRecordings: { ...state.activeRecordings, [String(meta.tabId)]: meta },
    });
  }

  // Only one bridge Watch can be active. Replace expired worker metadata
  // only after a new start has been acknowledged by that same bridge.
  async startWatch(meta: ActiveRecordingMeta): Promise<void> {
    await this.storage.set({ activeRecordings: { [String(meta.tabId)]: meta }, lastWatchReceipt: null });
  }

  async getRecording(tabId: number): Promise<ActiveRecordingMeta | null> {
    const state = await this.load();
    return state.activeRecordings[String(tabId)] ?? null;
  }

  async deleteRecording(tabId: number, receipt?: NonNullable<SwSessionSnapshot['lastWatchReceipt']>): Promise<ActiveRecordingMeta | null> {
    const state = await this.load();
    const key = String(tabId);
    const existing = state.activeRecordings[key] ?? null;
    if (!existing || (receipt && existing.recordingId !== receipt.recordingId)) return null;
    const next = { ...state.activeRecordings };
    delete next[key];
    // Keep one content-script acknowledgement, never a copy of Watch data.
    await this.storage.set({ activeRecordings: next, ...(receipt ? { lastWatchReceipt: receipt } : {}) });
    return existing;
  }

  async reapOrphanedRecordings(liveTabIds: ReadonlySet<number>): Promise<ActiveRecordingMeta[]> {
    const state = await this.load();
    const orphaned: ActiveRecordingMeta[] = [];
    const remaining: Record<string, ActiveRecordingMeta> = {};
    for (const [k, rec] of Object.entries(state.activeRecordings)) {
      if (liveTabIds.has(rec.tabId)) {
        remaining[k] = rec;
      } else {
        orphaned.push(rec);
      }
    }
    if (orphaned.length > 0) {
      await this.storage.set({ activeRecordings: remaining });
    }
    return orphaned;
  }

  async putPendingCapture(meta: PendingCaptureMeta): Promise<void> {
    const state = await this.load();
    const t = this.now();
    const next: Record<string, PendingCaptureMeta> = {};
    for (const [id, entry] of Object.entries(state.pendingCaptures)) {
      if (entry.expiresAtMs > t) next[id] = entry;
    }
    next[meta.captureId] = meta;
    await this.storage.set({ pendingCaptures: next });
  }

  async takePendingCapture(captureId: string): Promise<PendingCaptureMeta | null> {
    const state = await this.load();
    const entry = state.pendingCaptures[captureId] ?? null;
    if (!entry) return null;
    const next = { ...state.pendingCaptures };
    delete next[captureId];
    await this.storage.set({ pendingCaptures: next });
    return entry.expiresAtMs > this.now() ? entry : null;
  }

  async putPendingCeremony(meta: PendingCeremonyMeta): Promise<void> {
    const state = await this.load();
    const t = this.now();
    const next: Record<string, PendingCeremonyMeta> = {};
    for (const [id, entry] of Object.entries(state.pendingCeremonies)) {
      if (entry.expiresAtMs > t) next[id] = entry;
    }
    next[meta.challengeId] = meta;
    await this.storage.set({ pendingCeremonies: next });
  }

  async removePendingCeremony(challengeId: string): Promise<void> {
    const state = await this.load();
    if (!(challengeId in state.pendingCeremonies)) return;
    const next = { ...state.pendingCeremonies };
    delete next[challengeId];
    await this.storage.set({ pendingCeremonies: next });
  }
}
