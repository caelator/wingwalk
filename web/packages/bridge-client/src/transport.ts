import type {
  ActionIntent,
  AuthPollResult,
  CouncilResponse,
  DeliberationMode,
  GateRequired,
  HealthResponse,
  MediaUploadResult,
  NativeMessagingRequest,
  NativeMessagingResponse,
} from '@wingwalk/protocol';
import {
  PROTOCOL_HEADER,
  PROTOCOL_VERSION,
  isProtocolCompatible,
  parseAuthPollResult,
  parseGateRequired,
  validateHealthResponse,
  validateLoopbackOrigin,
} from '@wingwalk/protocol';

export interface TransportResult {
  readonly status: number;
  readonly ok: boolean;
  readonly data: unknown;
}

export interface SseSubscription {
  close(): void;
}

export interface BinaryTransportResult {
  readonly status: number;
  readonly ok: boolean;
  readonly blob: Blob | null;
  readonly headers: Readonly<Record<string, string>>;
}

export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
export const MAX_SSE_BUFFER_BYTES = 1024 * 1024; // 1 MiB hard ceiling per buffered SSE chunk sequence

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

// Explain and repair can span several provider calls. A timeout never retries a mutation.
function requestDeadline(path: string): number {
  return ['/api/explain', '/api/repair', '/api/repair/approve', '/api/deploy'].includes(path)
    ? 300_000 : DEFAULT_REQUEST_TIMEOUT_MS;
}

export interface BridgeTransport {
  setSessionScope?(token: string, site: string, bridgeId?: string): void;
  readonly kind: 'native_messaging' | 'loopback_http';
  requestJson(
    path: string,
    body?: Record<string, unknown>,
    opts?: {
      readonly method?: 'GET' | 'POST';
      readonly token?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
    }
  ): Promise<TransportResult>;
  requestBinary?(
    path: string,
    opts?: {
      readonly method?: 'GET';
      readonly token?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
    }
  ): Promise<BinaryTransportResult>;
  uploadBinary(
    bytes: Uint8Array,
    mimeType: string,
    opts?: {
      readonly token?: string;
      readonly filename?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
    }
  ): Promise<MediaUploadResult>;
  subscribeEvents(
    canonicalId: string,
    opts: {
      readonly token?: string;
      readonly pageOrigin?: string;
      readonly site?: string;
      readonly onOpen?: () => void;
      readonly onUpdate: (snap: CouncilResponse) => void;
      readonly onUnauthorized: () => void;
      readonly onError: (err: Error) => void;
      readonly onReconnecting?: (attempt: number, delayMs: number) => void;
      readonly onClose?: () => void;
      readonly reconnect?: boolean;
    }
  ): SseSubscription;
}

function createTimedSignal(
  timeoutMs: number,
  outer?: AbortSignal
): { signal: AbortSignal; cleanup: () => void } {
  const ctrl = new AbortController();
  const onOuterAbort = () => ctrl.abort(outer?.reason);
  if (outer) {
    if (outer.aborted) {
      ctrl.abort(outer.reason);
    } else {
      outer.addEventListener('abort', onOuterAbort, { once: true });
    }
  }
  const timer = setTimeout(() => {
    ctrl.abort(new Error(`Request timed out after ${timeoutMs}ms. Outcome unknown. Refresh before retrying.`));
  }, timeoutMs);
  return {
    signal: ctrl.signal,
    cleanup: () => {
      clearTimeout(timer);
      if (outer) outer.removeEventListener('abort', onOuterAbort);
    },
  };
}

export interface NativePortLike {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(cb: (msg: unknown) => void): void; removeListener(cb: (msg: unknown) => void): void };
  onDisconnect: { addListener(cb: () => void): void; removeListener(cb: () => void): void };
}

/**
 * Primary MV3 transport: Chrome Native Messaging (`chrome.runtime.connectNative`)
 * framed RPC — eliminates localhost port discovery and CORS surface for the extension.
 */
export class NativeMessagingTransport implements BridgeTransport {
  readonly kind = 'native_messaging' as const;
  private scope = { token: '', site: '', bridgeId: '' };
  setSessionScope(token: string, site: string, bridgeId = ''): void {
    this.scope = { token, site, bridgeId };
  }

  private readonly connectPort: () => NativePortLike;
  private port: NativePortLike | null = null;
  private seq = 0;
  private readonly pending = new Map<
    string,
    { resolve: (r: TransportResult) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> }
  >();

  constructor(connectPort: () => NativePortLike) {
    this.connectPort = connectPort;
  }

  disconnect(): void {
    const p = this.port;
    this.port = null;
    for (const [id, waiter] of this.pending.entries()) {
      this.pending.delete(id);
      clearTimeout(waiter.timer);
      waiter.reject(new Error('Native Messaging transport closed'));
    }
    try {
      p?.disconnect();
    } catch {
      // ignore already-disconnected port
    }
  }

  private ensurePort(): NativePortLike {
    if (this.port) return this.port;
    const p = this.connectPort();
    p.onMessage.addListener((raw) => {
      const msg = raw as NativeMessagingResponse;
      if (!msg || typeof msg.id !== 'string') return;
      const waiter = this.pending.get(msg.id);
      if (!waiter) return;
      this.pending.delete(msg.id);
      clearTimeout(waiter.timer);
      if (msg.ok) {
        waiter.resolve({ status: msg.status, ok: msg.status >= 200 && msg.status < 300, data: msg.result });
      } else {
        waiter.resolve({
          status: msg.status || 500,
          ok: false,
          data: msg.data ?? { error: msg.error },
        });
      }
    });
    p.onDisconnect.addListener(() => {
      this.port = null;
      for (const [id, waiter] of this.pending.entries()) {
        this.pending.delete(id);
        clearTimeout(waiter.timer);
        waiter.reject(new Error('Native Messaging host disconnected'));
      }
    });
    this.port = p;
    return p;
  }

  async requestJson(
    path: string,
    body?: Record<string, unknown>,
    opts?: { readonly method?: 'GET' | 'POST'; readonly token?: string; readonly timeoutMs?: number }
  ): Promise<TransportResult> {
    const id = `nm_${++this.seq}`;
    const port = this.ensurePort();
    const timeoutMs = opts?.timeoutMs ?? requestDeadline(path);
    const req: NativeMessagingRequest = {
      id,
      protocolVersion: PROTOCOL_VERSION,
      method: path,
      params: {
        ...(body ?? {}),
        ...(opts?.token ? { authToken: opts.token } : {}),
        ...(opts?.token && opts.token === this.scope.token && this.scope.site
          ? { authSite: this.scope.site, authBridgeId: this.scope.bridgeId } : {}),
        ...(opts?.method ? { httpMethod: opts.method } : {}),
      },
    };
    return await new Promise<TransportResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) {
          reject(new Error(`Native Messaging request timed out after ${timeoutMs}ms (${path})`));
        }
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        port.postMessage(req);
      } catch (err) {
        if (this.pending.delete(id)) {
          clearTimeout(timer);
        }
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  async uploadBinary(
    bytes: Uint8Array,
    mimeType: string,
    opts?: { readonly token?: string; readonly filename?: string }
  ): Promise<MediaUploadResult> {
    // Chunked base64 frame under Chromium's 1 MiB native messaging message cap.
    const CHUNK_BYTES = 512 * 1024;
    const uploadId = `up_${Date.now()}_${++this.seq}`;
    const totalChunks = Math.max(1, Math.ceil(bytes.byteLength / CHUNK_BYTES));
    let lastRes: TransportResult | null = null;
    for (let i = 0; i < totalChunks; i++) {
      const slice = bytes.subarray(i * CHUNK_BYTES, (i + 1) * CHUNK_BYTES);
      lastRes = await this.requestJson(
        '/api/media/upload/chunk',
        {
          uploadId,
          chunkIndex: i,
          totalChunks,
          mimeType,
          ...(opts?.filename ? { filename: opts.filename } : {}),
          chunkBase64: bytesToBase64(slice),
        },
        opts?.token ? { token: opts.token } : undefined
      );
      if (!lastRes.ok) {
        throw new Error(`Native media chunk upload failed (HTTP ${lastRes.status})`);
      }
    }
    return lastRes!.data as MediaUploadResult;
  }

  subscribeEvents(
    canonicalId: string,
    opts: {
      readonly token?: string;
      readonly pageOrigin?: string;
      readonly site?: string;
      readonly onOpen?: () => void;
      readonly onUpdate: (snap: CouncilResponse) => void;
      readonly onUnauthorized: () => void;
      readonly onError: (err: Error) => void;
      readonly onReconnecting?: (attempt: number, delayMs: number) => void;
      readonly onClose?: () => void;
      readonly reconnect?: boolean;
    }
  ): SseSubscription {
    let closed = false;
    let opened = false;
    const poll = async () => {
      while (!closed) {
        try {
          const res = await this.requestJson(
            '/api/session',
            {
              id: canonicalId,
              ...(opts.pageOrigin ? { pageOrigin: opts.pageOrigin } : {}),
              ...(opts.site ? { site: opts.site } : {}),
            },
            opts.token ? { token: opts.token } : undefined
          );
          if (res.status === 401) {
            closed = true;
            opts.onUnauthorized();
            return;
          }
          if (!res.ok) {
            opts.onError(new Error(`Session sync failed (HTTP ${res.status})`));
            return;
          }
          if (!opened) {
            opened = true;
            opts.onOpen?.();
          }
          const snap = res.data as CouncilResponse;
          opts.onUpdate(snap);
          if (snap.session && !snap.session.loading && !snap.repair) {
            closed = true;
            opts.onClose?.();
            return;
          }
        } catch (err) {
          if (!closed) opts.onError(err instanceof Error ? err : new Error(String(err)));
          return;
        }
        await new Promise((r) => setTimeout(r, 400));
      }
    };
    void poll();
    return {
      close() {
        closed = true;
      },
    };
  }
}

export type FetchLike = typeof globalThis.fetch;

/**
 * Fallback/Direct transport: Ephemeral Loopback HTTP/SSE (`X-Wingwalk-Protocol: 2`),
 * HMAC/HKDF bridge verification, binary `POST /api/media/upload`, and 401 auto-aborting SSE.
 */
export class LoopbackHttpTransport implements BridgeTransport {
  readonly kind = 'loopback_http' as const;
  private scope = { token: '', site: '' };
  setSessionScope(token: string, site: string): void {
    this.scope = { token, site };
  }

  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;

  constructor(baseUrl: string, fetchImpl: FetchLike = globalThis.fetch.bind(globalThis)) {
    this.baseUrl = validateLoopbackOrigin(baseUrl);
    this.fetchImpl = fetchImpl;
  }

  get origin(): string {
    return this.baseUrl;
  }

  async verifyBridgeHandshake(
    sessionToken: string,
    clientOrigin: string
  ): Promise<{ readonly bridgeId: string; readonly protocol: string }> {
    if (!sessionToken) throw new Error('Session token required for handshake.');
    const nonce = randomHex(16);
    const sessionHint = await sha256Hex(sessionToken);
    const site = this.scope.token === sessionToken ? this.scope.site : '';
    const res = await this.fetchImpl(
      `${this.baseUrl}/api/handshake?nonce=${nonce}${site ? `&sessionHint=${sessionHint}&site=${encodeURIComponent(site)}` : ''}`,
      {
        // Chromium omits Origin on host-permitted extension GETs. The
        // session proof must be bound to the actual calling extension.
        method: site && clientOrigin.startsWith('chrome-extension://') ? 'POST' : 'GET',
        redirect: 'error', signal: AbortSignal.timeout(DEFAULT_REQUEST_TIMEOUT_MS),
        headers: { [PROTOCOL_HEADER]: String(PROTOCOL_VERSION) },
      }
    );
    const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok || !data || typeof data['proof'] !== 'string') {
      throw new Error(
        (data && typeof data['error'] === 'string' && data['error']) ||
          `Bridge handshake failed (HTTP ${res.status})`
      );
    }
    const expected = await hmacSha256Hex(
      sessionToken,
      `wingwalk-server-proof:${nonce}:${clientOrigin.trim().replace(/\/+$/, '').toLowerCase()}`
    );
    if (!constantTimeEqual(expected, data['proof'])) {
      throw new Error('Bridge identity proof mismatch — refusing to send bearer token.');
    }
    if (data['protocolVersion'] !== PROTOCOL_VERSION || data['protocol'] !== 'wingwalk-bridge-v2' ||
        typeof data['bridgeId'] !== 'string' || !data['bridgeId']) {
      throw new Error('Missing or incompatible bridge identity.');
    }
    return { bridgeId: data['bridgeId'], protocol: data['protocol'] };
  }

  async requestJson(
    path: string,
    body?: Record<string, unknown>,
    opts?: {
      readonly method?: 'GET' | 'POST';
      readonly token?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
    }
  ): Promise<TransportResult> {
    const method = opts?.method ?? 'POST';
    const headers: Record<string, string> = {
      [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
    };
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
    }
    if (opts?.token) {
      headers['Authorization'] = `Bearer ${opts.token}`;
      if (opts.token === this.scope.token && this.scope.site) headers['X-Wingwalk-Site'] = this.scope.site;
    }
    const { signal, cleanup } = createTimedSignal(
      opts?.timeoutMs ?? requestDeadline(path),
      opts?.signal
    );
    try {
      const init: RequestInit = {
        redirect: 'error',
        method,
        headers,
        ...(method === 'POST' ? { body: JSON.stringify(body ?? {}) } : {}),
        signal,
      };
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, init);
      const data = await res.json().catch(() => ({}));
      return { status: res.status, ok: res.ok, data };
    } finally {
      cleanup();
    }
  }

  async requestBinary(
    path: string,
    opts?: {
      readonly method?: 'GET';
      readonly token?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
    }
  ): Promise<BinaryTransportResult> {
    const headers: Record<string, string> = {
      [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
    };
    if (opts?.token) {
      headers['Authorization'] = `Bearer ${opts.token}`;
      if (opts.token === this.scope.token && this.scope.site) headers['X-Wingwalk-Site'] = this.scope.site;
    }
    const { signal, cleanup } = createTimedSignal(
      opts?.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
      opts?.signal
    );
    try {
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: opts?.method ?? 'GET',
        redirect: 'error',
        headers,
        signal,
      });
      const outHeaders: Record<string, string> = {};
      res.headers.forEach((v, k) => {
        outHeaders[k.toLowerCase()] = v;
      });
      if (res.status === 204 || !res.ok) {
        return { status: res.status, ok: res.ok, blob: null, headers: outHeaders };
      }
      const blob = await res.blob();
      return { status: res.status, ok: true, blob, headers: outHeaders };
    } finally {
      cleanup();
    }
  }

  /**
   * Streams raw binary media (`image/png`, `image/jpeg`, `audio/wav`) via `POST /api/media/upload`
   * so Watch & Select-Area payloads never hit JSON base64 bloat or 16 MiB body limits.
   */
  async uploadBinary(
    bytes: Uint8Array,
    mimeType: string,
    opts?: {
      readonly token?: string;
      readonly filename?: string;
      readonly signal?: AbortSignal;
      readonly timeoutMs?: number;
    }
  ): Promise<MediaUploadResult> {
    const headers: Record<string, string> = {
      [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
      'Content-Type': mimeType,
    };
    if (opts?.token) {
      headers['Authorization'] = `Bearer ${opts.token}`;
      if (opts.token === this.scope.token && this.scope.site) headers['X-Wingwalk-Site'] = this.scope.site;
    }
    if (opts?.filename) headers['X-Wingwalk-Filename'] = opts.filename;

    const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
      type: mimeType,
    });
    const { signal, cleanup } = createTimedSignal(
      opts?.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
      opts?.signal
    );
    try {
      const res = await this.fetchImpl(`${this.baseUrl}/api/media/upload`, {
        method: 'POST',
        redirect: 'error',
        headers,
        body: blob,
        signal,
      });
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) {
        throw new Error(
          (typeof data['error'] === 'string' && data['error']) ||
            `Binary media upload failed (HTTP ${res.status})`
        );
      }
      return data as unknown as MediaUploadResult;
    } finally {
      cleanup();
    }
  }

  subscribeEvents(
    canonicalId: string,
    opts: {
      readonly token?: string;
      readonly pageOrigin?: string;
      readonly site?: string;
      readonly onOpen?: () => void;
      readonly onUpdate: (snap: CouncilResponse) => void;
      readonly onUnauthorized: () => void;
      readonly onError: (err: Error) => void;
      readonly onReconnecting?: (attempt: number, delayMs: number) => void;
      readonly onClose?: () => void;
      readonly reconnect?: boolean;
    }
  ): SseSubscription {
    const ctrl = new AbortController();
    const shouldReconnect = opts.reconnect ?? true;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    const sleepBackoff = (delayMs: number): Promise<boolean> =>
      new Promise((resolve) => {
        if (ctrl.signal.aborted) {
          resolve(false);
          return;
        }
        const onAbort = () => {
          if (reconnectTimer) {
            clearTimeout(reconnectTimer);
            reconnectTimer = null;
          }
          resolve(false);
        };
        ctrl.signal.addEventListener('abort', onAbort, { once: true });
        reconnectTimer = setTimeout(() => {
          reconnectTimer = null;
          ctrl.signal.removeEventListener('abort', onAbort);
          resolve(!ctrl.signal.aborted);
        }, delayMs);
      });

    const run = async () => {
      const headers: Record<string, string> = {
        [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
        Accept: 'text/event-stream',
      };
      if (opts.token) {
        headers['Authorization'] = `Bearer ${opts.token}`;
        if (opts.token === this.scope.token && this.scope.site) headers['X-Wingwalk-Site'] = this.scope.site;
      }
      const params = new URLSearchParams();
      if (canonicalId) params.set('id', canonicalId);
      if (opts.site && !headers['X-Wingwalk-Site']) params.set('site', opts.site);
      const qs = params.toString();
      const url = qs ? `${this.baseUrl}/api/events?${qs}` : `${this.baseUrl}/api/events`;

      while (!ctrl.signal.aborted) {
        try {
          const res = await this.fetchImpl(url, {
            redirect: 'error',
            method: 'GET',
            headers,
            signal: ctrl.signal,
          });
          if (res.status === 401) {
            ctrl.abort();
            opts.onUnauthorized();
            return;
          }
          if (!res.ok || !res.body) {
            opts.onError(new Error(`SSE stream failed (HTTP ${res.status})`));
          } else {
            attempt = 0;
            opts.onOpen?.();
            const reader = res.body.getReader();
            const decoder = new TextDecoder();
            let buf = '';
            while (!ctrl.signal.aborted) {
              const { done, value } = await reader.read();
              if (done) break;
              const chunk = decoder.decode(value, { stream: true });
              buf += chunk.includes('\r') ? chunk.replace(/\r\n?/g, '\n') : chunk;
              if (buf.length > MAX_SSE_BUFFER_BYTES) {
                await reader.cancel().catch(() => {});
                throw new Error(`SSE buffer exceeded ${MAX_SSE_BUFFER_BYTES} bytes`);
              }
              let idx: number;
              while ((idx = buf.indexOf('\n\n')) !== -1) {
                const frame = buf.slice(0, idx);
                buf = buf.slice(idx + 2);
                let eventName = 'message';
                const dataLines: string[] = [];
                for (const line of frame.split('\n')) {
                  if (!line || line.startsWith(':')) continue;
                  if (line.startsWith('event:')) {
                    eventName = line.slice(6).trim();
                  } else if (line.startsWith('data:')) {
                    const rest = line.slice(5);
                    dataLines.push(rest.startsWith(' ') ? rest.slice(1) : rest);
                  }
                }
                if (dataLines.length === 0) continue;
                const rawData = dataLines.join('\n');
                if (eventName === 'unauthorized') {
                  ctrl.abort();
                  opts.onUnauthorized();
                  return;
                }
                try {
                  const parsed = JSON.parse(rawData) as CouncilResponse;
                  opts.onUpdate(parsed);
                } catch {
                  // Ignore non-JSON SSE heartbeat/comment payloads
                }
              }
            }
            if (!ctrl.signal.aborted) {
              opts.onClose?.();
            }
          }
        } catch (err) {
          if (!ctrl.signal.aborted) {
            opts.onError(err instanceof Error ? err : new Error(String(err)));
          }
        }

        if (ctrl.signal.aborted || !shouldReconnect) {
          return;
        }
        attempt += 1;
        const delayMs = Math.min(15_000, 1000 * 2 ** Math.min(attempt - 1, 4));
        opts.onReconnecting?.(attempt, delayMs);
        const keepGoing = await sleepBackoff(delayMs);
        if (!keepGoing) return;
      }
    };
    void run();
    return {
      close() {
        if (reconnectTimer) {
          clearTimeout(reconnectTimer);
          reconnectTimer = null;
        }
        ctrl.abort();
      },
    };
  }
}

export function constantTimeEqual(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i++) {
    diff |= (i < a.length ? a.charCodeAt(i) : 0) ^ (i < b.length ? b.charCodeAt(i) : 0);
  }
  return diff === 0;
}

export function randomHex(numBytes: number): string {
  const buf = new Uint8Array(numBytes);
  globalThis.crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, enc.encode(message));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  const sliceLen = 8192;
  for (let i = 0; i < bytes.length; i += sliceLen) {
    bin += String.fromCharCode(...bytes.subarray(i, i + sliceLen));
  }
  return globalThis.btoa(bin);
}

export function assertProtocolVersion(health: HealthResponse): void {
  if (!isProtocolCompatible(health.protocolVersion)) {
    throw new Error(
      `Incompatible Wingwalk bridge protocol v${String(health.protocolVersion)} (client requires v${PROTOCOL_VERSION}).`
    );
  }
}

export type {
  ActionIntent,
  AuthPollResult,
  DeliberationMode,
  GateRequired,
  HealthResponse,
};
export { parseAuthPollResult, parseGateRequired, validateHealthResponse };
