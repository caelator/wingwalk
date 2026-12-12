import type { WatchEvent } from '@wingwalk/protocol';
import { scrubSensitiveUrl } from './redaction.ts';
import { MAIN_TAP_EVENT_PREFIX } from './dom-collector.ts';

export interface MainTapGlobals {
  fetch?: typeof globalThis.fetch;
  XMLHttpRequest?: {
    prototype: {
      open: (...args: unknown[]) => unknown;
      send: (...args: unknown[]) => unknown;
    };
  };
  history?: {
    pushState: (...args: unknown[]) => unknown;
    replaceState: (...args: unknown[]) => unknown;
  };
  console?: {
    warn: (...args: unknown[]) => unknown;
    error: (...args: unknown[]) => unknown;
  };
  location?: { href: string; pathname: string; search: string; hash: string };
  performance?: { now(): number };
  dispatchEvent?: (ev: Event) => boolean;
}

export interface MainWorldTapOptions {
  readonly startEpochMs: number;
  readonly emit?: (ev: WatchEvent) => void;
  readonly nonce?: string;
  readonly ignoreOriginPrefix?: string;
  readonly globals?: MainTapGlobals;
}

/**
 * Safely computes XHR response byte length WITHOUT throwing `InvalidStateError`
 * when `xhr.responseType` is `'arraybuffer'`, `'blob'`, `'json'`, or `'document'`.
 */
export function safeXhrResponseBytes(xhr: {
  responseType?: string;
  responseText?: string;
  response?: unknown;
  getResponseHeader?: (name: string) => string | null;
}): number {
  const cl = xhr.getResponseHeader?.('content-length');
  if (cl) {
    const n = Number(cl);
    if (Number.isFinite(n) && n >= 0) return Math.round(n);
  }
  const rt = xhr.responseType ?? '';
  if (rt === '' || rt === 'text') {
    try {
      return typeof xhr.responseText === 'string' ? xhr.responseText.length : 0;
    } catch {
      return 0;
    }
  }
  if (rt === 'arraybuffer' && xhr.response instanceof ArrayBuffer) {
    return xhr.response.byteLength;
  }
  if (rt === 'blob' && typeof Blob !== 'undefined' && xhr.response instanceof Blob) {
    return xhr.response.size;
  }
  if (rt === 'json' && xhr.response !== null && xhr.response !== undefined) {
    try {
      return JSON.stringify(xhr.response).length;
    } catch {
      return 0;
    }
  }
  return 0;
}

/**
 * Extracts accurate HTTP method from either `init.method` or a `Request` instance.
 */
export function extractFetchMethod(input: unknown, init?: { method?: string }): string {
  if (init && typeof init.method === 'string' && init.method.trim()) {
    return init.method.trim().toUpperCase();
  }
  if (input && typeof input === 'object' && 'method' in input) {
    const m = (input as { method?: unknown }).method;
    if (typeof m === 'string' && m.trim()) return m.trim().toUpperCase();
  }
  return 'GET';
}

export function extractFetchUrl(input: unknown): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  if (input && typeof input === 'object' && 'url' in input) {
    return String((input as { url?: unknown }).url ?? '');
  }
  return String(input ?? '');
}

export function matchesIgnoredOrigin(
  rawUrl: string,
  ignoreOriginPrefix: string | undefined,
  baseHref = 'http://localhost'
): boolean {
  if (!ignoreOriginPrefix) return false;
  try {
    const targetOrigin = new URL(rawUrl, baseHref).origin;
    const ignoredOrigin = new URL(ignoreOriginPrefix).origin;
    return targetOrigin === ignoredOrigin;
  } catch {
    return false;
  }
}

/**
 * Tier 2 opt-in, non-destructive `MAIN`-world telemetry tap.
 *
 * Uses chained proxy wrappers guarded by an `active` flag:
 * - If another SDK (Sentry/Datadog/Next.js) wraps `fetch`/`XHR`/`history` while Watch is active,
 *   `stop()` flips `active = false` (pass-through) or only unwraps when the global still points
 *   to our exact wrapper — NEVER clobbering third-party wrappers!
 */
export class MainWorldTap {
  private readonly opts: MainWorldTapOptions;
  private readonly g: MainTapGlobals;
  private active = false;
  private installed = false;
  private lastRoute = '';
  private readonly teardownChecks: (() => boolean)[] = [];

  constructor(opts: MainWorldTapOptions) {
    this.opts = opts;
    this.g = opts.globals ?? (globalThis as unknown as MainTapGlobals);
  }

  private tNow(): number {
    return Math.max(0, Math.round(Date.now() - this.opts.startEpochMs));
  }

  private perfNow(): number {
    return this.g.performance?.now() ?? Date.now();
  }

  private emit(ev: WatchEvent): void {
    if (!this.active) return;
    if (this.opts.emit) {
      this.opts.emit(ev);
      return;
    }
    if (this.opts.nonce && typeof CustomEvent === 'function' && this.g.dispatchEvent) {
      this.g.dispatchEvent(
        new CustomEvent(`${MAIN_TAP_EVENT_PREFIX}${this.opts.nonce}`, { detail: ev })
      );
    }
  }

  start(): void {
    this.active = true;
    if (this.installed) return;
    this.installed = true;
    const loc = this.g.location;
    this.lastRoute = loc ? `${loc.pathname}${loc.search}${loc.hash}` : '';

    // 1. Chained non-destructive fetch tap
    if (typeof this.g.fetch === 'function') {
      const prevFetch = this.g.fetch;
      const tap = this;
      const wrappedFetch: typeof globalThis.fetch = async function (
        this: unknown,
        input: RequestInfo | URL,
        init?: RequestInit
      ) {
        if (!tap.active) return await prevFetch.call(this, input, init);
        const rawUrl = extractFetchUrl(input);
        const baseHref = tap.g.location?.href ?? 'http://localhost';
        if (matchesIgnoredOrigin(rawUrl, tap.opts.ignoreOriginPrefix, baseHref)) {
          return await prevFetch.call(this, input, init);
        }
        const method = extractFetchMethod(input, init);
        const safeUrl = scrubSensitiveUrl(rawUrl, baseHref);
        const t0 = tap.perfNow();
        try {
          const res = await prevFetch.call(this, input, init);
          tap.emit({
            tMs: tap.tNow(),
            type: 'network_call',
            method,
            url: safeUrl,
            status: res.status,
            durationMs: Math.max(0, Math.round(tap.perfNow() - t0)),
            ok: res.ok,
            reqBytes: 0,
            respBytes: Number(res.headers.get('content-length') || 0),
            errorSnippet: res.ok ? null : res.statusText || null,
          });
          return res;
        } catch (err) {
          tap.emit({
            tMs: tap.tNow(),
            type: 'network_call',
            method,
            url: safeUrl,
            status: 0,
            durationMs: Math.max(0, Math.round(tap.perfNow() - t0)),
            ok: false,
            reqBytes: 0,
            respBytes: 0,
            errorSnippet: String(err).slice(0, 120),
          });
          throw err;
        }
      };
      this.g.fetch = wrappedFetch;
      this.teardownChecks.push(() => {
        if (this.g.fetch === wrappedFetch) {
          this.g.fetch = prevFetch;
          return true;
        }
        return false;
      });
    }

    // 2. Chained non-destructive XHR tap (safe on binary/blob/json responseTypes)
    if (this.g.XMLHttpRequest?.prototype) {
      const proto = this.g.XMLHttpRequest.prototype;
      const prevOpen = proto.open;
      const prevSend = proto.send;
      const tap = this;
      const xhrMeta = new WeakMap<object, { method: string; url: string }>();

      const wrappedOpen = function (this: object, method: unknown, url: unknown, ...rest: unknown[]) {
        if (tap.active) {
          xhrMeta.set(this, {
            method: String(method || 'GET').toUpperCase(),
            url: String(url || ''),
          });
        }
        return prevOpen.call(this, method, url, ...rest);
      };

      const wrappedSend = function (
        this: {
          status?: number;
          statusText?: string;
          responseType?: string;
          responseText?: string;
          response?: unknown;
          getResponseHeader?: (name: string) => string | null;
          addEventListener?: (name: string, fn: () => void, opts?: { once?: boolean }) => void;
        },
        ...args: unknown[]
      ) {
        const meta = xhrMeta.get(this);
        const baseHref = tap.g.location?.href ?? 'http://localhost';
        if (
          tap.active &&
          meta &&
          meta.url &&
          !matchesIgnoredOrigin(meta.url, tap.opts.ignoreOriginPrefix, baseHref) &&
          typeof this.addEventListener === 'function'
        ) {
          const t0 = tap.perfNow();
          const safeUrl = scrubSensitiveUrl(meta.url, baseHref);
          this.addEventListener(
            'loadend',
            () => {
              const st = typeof this.status === 'number' ? this.status : 0;
              tap.emit({
                tMs: tap.tNow(),
                type: 'network_call',
                method: meta.method,
                url: safeUrl,
                status: st,
                durationMs: Math.max(0, Math.round(tap.perfNow() - t0)),
                ok: st >= 200 && st < 400,
                reqBytes: 0,
                respBytes: safeXhrResponseBytes(this),
                errorSnippet: st >= 400 ? this.statusText || null : null,
              });
            },
            { once: true }
          );
        }
        return prevSend.call(this, ...args);
      };

      proto.open = wrappedOpen;
      proto.send = wrappedSend;
      this.teardownChecks.push(() => {
        let restored = true;
        if (proto.open === wrappedOpen) proto.open = prevOpen;
        else restored = false;
        if (proto.send === wrappedSend) proto.send = prevSend;
        else restored = false;
        return restored;
      });
    }

    // 3. Chained history SPA route tap
    if (this.g.history) {
      const hist = this.g.history;
      const prevPush = hist.pushState;
      const prevReplace = hist.replaceState;
      const tap = this;
      const checkRoute = () => {
        const l = tap.g.location;
        if (!l) return;
        const next = `${l.pathname}${l.search}${l.hash}`;
        if (next !== tap.lastRoute) {
          tap.emit({
            tMs: tap.tNow(),
            type: 'route_change',
            from: scrubSensitiveUrl(tap.lastRoute),
            to: scrubSensitiveUrl(next),
          });
          tap.lastRoute = next;
        }
      };
      const wrappedPush = function (this: unknown, ...args: unknown[]) {
        const r = prevPush.apply(this, args);
        if (tap.active) checkRoute();
        return r;
      };
      const wrappedReplace = function (this: unknown, ...args: unknown[]) {
        const r = prevReplace.apply(this, args);
        if (tap.active) checkRoute();
        return r;
      };
      hist.pushState = wrappedPush;
      hist.replaceState = wrappedReplace;
      this.teardownChecks.push(() => {
        let restored = true;
        if (hist.pushState === wrappedPush) hist.pushState = prevPush;
        else restored = false;
        if (hist.replaceState === wrappedReplace) hist.replaceState = prevReplace;
        else restored = false;
        return restored;
      });
    }

    // 4. Chained console warn/error tap
    if (this.g.console) {
      const con = this.g.console;
      const prevWarn = con.warn;
      const prevError = con.error;
      const tap = this;
      const wrappedWarn = function (this: unknown, ...args: unknown[]) {
        if (tap.active) {
          tap.emit({
            tMs: tap.tNow(),
            type: 'app_log',
            level: 'warn',
            source: 'console.warn',
            message: args.map(String).join(' ').slice(0, 240),
          });
        }
        return prevWarn.apply(this, args);
      };
      const wrappedError = function (this: unknown, ...args: unknown[]) {
        if (tap.active) {
          tap.emit({
            tMs: tap.tNow(),
            type: 'app_log',
            level: 'error',
            source: 'console.error',
            message: args.map(String).join(' ').slice(0, 240),
          });
        }
        return prevError.apply(this, args);
      };
      con.warn = wrappedWarn;
      con.error = wrappedError;
      this.teardownChecks.push(() => {
        let restored = true;
        if (con.warn === wrappedWarn) con.warn = prevWarn;
        else restored = false;
        if (con.error === wrappedError) con.error = prevError;
        else restored = false;
        return restored;
      });
    }
  }

  stop(): void {
    this.active = false;
    // Restore globals ONLY if no subsequent wrapper chained on top of us.
    // Keep `installed = true` if any wrapper stayed chained so re-starting doesn't stack duplicates.
    let allRestored = true;
    const remaining: (() => boolean)[] = [];
    for (const check of this.teardownChecks.splice(0)) {
      if (!check()) {
        allRestored = false;
        remaining.push(check);
      }
    }
    this.teardownChecks.push(...remaining);
    if (allRestored) {
      this.installed = false;
    }
  }
}
