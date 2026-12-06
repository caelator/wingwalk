import type { WatchEvent } from '@wingwalk/protocol';

const SENSITIVE_AUTOCOMPLETE_RE =
  /(current-password|new-password|one-time-code|cc-number|cc-csc|cc-exp|cc-name|webauthn)/i;
const SENSITIVE_IDENT_RE =
  /(password|passwd|passcode|secret|token|api[-_]?key|credit[-_]?card|card[-_]?num|cvv|cvc|ssn|otp)/i;
const SENSITIVE_QUERY_KEY_RE =
  /(^|[._-])(token|key|api_?key|code|auth|authorization|password|passwd|secret|sig|signature|jwt|session|access_token|refresh_token|id_token|client_secret|credential)($|[._-])/i;

export interface ElementLike {
  readonly nodeType?: number;
  readonly tagName?: string;
  readonly type?: string;
  readonly name?: string;
  readonly id?: string;
  readonly value?: string;
  readonly isContentEditable?: boolean;
  getAttribute?(name: string): string | null;
  closest?(selector: string): unknown;
}

/**
 * Capture-time detector for `[data-wingwalk-redact]` subtrees (ANY element tag!)
 * as well as password, credential, OTP, credit-card, and secret inputs.
 */
export function isSensitiveInputElement(target: unknown): boolean {
  if (!target || typeof target !== 'object') return false;
  const el = target as ElementLike;
  if (el.nodeType !== undefined && el.nodeType !== 1) return false;

  // Check explicit [data-wingwalk-redact] BEFORE tag filtering so <div>/<span>/<button>
  // inside redacted regions never leak clicked text!
  if (el.getAttribute?.('data-wingwalk-redact') !== null && el.getAttribute?.('data-wingwalk-redact') !== undefined) {
    return true;
  }
  if (typeof el.closest === 'function' && el.closest('[data-wingwalk-redact]')) {
    return true;
  }

  const tag = (el.tagName ?? '').toLowerCase();
  if (tag !== 'input' && tag !== 'textarea' && !el.isContentEditable) return false;

  const type = String(el.type ?? '').toLowerCase();
  if (type === 'password') return true;

  const ac = String(el.getAttribute?.('autocomplete') ?? '').toLowerCase();
  if (ac && SENSITIVE_AUTOCOMPLETE_RE.test(ac)) return true;

  const ident = `${el.name ?? ''} ${el.id ?? ''} ${el.getAttribute?.('aria-label') ?? ''}`;
  if (SENSITIVE_IDENT_RE.test(ident)) return true;

  return false;
}

function scrubParamPairs(rawParams: string): string {
  const params = new URLSearchParams(rawParams);
  let mutated = false;
  for (const k of Array.from(new Set(params.keys()))) {
    if (SENSITIVE_QUERY_KEY_RE.test(k)) {
      params.set(k, '[REDACTED]');
      mutated = true;
    }
  }
  return mutated ? params.toString() : rawParams;
}

function scrubHashFragment(rawHash: string): string {
  if (!rawHash || rawHash === '#') return rawHash;
  const body = rawHash.slice(1);
  // Handle SPA hash routes with query strings: `#/callback?token=abc&page=2`
  const qIdx = body.indexOf('?');
  if (qIdx !== -1) {
    const prefix = body.slice(0, qIdx + 1);
    const qs = body.slice(qIdx + 1);
    return `#${prefix}${scrubParamPairs(qs)}`;
  }
  // Handle OAuth implicit-flow fragments: `#access_token=abc&token_type=bearer&state=ok`
  if (body.includes('=')) {
    return `#${scrubParamPairs(body)}`;
  }
  return rawHash;
}

/**
 * Scrubs URL userinfo, sensitive query params, AND sensitive `#hash` OAuth/secret fragments
 * (`token`, `key`, `code`, `auth`, `password`, `secret`, `sig`, etc.) before leaving the tab.
 */
export function scrubSensitiveUrl(rawUrl: string, baseHref = 'http://localhost'): string {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed, baseHref);
    parsed.username = '';
    parsed.password = '';
    for (const k of Array.from(new Set(parsed.searchParams.keys()))) {
      if (SENSITIVE_QUERY_KEY_RE.test(k)) {
        parsed.searchParams.set(k, '[REDACTED]');
      }
    }
    if (parsed.hash) {
      parsed.hash = scrubHashFragment(parsed.hash);
    }
    const serialized = parsed.toString();
    if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && serialized.startsWith(parsed.origin)) {
      return serialized.slice(parsed.origin.length).slice(0, 240);
    }
    return serialized.slice(0, 240);
  } catch {
    return trimmed
      .replace(/\/\/[^/@]+@/, '//')
      .replace(
        /([?&#](?:[^=&#]*(?:token|key|code|auth|password|passwd|secret|sig)[^=&#]*)=)[^&#]*/gi,
        '$1[REDACTED]'
      )
      .slice(0, 240);
  }
}

export function redactTextForTarget(target: unknown, rawText: string | null | undefined): string | null {
  if (isSensitiveInputElement(target)) return '[REDACTED]';
  const trimmed = String(rawText ?? '').trim().replace(/\s+/g, ' ');
  return trimmed ? trimmed.slice(0, 80) : null;
}

export function sanitizeTelemetryEvent(ev: WatchEvent): WatchEvent {
  if (ev.type === 'network_call') {
    return {
      ...ev,
      url: scrubSensitiveUrl(ev.url),
      ...(ev.errorSnippet ? { errorSnippet: ev.errorSnippet.slice(0, 160) } : {}),
    };
  }
  if (ev.type === 'route_change') {
    return {
      ...ev,
      from: scrubSensitiveUrl(ev.from),
      to: scrubSensitiveUrl(ev.to),
    };
  }
  return ev;
}
