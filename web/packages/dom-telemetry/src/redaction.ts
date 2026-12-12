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

const INLINE_URL_RE = /https?:\/\/[^\s"'<>]+/gi;
const BEARER_OR_BASIC_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g;
const KNOWN_SECRET_TOKEN_RE =
  /\b(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g;
const KV_SECRET_RE =
  /(\b(?:password|passwd|passcode|secret|token|api[-_]?key|access_token|refresh_token|id_token|client_secret|authorization)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;'"&]+)/gi;

/**
 * Scrubs inline URLs (userinfo, query/hash secrets), bearer/basic credentials, JWTs,
 * common API keys, and secret `key=value` / `key: value` pairs from arbitrary telemetry text.
 */
export function scrubSensitiveText(raw: string, maxLen = 300): string {
  const s = String(raw ?? '');
  if (!s) return '';
  return s
    .replace(INLINE_URL_RE, (m) => scrubSensitiveUrl(m))
    .replace(BEARER_OR_BASIC_RE, '$1 [REDACTED]')
    .replace(JWT_RE, '[REDACTED_JWT]')
    .replace(KNOWN_SECRET_TOKEN_RE, '[REDACTED_SECRET]')
    .replace(KV_SECRET_RE, '$1[REDACTED]')
    .slice(0, maxLen);
}

function scrubOptText(raw: string | null | undefined, maxLen: number): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = scrubSensitiveText(raw, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

export function redactTextForTarget(target: unknown, rawText: string | null | undefined): string | null {
  if (isSensitiveInputElement(target)) return '[REDACTED]';
  const trimmed = String(rawText ?? '').trim().replace(/\s+/g, ' ');
  return trimmed ? scrubSensitiveText(trimmed, 80) : null;
}

export function sanitizeTelemetryEvent(ev: WatchEvent): WatchEvent {
  switch (ev.type) {
    case 'network_call':
      return {
        ...ev,
        url: scrubSensitiveUrl(ev.url),
        errorSnippet: ev.errorSnippet ? scrubSensitiveText(ev.errorSnippet, 160) : null,
      };
    case 'route_change':
      return {
        ...ev,
        from: scrubSensitiveUrl(ev.from),
        to: scrubSensitiveUrl(ev.to),
      };
    case 'app_log':
      return {
        ...ev,
        message: scrubSensitiveText(ev.message, 300),
      };
    case 'text_input':
      return {
        ...ev,
        text: ev.text === '[REDACTED]' ? '[REDACTED]' : scrubSensitiveText(ev.text, 160),
      };
    case 'pointer_click':
      return {
        ...ev,
        targetText: ev.targetText === '[REDACTED]' ? '[REDACTED]' : scrubOptText(ev.targetText, 120),
      };
    case 'pointer_drag':
      return {
        ...ev,
        targetText: ev.targetText === '[REDACTED]' ? '[REDACTED]' : scrubOptText(ev.targetText, 120),
      };
    case 'pointer_dwell':
      return {
        ...ev,
        targetText: ev.targetText === '[REDACTED]' ? '[REDACTED]' : scrubOptText(ev.targetText, 120),
      };
    case 'region_highlight':
      return {
        ...ev,
        targetText: ev.targetText === '[REDACTED]' ? '[REDACTED]' : scrubOptText(ev.targetText, 120),
        regionSummary: scrubOptText(ev.regionSummary, 160),
      };
    default:
      return ev;
  }
}
