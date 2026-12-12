import {
  PROTOCOL_VERSION,
  type ActionIntent,
  type AuthPollResult,
  type GateRequired,
  type HealthResponse,
  type WebAuthnMode,
} from './bridge.ts';
import { WATCH_EVENT_TYPES, type WatchEvent } from './telemetry.ts';

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

const VALID_INTENTS: ReadonlySet<string> = new Set<ActionIntent>([
  'session:unlock',
  'enroll:key',
  'gate1:approve',
  'gate2:deploy',
  'gate1:revert',
]);

const VALID_WEBAUTHN_MODES: ReadonlySet<string> = new Set<WebAuthnMode>([
  'off',
  'gates_only',
  'strict',
]);

/**
 * Validates and normalizes an explicit loopback HTTP bridge URL (`http://localhost:<port>`
 * or `http://127.0.0.1:<port>`). Never falls back to any hardcoded port.
 */
export function validateLoopbackOrigin(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new Error('Bridge URL must be configured explicitly (no default port).');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid Bridge URL; expected http://localhost:<port>.');
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== 'http:' || (host !== 'localhost' && host !== '127.0.0.1')) {
    throw new Error('Bridge URL must use http://localhost:<port> or http://127.0.0.1:<port>.');
  }
  if (!parsed.port) {
    throw new Error('Bridge URL must include an explicit ephemeral port.');
  }
  const portNum = Number(parsed.port);
  if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error('Bridge URL port must be an integer in 1..65535.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Bridge URL must not include authority credentials.');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('Bridge URL must be an origin without a path.');
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Bridge URL must not include query or fragment components.');
  }
  return `${parsed.protocol}//${host}:${portNum}`;
}

/**
 * Validates a full loopback HTTP URL (including optional path/query, e.g. `/auth?cid=...`)
 * by enforcing strict `validateLoopbackOrigin` on its origin and rejecting credentials/control chars.
 */
export function validateLoopbackUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Loopback URL must not be empty.');
  }
  if (/[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new Error('Loopback URL must not contain control characters.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Invalid loopback URL.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Loopback URL must not include authority credentials.');
  }
  const origin = validateLoopbackOrigin(parsed.origin);
  return `${origin}${parsed.pathname}${parsed.search}${parsed.hash}`;
}

export function isValidSessionId(raw: string): boolean {
  if (raw.length === 0 || raw.length > 128) return false;
  if (raw === '.' || raw === '..' || raw.includes('..')) return false;
  return /^[A-Za-z0-9:_-]+$/.test(raw);
}

export function isProtocolCompatible(serverVersion: number | undefined): boolean {
  return serverVersion === PROTOCOL_VERSION;
}

/**
 * Parses BOTH v2 canonical `gateRequired` and v1 legacy `webauthnRequired`/`approvalRequired`
 * payloads into one strict discriminated union so neither WebAuthn nor OOB challenges are dropped.
 */
export function parseGateRequired(status: number, body: unknown): GateRequired | null {
  if ((status !== 202 && status !== 401) || !isRecord(body)) return null;

  const nested = body['gateRequired'];
  if (isRecord(nested)) {
    if (body['protocolVersion'] !== PROTOCOL_VERSION) {
      throw new Error('Invalid protocol version on gate challenge.');
    }
    if (nested['kind'] !== 'webauthn' && nested['kind'] !== 'oob_terminal') {
      throw new Error('Unsupported gate challenge.');
    }
    return parseGateRequired(status, { ...nested, gateRequired: nested['kind'] });
  }

  const challengeId = typeof body['challengeId'] === 'string' ? body['challengeId'].trim() : '';
  const authUrl = typeof body['authUrl'] === 'string' ? body['authUrl'].trim() : '';

  if (body['gateRequired'] === 'webauthn' || body['webauthnRequired'] === true) {
    if (status === 202 && (!challengeId || !authUrl)) {
      throw new Error('Malformed webauthn gate challenge: missing challengeId or authUrl.');
    }
    const intentRaw = typeof body['intent'] === 'string' ? body['intent'] : undefined;
    const intent = intentRaw && VALID_INTENTS.has(intentRaw) ? (intentRaw as ActionIntent) : undefined;
    const artifactDigest =
      typeof body['artifactDigest'] === 'string' ? body['artifactDigest'] : undefined;
    return {
      kind: 'webauthn',
      challengeId,
      authUrl,
      ...(intent !== undefined ? { intent } : {}),
      ...(artifactDigest !== undefined ? { artifactDigest } : {}),
    };
  }

  if (body['gateRequired'] === 'oob_terminal' || body['approvalRequired'] === true) {
    if (!challengeId) {
      throw new Error('Malformed OOB approval challenge: missing challengeId.');
    }
    const action = typeof body['action'] === 'string' ? body['action'] : 'mutation';
    const message =
      typeof body['message'] === 'string'
        ? body['message']
        : 'Enter the one-time approval code printed in your Wingwalk terminal.';
    return {
      kind: 'oob_terminal',
      challengeId,
      action,
      message,
    };
  }

  return null;
}

export function parseAuthPollResult(status: number, body: unknown): AuthPollResult {
  if (status === 410 || status === 404) {
    const errMsg = isRecord(body) && typeof body['error'] === 'string' ? body['error'] : undefined;
    return errMsg !== undefined ? { status: 'expired', error: errMsg } : { status: 'expired' };
  }
  if (isRecord(body)) {
    if (body['status'] === 'expired' || body['status'] === 'unknown') {
      const errMsg = typeof body['error'] === 'string' ? body['error'] : undefined;
      return errMsg !== undefined ? { status: 'expired', error: errMsg } : { status: 'expired' };
    }
    if (
      status === 200 &&
      (body['status'] === 'completed' || body['done'] === true) &&
      typeof body['token'] === 'string' &&
      body['token'].length > 0
    ) {
      const intentRaw = typeof body['intent'] === 'string' ? body['intent'] : 'session:unlock';
      const intent: ActionIntent = VALID_INTENTS.has(intentRaw)
        ? (intentRaw as ActionIntent)
        : 'session:unlock';
      return {
        status: 'completed',
        intent,
        token: body['token'],
        ...(typeof body['site'] === 'string' ? { site: body['site'] } : {}),
        ...(typeof body['bridgeId'] === 'string' ? { bridgeId: body['bridgeId'] } : {}),
        canonicalId: typeof body['canonicalId'] === 'string' ? body['canonicalId'] : '',
        artifactDigest: typeof body['artifactDigest'] === 'string' ? body['artifactDigest'] : '',
        keyLabel: typeof body['keyLabel'] === 'string' ? body['keyLabel'] : 'Security Key',
      };
    }
  }
  if (status === 202 || status === 200) {
    return { status: 'pending' };
  }
  throw new Error(`Unexpected auth poll response (HTTP ${status})`);
}

export function validateHealthResponse(body: unknown): HealthResponse {
  if (!isRecord(body)) {
    throw new Error('Invalid /api/health response: expected object.');
  }
  const modeRaw = typeof body['webauthnMode'] === 'string' ? body['webauthnMode'] : 'strict';
  const webauthnMode: WebAuthnMode = VALID_WEBAUTHN_MODES.has(modeRaw)
    ? (modeRaw as WebAuthnMode)
    : 'strict';

  const seatsRaw = Array.isArray(body['seats']) ? body['seats'] : [];
  const seats = seatsRaw
    .filter(isRecord)
    .filter((s) => typeof s['id'] === 'string')
    .map((s) => ({
      id: s['id'] as string,
      enabled: Boolean(s['enabled']),
      ...(typeof s['label'] === 'string' ? { label: s['label'] } : {}),
      ...(typeof s['adapter'] === 'string' ? { adapter: s['adapter'] } : {}),
      ...(typeof s['model'] === 'string' ? { model: s['model'] } : {}),
      ...(typeof s['detectedModel'] === 'string' ? { detectedModel: s['detectedModel'] } : {}),
    }));

  const protocolVersion =
    typeof body['protocolVersion'] === 'number' ? body['protocolVersion'] : undefined;

  const workspaceRaw = body['workspace'];
  const workspace =
    isRecord(workspaceRaw) && typeof workspaceRaw['workspacePath'] === 'string'
      ? (workspaceRaw as unknown as NonNullable<HealthResponse['workspace']>)
      : null;

  return {
    ok: body['ok'] === true,
    ...(protocolVersion !== undefined ? { protocolVersion } : {}),
    seats,
    mutationsEnabled: Boolean(body['mutationsEnabled']),
    site: typeof body['site'] === 'string' ? body['site'] : null,
    siteAllowed: body['siteAllowed'] === true,
    webauthnMode,
    enrolledKeys: typeof body['enrolledKeys'] === 'number' && Number.isFinite(body['enrolledKeys']) ? body['enrolledKeys'] : 0,
    ...(workspace !== null ? { workspace } : {}),
  };
}

function clampFinite(val: unknown, fallback: number, min: number, max: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val)) return fallback;
  return Math.max(min, Math.min(max, val));
}

function clampInt(val: unknown, fallback: number, min: number, max: number): number {
  return Math.round(clampFinite(val, fallback, min, max));
}

function boundStr(val: unknown, maxLen: number, fallback = ''): string {
  return typeof val === 'string' ? val.slice(0, maxLen) : fallback;
}

function boundOptStr(val: unknown, maxLen: number): string | null {
  return typeof val === 'string' ? val.slice(0, maxLen) : null;
}

const VALID_MODIFIERS: ReadonlySet<string> = new Set(['cmd', 'ctrl', 'alt', 'shift', 'meta']);

function boundModifiers(val: unknown): string[] {
  if (!Array.isArray(val)) return [];
  const out: string[] = [];
  for (const item of val) {
    if (typeof item === 'string') {
      const m = item.trim().toLowerCase().slice(0, 16);
      if (VALID_MODIFIERS.has(m) && !out.includes(m)) {
        out.push(m);
        if (out.length >= 5) break;
      }
    }
  }
  return out;
}

/**
 * Runtime schema validator for untrusted MAIN-world -> ISOLATED-world and widget telemetry events.
 * Explicitly validates and bounds ALL 18 `WatchEventKind` discriminants (zero raw pass-through).
 */
export function validateWatchEvent(raw: unknown): WatchEvent | null {
  if (!isRecord(raw)) return null;
  const type = raw['type'];
  const tMs = raw['tMs'];
  if (typeof type !== 'string' || !WATCH_EVENT_TYPES.has(type as WatchEvent['type'])) return null;
  if (typeof tMs !== 'number' || !Number.isFinite(tMs) || tMs < 0 || tMs > 86_400_000 * 7) return null;
  const normT = Math.round(tMs);

  switch (type as WatchEvent['type']) {
    case 'session_start':
      return {
        tMs: normT,
        type: 'session_start',
        surface: boundStr(raw['surface'], 32, 'web'),
        viewportW: clampInt(raw['viewportW'], 0, 0, 16_384),
        viewportH: clampInt(raw['viewportH'], 0, 0, 16_384),
        scaleFactor: clampFinite(raw['scaleFactor'], 1, 0.25, 8),
        target: boundStr(raw['target'], 240),
      };
    case 'pointer_click': {
      const btnRaw = raw['button'];
      const button: 'left' | 'middle' | 'right' =
        btnRaw === 'right' || btnRaw === 'middle' ? btnRaw : 'left';
      return {
        tMs: normT,
        type: 'pointer_click',
        x: clampFinite(raw['x'], 0, -16_384, 32_768),
        y: clampFinite(raw['y'], 0, -16_384, 32_768),
        button,
        modifiers: boundModifiers(raw['modifiers']),
        targetText: boundOptStr(raw['targetText'], 120),
        targetSelector: boundOptStr(raw['targetSelector'], 160),
        doubleClick: Boolean(raw['doubleClick']),
      };
    }
    case 'pointer_drag':
      return {
        tMs: normT,
        type: 'pointer_drag',
        x0: clampFinite(raw['x0'], 0, -16_384, 32_768),
        y0: clampFinite(raw['y0'], 0, -16_384, 32_768),
        x1: clampFinite(raw['x1'], 0, -16_384, 32_768),
        y1: clampFinite(raw['y1'], 0, -16_384, 32_768),
        distancePx: clampFinite(raw['distancePx'], 0, 0, 65_536),
        durationMs: clampInt(raw['durationMs'], 0, 0, 3_600_000),
        targetText: boundOptStr(raw['targetText'], 120),
      };
    case 'pointer_path': {
      const samplesRaw = Array.isArray(raw['samples']) ? raw['samples'] : [];
      const samples: [number, number, number][] = [];
      for (const s of samplesRaw) {
        if (samples.length >= 120) break;
        if (
          Array.isArray(s) &&
          s.length >= 3 &&
          typeof s[0] === 'number' &&
          typeof s[1] === 'number' &&
          typeof s[2] === 'number' &&
          Number.isFinite(s[0]) &&
          Number.isFinite(s[1]) &&
          Number.isFinite(s[2])
        ) {
          samples.push([
            clampFinite(s[0], 0, 0, 86_400_000 * 7),
            clampFinite(s[1], 0, -16_384, 32_768),
            clampFinite(s[2], 0, -16_384, 32_768),
          ]);
        }
      }
      return {
        tMs: normT,
        type: 'pointer_path',
        samples,
        totalDistancePx: clampFinite(raw['totalDistancePx'], 0, 0, 1_000_000),
        avgVelocityPxS: clampFinite(raw['avgVelocityPxS'], 0, 0, 1_000_000),
        maxVelocityPxS: clampFinite(raw['maxVelocityPxS'], 0, 0, 1_000_000),
      };
    }
    case 'pointer_dwell':
      return {
        tMs: normT,
        type: 'pointer_dwell',
        x: clampFinite(raw['x'], 0, -16_384, 32_768),
        y: clampFinite(raw['y'], 0, -16_384, 32_768),
        dwellMs: clampInt(raw['dwellMs'], 0, 0, 3_600_000),
        targetText: boundOptStr(raw['targetText'], 120),
      };
    case 'scroll':
      return {
        tMs: normT,
        type: 'scroll',
        dx: clampFinite(raw['dx'], 0, -1_000_000, 1_000_000),
        dy: clampFinite(raw['dy'], 0, -1_000_000, 1_000_000),
        x: clampFinite(raw['x'], 0, -16_384, 32_768),
        y: clampFinite(raw['y'], 0, -16_384, 32_768),
      };
    case 'key_press':
      return {
        tMs: normT,
        type: 'key_press',
        key: boundStr(raw['key'], 32),
        modifiers: boundModifiers(raw['modifiers']),
        repeat: Boolean(raw['repeat']),
      };
    case 'text_input':
      return {
        tMs: normT,
        type: 'text_input',
        text: boundStr(raw['text'], 160),
        targetHint: boundOptStr(raw['targetHint'], 160),
      };
    case 'focus_change':
      return {
        tMs: normT,
        type: 'focus_change',
        from: boundOptStr(raw['from'], 160),
        to: boundOptStr(raw['to'], 160),
      };
    case 'viewport_resize':
      return {
        tMs: normT,
        type: 'viewport_resize',
        width: clampInt(raw['width'], 0, 0, 16_384),
        height: clampInt(raw['height'], 0, 0, 16_384),
        scaleFactor: clampFinite(raw['scaleFactor'], 1, 0.25, 8),
      };
    case 'frame_spike':
      return {
        tMs: normT,
        type: 'frame_spike',
        dtMs: clampFinite(raw['dtMs'], 0, 0, 60_000),
        fps: clampFinite(raw['fps'], 0, 0, 240),
        severity: raw['severity'] === 'freeze' ? 'freeze' : 'jank',
      };
    case 'network_call':
      return {
        tMs: normT,
        type: 'network_call',
        method: boundStr(raw['method'], 16, 'GET').toUpperCase(),
        url: boundStr(raw['url'], 240),
        status: clampInt(raw['status'], 0, 0, 999),
        durationMs: clampInt(raw['durationMs'], 0, 0, 3_600_000),
        ok: Boolean(raw['ok']),
        reqBytes: clampInt(raw['reqBytes'], 0, 0, 1_073_741_824),
        respBytes: clampInt(raw['respBytes'], 0, 0, 1_073_741_824),
        errorSnippet: boundOptStr(raw['errorSnippet'], 160),
      };
    case 'app_log': {
      const lvl =
        raw['level'] === 'info' || raw['level'] === 'warn' || raw['level'] === 'error'
          ? raw['level']
          : 'error';
      return {
        tMs: normT,
        type: 'app_log',
        level: lvl,
        source: boundStr(raw['source'], 64, 'console'),
        message: boundStr(raw['message'], 300),
      };
    }
    case 'dom_mutation':
      return {
        tMs: normT,
        type: 'dom_mutation',
        addedNodes: clampInt(raw['addedNodes'], 0, 0, 1_000_000),
        removedNodes: clampInt(raw['removedNodes'], 0, 0, 1_000_000),
        attrChanges: clampInt(raw['attrChanges'], 0, 0, 1_000_000),
        textChanges: clampInt(raw['textChanges'], 0, 0, 1_000_000),
        summary: boundStr(raw['summary'], 160),
      };
    case 'route_change':
      return {
        tMs: normT,
        type: 'route_change',
        from: boundStr(raw['from'], 240),
        to: boundStr(raw['to'], 240),
      };
    case 'layout_shift': {
      const sources = Array.isArray(raw['sources'])
        ? raw['sources']
            .filter((s): s is string => typeof s === 'string')
            .slice(0, 5)
            .map((s) => s.slice(0, 80))
        : [];
      return {
        tMs: normT,
        type: 'layout_shift',
        value: clampFinite(raw['value'], 0, 0, 1000),
        sources,
      };
    }
    case 'long_task':
      return {
        tMs: normT,
        type: 'long_task',
        durationMs: clampFinite(raw['durationMs'], 0, 0, 3_600_000),
        name: boundStr(raw['name'], 64, 'longtask'),
      };
    case 'region_highlight':
      return {
        tMs: normT,
        type: 'region_highlight',
        x: clampFinite(raw['x'], 0, -16_384, 32_768),
        y: clampFinite(raw['y'], 0, -16_384, 32_768),
        width: clampFinite(raw['width'], 0, 0, 16_384),
        height: clampFinite(raw['height'], 0, 0, 16_384),
        regionSummary: boundOptStr(raw['regionSummary'], 160),
        targetSelector: boundOptStr(raw['targetSelector'], 160),
        targetText: boundOptStr(raw['targetText'], 120),
      };
    default:
      return null;
  }
}
