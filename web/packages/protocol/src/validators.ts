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
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error('Bridge URL must be an origin without a path.');
  }
  return `${parsed.protocol}//${host}:${portNum}`;
}

export function isValidSessionId(raw: string): boolean {
  if (raw.length === 0 || raw.length > 128) return false;
  return /^[A-Za-z0-9:._-]+$/.test(raw);
}

export function isProtocolCompatible(serverVersion: number | undefined): boolean {
  if (serverVersion === undefined) return true; // v1 backward compat probe
  return serverVersion === PROTOCOL_VERSION;
}

/**
 * Parses BOTH v2 canonical `gateRequired` and v1 legacy `webauthnRequired`/`approvalRequired`
 * payloads into one strict discriminated union so neither WebAuthn nor OOB challenges are dropped.
 */
export function parseGateRequired(status: number, body: unknown): GateRequired | null {
  if ((status !== 202 && status !== 401) || !isRecord(body)) return null;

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
  const modeRaw = typeof body['webauthnMode'] === 'string' ? body['webauthnMode'] : 'off';
  const webauthnMode: WebAuthnMode = VALID_WEBAUTHN_MODES.has(modeRaw)
    ? (modeRaw as WebAuthnMode)
    : 'off';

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
    ok: body['ok'] !== false,
    ...(protocolVersion !== undefined ? { protocolVersion } : {}),
    seats,
    mutationsEnabled: Boolean(body['mutationsEnabled']),
    site: typeof body['site'] === 'string' ? body['site'] : null,
    siteAllowed: body['siteAllowed'] !== false,
    webauthnMode,
    enrolledKeys: typeof body['enrolledKeys'] === 'number' ? body['enrolledKeys'] : 0,
    ...(workspace !== null ? { workspace } : {}),
  };
}

/**
 * Runtime schema validator for untrusted MAIN-world -> ISOLATED-world telemetry events.
 * Enforces allowed event discriminant, finite timestamps, and bounded string lengths.
 */
export function validateWatchEvent(raw: unknown): WatchEvent | null {
  if (!isRecord(raw)) return null;
  const type = raw['type'];
  const tMs = raw['tMs'];
  if (typeof type !== 'string' || !WATCH_EVENT_TYPES.has(type as WatchEvent['type'])) return null;
  if (typeof tMs !== 'number' || !Number.isFinite(tMs) || tMs < 0) return null;

  switch (type) {
    case 'network_call': {
      const method = typeof raw['method'] === 'string' ? raw['method'].slice(0, 16).toUpperCase() : 'GET';
      const url = typeof raw['url'] === 'string' ? raw['url'].slice(0, 240) : '';
      const status = typeof raw['status'] === 'number' && Number.isFinite(raw['status']) ? raw['status'] : 0;
      const durationMs =
        typeof raw['durationMs'] === 'number' && Number.isFinite(raw['durationMs'])
          ? Math.max(0, Math.round(raw['durationMs']))
          : 0;
      const reqBytes =
        typeof raw['reqBytes'] === 'number' && Number.isFinite(raw['reqBytes'])
          ? Math.max(0, Math.round(raw['reqBytes']))
          : 0;
      const respBytes =
        typeof raw['respBytes'] === 'number' && Number.isFinite(raw['respBytes'])
          ? Math.max(0, Math.round(raw['respBytes']))
          : 0;
      const errorSnippet =
        typeof raw['errorSnippet'] === 'string' ? raw['errorSnippet'].slice(0, 160) : null;
      return {
        tMs: Math.round(tMs),
        type: 'network_call',
        method,
        url,
        status,
        durationMs,
        ok: Boolean(raw['ok']),
        reqBytes,
        respBytes,
        errorSnippet,
      };
    }
    case 'app_log': {
      const lvl = raw['level'] === 'info' || raw['level'] === 'warn' || raw['level'] === 'error'
        ? raw['level']
        : 'error';
      const source = typeof raw['source'] === 'string' ? raw['source'].slice(0, 64) : 'console';
      const message = typeof raw['message'] === 'string' ? raw['message'].slice(0, 300) : '';
      return { tMs: Math.round(tMs), type: 'app_log', level: lvl, source, message };
    }
    case 'route_change': {
      const from = typeof raw['from'] === 'string' ? raw['from'].slice(0, 240) : '';
      const to = typeof raw['to'] === 'string' ? raw['to'].slice(0, 240) : '';
      return { tMs: Math.round(tMs), type: 'route_change', from, to };
    }
    case 'layout_shift': {
      const value = typeof raw['value'] === 'number' && Number.isFinite(raw['value']) ? raw['value'] : 0;
      const sources = Array.isArray(raw['sources'])
        ? raw['sources'].filter((s): s is string => typeof s === 'string').slice(0, 5).map((s) => s.slice(0, 80))
        : [];
      return { tMs: Math.round(tMs), type: 'layout_shift', value, sources };
    }
    case 'long_task': {
      const durationMs =
        typeof raw['durationMs'] === 'number' && Number.isFinite(raw['durationMs'])
          ? raw['durationMs']
          : 0;
      const name = typeof raw['name'] === 'string' ? raw['name'].slice(0, 64) : 'longtask';
      return { tMs: Math.round(tMs), type: 'long_task', durationMs, name };
    }
    default:
      return raw as unknown as WatchEvent;
  }
}
