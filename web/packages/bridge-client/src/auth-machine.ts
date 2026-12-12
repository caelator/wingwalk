import type { ActionIntent, GateRequired } from '@wingwalk/protocol';
import { parseAuthPollResult, parseGateRequired, validateLoopbackUrl } from '@wingwalk/protocol';
import type { BridgeTransport, TransportResult } from './transport.ts';

export interface PkceChallengePair {
  readonly resultVerifier: string;
  readonly resultChallenge: string;
}

function toBase64Url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return globalThis.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Generates an RFC 7636 S256 PKCE `resultVerifier` / `resultChallenge` pair strictly in memory.
 * `resultChallenge` is sent when initiating `/api/auth/challenge` or gated RPCs;
 * `resultVerifier` NEVER enters any URL and is sent ONLY in `POST /api/auth/result`.
 */
export async function generatePkceChallengePair(): Promise<PkceChallengePair> {
  const raw = new Uint8Array(32);
  globalThis.crypto.getRandomValues(raw);
  const resultVerifier = toBase64Url(raw);
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(resultVerifier)
  );
  const resultChallenge = toBase64Url(digest);
  return { resultVerifier, resultChallenge };
}

export interface AuthHooks {
  getSessionToken(): Promise<string>;
  setSessionToken(token: string, site?: string, bridgeId?: string): Promise<void>;
  /**
   * Opens the localhost `/auth?cid=...` WYSIWYS WebAuthn ceremony window and returns
   * an optional watcher callback to detect premature user window close.
   */
  openWebAuthnWindow(authUrl: string, challengeId: string): Promise<{ isClosed?: () => boolean }>;
  /**
   * Prompts the user for the one-time terminal OOB approval code when bridge runs in `Off` mode.
   */
  requestOobApprovalCode(challenge: Extract<GateRequired, { kind: 'oob_terminal' }>): Promise<string | null>;
  /** Optional custom sleep (injectable for fast deterministic unit tests). */
  sleep?: (ms: number) => Promise<void>;
  /** Optional long-poll timeout per `/api/auth/result` request (default 15_000ms). */
  longPollWaitMs?: number;
  /** Overall ceremony deadline in ms (default 90_000ms). */
  ceremonyTimeoutMs?: number;
}

/**
 * Unified Auth & Gate state machine shared by BOTH the MV3 Extension and `<wingwalk-bubble>`.
 * Fixes the v1 split-brain where widget ignored `webauthnRequired` and extension ignored `approvalRequired`.
 */
export class AuthGateMachine {
  private readonly transport: Pick<BridgeTransport, 'requestJson' | 'setSessionScope'>;
  private readonly hooks: AuthHooks;
  private inflightUnlock: Promise<string> | null = null;

  constructor(transport: Pick<BridgeTransport, 'requestJson' | 'setSessionScope'>, hooks: AuthHooks) {
    this.transport = transport;
    this.hooks = hooks;
  }

  async pollCeremonyResult(
    challengeId: string,
    isWindowClosed?: () => boolean,
    resultVerifier?: string
  ): Promise<{ readonly token: string; readonly keyLabel: string; readonly intent: ActionIntent; readonly site?: string; readonly bridgeId?: string }> {
    const waitMs = this.hooks.longPollWaitMs ?? 15_000;
    const timeoutMs = this.hooks.ceremonyTimeoutMs ?? 90_000;
    const sleepFn = this.hooks.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      const res = await this.transport.requestJson('/api/auth/result', {
        cid: challengeId,
        waitMs,
        ...(resultVerifier ? { resultVerifier } : {}),
      });
      const parsed = parseAuthPollResult(res.status, res.data);
      if (parsed.status === 'completed') {
        return parsed;
      }
      if (parsed.status === 'expired') {
        throw new Error(parsed.error ?? 'Security Key challenge expired before confirmation.');
      }
      if (isWindowClosed?.()) {
        // One final check in case verification finished right before the popup closed.
        const finalRes = await this.transport.requestJson('/api/auth/result', {
          cid: challengeId,
          ...(resultVerifier ? { resultVerifier } : {}),
        });
        const finalParsed = parseAuthPollResult(finalRes.status, finalRes.data);
        if (finalParsed.status === 'completed') {
          return finalParsed;
        }
        throw new Error('Security Key window closed before completion.');
      }
      await sleepFn(250);
    }
    throw new Error('Security Key confirmation timed out.');
  }

  async unlockSession(pageOrigin?: string): Promise<string> {
    if (this.inflightUnlock) return await this.inflightUnlock;
    this.inflightUnlock = (async () => {
      const pkce = await generatePkceChallengePair();
      const res = await this.transport.requestJson('/api/auth/challenge', {
        intent: 'session:unlock',
        resultChallenge: pkce.resultChallenge,
        ...(pageOrigin ? { pageOrigin } : {}),
      });
      if (!res.ok) {
        const msg =
          typeof res.data === 'object' &&
          res.data !== null &&
          typeof (res.data as Record<string, unknown>)['error'] === 'string'
            ? ((res.data as Record<string, unknown>)['error'] as string)
            : `Unlock challenge failed (HTTP ${res.status})`;
        throw new Error(msg);
      }
      const body = res.data as Record<string, unknown>;
      const rawAuthUrl = String(body['authUrl'] ?? '');
      const challengeId = String(body['challengeId'] ?? '');
      if (!rawAuthUrl || !challengeId) {
        throw new Error('Bridge returned incomplete WebAuthn unlock challenge.');
      }
      const authUrl = validateLoopbackUrl(rawAuthUrl);
      const win = await this.hooks.openWebAuthnWindow(authUrl, challengeId);
      const completed = await this.pollCeremonyResult(challengeId, win.isClosed, pkce.resultVerifier);
      if (completed.intent !== 'session:unlock') throw new Error('Unexpected unlock intent.');
      await this.hooks.setSessionToken(completed.token, completed.site, completed.bridgeId);
      this.transport.setSessionScope?.(completed.token, completed.site ?? '', completed.bridgeId);
      return completed.token;
    })();
    try {
      return await this.inflightUnlock;
    } finally {
      this.inflightUnlock = null;
    }
  }

  /**
   * Executes a protected RPC across ALL 3 `WebAuthnMode`s (`off`, `gates_only`, `strict`):
   * - 401 + `webauthnRequired` -> runs `unlockSession()` then retries once.
   * - 202 + `webauthn` gate -> runs WYSIWYS WebAuthn ceremony (with S256 PKCE) and retries with `webauthnApprovalToken`.
   * - 202 + `oob_terminal` gate -> prompts user for one-time code and retries with `challengeId` + `approvalCode`.
   * Never treats an unhandled 202 gate challenge as success!
   */
  async callWithGateRetry(
    path: string,
    payload: Record<string, unknown>
  ): Promise<TransportResult> {
    const pkce = await generatePkceChallengePair();
    const requestPayload = { ...payload, resultChallenge: pkce.resultChallenge };
    const tokenBefore = await this.hooks.getSessionToken();
    const first = await this.transport.requestJson(path, requestPayload, { token: tokenBefore });

    let current = first;
    const firstGate = parseGateRequired(first.status, first.data);

    // Step 1: Handle 401 session unlock (Strict or GatesOnly extension session)
    if (first.status === 401 && firstGate?.kind === 'webauthn') {
      const tokenNow = await this.hooks.getSessionToken();
      const pageOrigin = typeof payload['pageOrigin'] === 'string' ? payload['pageOrigin'] : undefined;
      const freshToken =
        tokenNow && tokenNow !== tokenBefore ? tokenNow : await this.unlockSession(pageOrigin);
      current = await this.transport.requestJson(path, requestPayload, { token: freshToken });
    }

    // Step 2: Handle 202 mutation gate (WebAuthn OR OOB Terminal)
    if (current.status === 202) {
      const gate = parseGateRequired(current.status, current.data);
      if (!gate) {
        throw new Error(`Unhandled HTTP 202 response from ${path} — refusing to assume success.`);
      }
      const token = await this.hooks.getSessionToken();
      if (gate.kind === 'webauthn') {
        const safeAuthUrl = validateLoopbackUrl(gate.authUrl);
        const win = await this.hooks.openWebAuthnWindow(safeAuthUrl, gate.challengeId);
        const completed = await this.pollCeremonyResult(
          gate.challengeId,
          win.isClosed,
          pkce.resultVerifier
        );
        if (gate.intent && gate.intent !== completed.intent) throw new Error('Approval intent mismatch.');
        return requireResolvedGate(await this.transport.requestJson(
          path,
          { ...payload, webauthnApprovalToken: completed.token },
          { token }
        ));
      }
      const code = await this.hooks.requestOobApprovalCode(gate);
      if (!code || !code.trim()) {
        throw new Error('Approval canceled before entering one-time code.');
      }
      return requireResolvedGate(await this.transport.requestJson(
        path,
        {
          ...payload,
          challengeId: gate.challengeId,
          approvalCode: code.trim(),
        },
        { token }
      ));
    }

    return current;
  }
}

function requireResolvedGate(result: TransportResult): TransportResult {
  if (result.status === 202) throw new Error('Approval was not accepted (HTTP 202).');
  return result;
}
