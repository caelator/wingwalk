import type { ActionIntent, GateRequired } from '@wingwalk/protocol';
import { parseAuthPollResult, parseGateRequired } from '@wingwalk/protocol';
import type { BridgeTransport, TransportResult } from './transport.ts';

export interface AuthHooks {
  getSessionToken(): Promise<string>;
  setSessionToken(token: string): Promise<void>;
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
  private readonly transport: BridgeTransport;
  private readonly hooks: AuthHooks;
  private inflightUnlock: Promise<string> | null = null;

  constructor(transport: BridgeTransport, hooks: AuthHooks) {
    this.transport = transport;
    this.hooks = hooks;
  }

  async pollCeremonyResult(
    challengeId: string,
    isWindowClosed?: () => boolean
  ): Promise<{ readonly token: string; readonly keyLabel: string; readonly intent: ActionIntent }> {
    const waitMs = this.hooks.longPollWaitMs ?? 15_000;
    const timeoutMs = this.hooks.ceremonyTimeoutMs ?? 90_000;
    const sleepFn = this.hooks.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline) {
      const res = await this.transport.requestJson('/api/auth/result', {
        cid: challengeId,
        waitMs,
      });
      const parsed = parseAuthPollResult(res.status, res.data);
      if (parsed.status === 'completed') {
        return { token: parsed.token, keyLabel: parsed.keyLabel, intent: parsed.intent };
      }
      if (parsed.status === 'expired') {
        throw new Error(parsed.error ?? 'Security Key challenge expired before confirmation.');
      }
      if (isWindowClosed?.()) {
        // One final check in case verification finished right before the popup closed.
        const finalRes = await this.transport.requestJson('/api/auth/result', { cid: challengeId });
        const finalParsed = parseAuthPollResult(finalRes.status, finalRes.data);
        if (finalParsed.status === 'completed') {
          return {
            token: finalParsed.token,
            keyLabel: finalParsed.keyLabel,
            intent: finalParsed.intent,
          };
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
      const res = await this.transport.requestJson('/api/auth/challenge', {
        intent: 'session:unlock',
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
      const authUrl = String(body['authUrl'] ?? '');
      const challengeId = String(body['challengeId'] ?? '');
      if (!authUrl || !challengeId) {
        throw new Error('Bridge returned incomplete WebAuthn unlock challenge.');
      }
      const win = await this.hooks.openWebAuthnWindow(authUrl, challengeId);
      const completed = await this.pollCeremonyResult(challengeId, win.isClosed);
      await this.hooks.setSessionToken(completed.token);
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
   * - 202 + `webauthn` gate -> runs WYSIWYS WebAuthn ceremony and retries with `webauthnApprovalToken`.
   * - 202 + `oob_terminal` gate -> prompts user for one-time code and retries with `challengeId` + `approvalCode`.
   * Never treats an unhandled 202 gate challenge as success!
   */
  async callWithGateRetry(
    path: string,
    payload: Record<string, unknown>
  ): Promise<TransportResult> {
    const tokenBefore = await this.hooks.getSessionToken();
    const first = await this.transport.requestJson(path, payload, { token: tokenBefore });

    let current = first;
    const firstGate = parseGateRequired(first.status, first.data);

    // Step 1: Handle 401 session unlock (Strict or GatesOnly extension session)
    if (first.status === 401 && firstGate?.kind === 'webauthn') {
      const tokenNow = await this.hooks.getSessionToken();
      const pageOrigin = typeof payload['pageOrigin'] === 'string' ? payload['pageOrigin'] : undefined;
      const freshToken =
        tokenNow && tokenNow !== tokenBefore ? tokenNow : await this.unlockSession(pageOrigin);
      current = await this.transport.requestJson(path, payload, { token: freshToken });
    }

    // Step 2: Handle 202 mutation gate (WebAuthn OR OOB Terminal)
    if (current.status === 202) {
      const gate = parseGateRequired(current.status, current.data);
      if (!gate) {
        throw new Error(`Unhandled HTTP 202 response from ${path} — refusing to assume success.`);
      }
      const token = await this.hooks.getSessionToken();
      if (gate.kind === 'webauthn') {
        const win = await this.hooks.openWebAuthnWindow(gate.authUrl, gate.challengeId);
        const completed = await this.pollCeremonyResult(gate.challengeId, win.isClosed);
        return await this.transport.requestJson(
          path,
          { ...payload, webauthnApprovalToken: completed.token },
          { token }
        );
      }
      const code = await this.hooks.requestOobApprovalCode(gate);
      if (!code || !code.trim()) {
        throw new Error('Approval canceled before entering one-time code.');
      }
      return await this.transport.requestJson(
        path,
        {
          ...payload,
          challengeId: gate.challengeId,
          approvalCode: code.trim(),
        },
        { token }
      );
    }

    return current;
  }
}
