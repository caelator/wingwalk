import type { CouncilResponse, DeliberationMode, HealthResponse, MediaUploadResult } from '@wingwalk/protocol';
import { validateHealthResponse } from '@wingwalk/protocol';
import { AuthGateMachine, type AuthHooks } from './auth-machine.ts';
import { assertProtocolVersion, type BridgeTransport, type SseSubscription } from './transport.ts';

export class WingwalkBridgeClient {
  readonly transport: BridgeTransport;
  readonly auth: AuthGateMachine;
  private readonly hooks: AuthHooks;

  constructor(transport: BridgeTransport, hooks: AuthHooks) {
    this.transport = transport;
    this.hooks = hooks;
    this.auth = new AuthGateMachine(transport, hooks);
  }

  async health(pageOrigin?: string): Promise<HealthResponse> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson(
      '/api/health',
      pageOrigin ? { pageOrigin } : {},
      { token }
    );
    if (res.status === 401) {
      await this.hooks.setSessionToken('');
      throw new Error('Unauthorized (HTTP 401)');
    }
    if (!res.ok) {
      throw new Error(`Bridge health check failed (HTTP ${res.status})`);
    }
    const parsed = validateHealthResponse(res.data);
    assertProtocolVersion(parsed);
    return parsed;
  }

  async listSessions(pageOrigin?: string): Promise<{ sessions: CouncilResponse[] }> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson(
      '/api/sessions',
      pageOrigin ? { pageOrigin } : {},
      { token }
    );
    if (!res.ok) throw new Error(`List sessions failed (HTTP ${res.status})`);
    return res.data as { sessions: CouncilResponse[] };
  }

  async deleteSession(canonicalId: string, pageOrigin?: string): Promise<void> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson(
      '/api/session/delete',
      { canonicalId, ...(pageOrigin ? { pageOrigin } : {}) },
      { token }
    );
    if (!res.ok) throw new Error(`Delete session failed (HTTP ${res.status})`);
  }

  async uploadMedia(bytes: Uint8Array, mimeType: string, filename?: string): Promise<MediaUploadResult> {
    const token = await this.hooks.getSessionToken();
    return await this.transport.uploadBinary(bytes, mimeType, {
      token,
      ...(filename ? { filename } : {}),
    });
  }

  async explain(payload: {
    readonly title: string;
    readonly userPrompt: string;
    readonly deliberation: DeliberationMode;
    readonly selectedSeats: readonly string[];
    readonly canonicalId?: string;
    readonly pageOrigin?: string;
    readonly expectedRepoPath?: string;
    readonly mediaRefId?: string;
    readonly appContext?: Record<string, unknown>;
  }): Promise<{ readonly canonicalId: string }> {
    const res = await this.auth.callWithGateRetry('/api/explain', payload as Record<string, unknown>);
    if (!res.ok) throw new Error(`Explain failed (HTTP ${res.status})`);
    return res.data as { canonicalId: string };
  }

  async stageRepair(payload: {
    readonly canonicalId: string;
    readonly pageOrigin?: string;
    readonly overrideMurderboard?: boolean;
    readonly expectedRepoPath?: string;
    readonly resolverSeat?: string;
    readonly resolverModel?: string;
  }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry('/api/repair', payload as Record<string, unknown>);
    if (!res.ok) throw new Error(`Stage repair failed (HTTP ${res.status})`);
    return res.data;
  }

  async approveDiff(payload: {
    readonly canonicalId: string;
    readonly patchSha256: string;
    readonly pageOrigin?: string;
  }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry(
      '/api/repair/approve',
      payload as Record<string, unknown>
    );
    if (!res.ok) throw new Error(`Approve diff failed (HTTP ${res.status})`);
    return res.data;
  }

  async rejectDiff(payload: {
    readonly canonicalId: string;
    readonly reason?: string;
    readonly pageOrigin?: string;
  }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry(
      '/api/repair/reject',
      payload as Record<string, unknown>
    );
    if (!res.ok) throw new Error(`Reject diff failed (HTTP ${res.status})`);
    return res.data;
  }

  async revert(payload: { readonly canonicalId: string; readonly pageOrigin?: string }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry('/api/revert', payload as Record<string, unknown>);
    if (!res.ok) throw new Error(`Revert failed (HTTP ${res.status})`);
    return res.data;
  }

  async deploy(payload: { readonly canonicalId: string; readonly pageOrigin?: string }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry('/api/deploy', payload as Record<string, unknown>);
    if (!res.ok) throw new Error(`Deploy failed (HTTP ${res.status})`);
    return res.data;
  }

  async getStudioState(): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson('/api/studio/state', undefined, {
      method: 'GET',
      token,
    });
    if (!res.ok) throw new Error(`Studio state failed (HTTP ${res.status})`);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async switchStudioProfile(payload: {
    readonly workspacePath: string;
    readonly name?: string;
    readonly id?: string;
  }): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson(
      '/api/studio/profile',
      { workspace: payload.workspacePath, ...payload } as Record<string, unknown>,
      { method: 'POST', token }
    );
    if (!res.ok) throw new Error(`Switch profile failed (HTTP ${res.status})`);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async startWatch(payload?: { readonly enableMic?: boolean }): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson(
      '/api/watch/start',
      (payload ?? {}) as Record<string, unknown>,
      { method: 'POST', token }
    );
    if (!res.ok) throw new Error(`Watch start failed (HTTP ${res.status})`);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async recordWatchEvent(payload: Record<string, unknown>): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson('/api/watch/event', payload, {
      method: 'POST',
      token,
    });
    if (!res.ok) throw new Error(`Watch event failed (HTTP ${res.status})`);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async stopWatch(): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson('/api/watch/stop', {}, { method: 'POST', token });
    if (!res.ok) throw new Error(`Watch stop failed (HTTP ${res.status})`);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async panicDiscardWatch(): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson(
      '/api/watch/panic-discard',
      {},
      { method: 'POST', token }
    );
    if (!res.ok) throw new Error(`Panic discard failed (HTTP ${res.status})`);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async getMetrics(): Promise<Record<string, unknown>> {
    const token = await this.hooks.getSessionToken();
    const res = await this.transport.requestJson('/api/metrics', undefined, {
      method: 'GET',
      token,
    });
    if (res.ok) return (res.data ?? {}) as Record<string, unknown>;
    const fallback = await this.transport.requestJson('/metrics', undefined, {
      method: 'GET',
      token,
    });
    if (!fallback.ok) throw new Error(`Metrics failed (HTTP ${fallback.status})`);
    return (fallback.data ?? {}) as Record<string, unknown>;
  }

  async subscribe(
    canonicalId: string,
    opts: {
      readonly pageOrigin?: string;
      readonly site?: string;
      readonly onUpdate: (snap: CouncilResponse) => void;
      readonly onUnauthorized: () => void;
      readonly onError: (err: Error) => void;
      readonly onClose?: () => void;
    }
  ): Promise<SseSubscription> {
    const token = await this.hooks.getSessionToken();
    return this.transport.subscribeEvents(canonicalId, { ...opts, token });
  }
}
