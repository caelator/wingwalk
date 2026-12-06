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
