import type { CouncilResponse, DeliberationMode, HealthResponse, MediaUploadResult } from '@wingwalk/protocol';
import { validateHealthResponse } from '@wingwalk/protocol';
import { AuthGateMachine, type AuthHooks } from './auth-machine.ts';
import { assertProtocolVersion, sha256Hex, type BridgeTransport, type SseSubscription } from './transport.ts';

export type SurfaceConnectKind = 'screen' | 'browser' | 'ssh_pty' | 'device';

export interface SurfaceConnectRequest {
  readonly kind: SurfaceConnectKind;
  readonly nativeCapture?: boolean;
  readonly url?: string;
  readonly host?: string;
  readonly user?: string;
  readonly port?: number;
  readonly label?: string;
}

export type SurfaceFrameResult =
  | { readonly status: 204 }
  | {
      readonly status: 200;
      readonly blob: Blob;
      readonly seq: number;
      readonly width: number;
      readonly height: number;
    };

export interface CaptureRegionRequest {
  readonly x: number;
  readonly y: number;
  readonly w: number;
  readonly h: number;
}

export interface CaptureRegionResult {
  readonly mediaId: string;
  readonly hasLiveFrame: true;
  readonly region: CaptureRegionRequest;
  readonly width: number;
  readonly height: number;
  readonly sha256: string;
}

export interface UndoRecord {
  readonly canonicalId: string;
  readonly backupId: string;
  readonly generation: number;
  readonly createdAtMs: number;
  readonly fileCount: number;
  readonly patchSha256: string;
}

export interface UndoPage {
  readonly backups: readonly UndoRecord[];
  readonly next: string | null;
}

export interface StudioJob {
  readonly operationId: string;
  readonly kind: 'explain' | 'stage' | 'approve' | 'deploy';
  readonly state: 'running' | 'cancelling' | 'cancelled' | 'failed' | 'interrupted' | 'uncertain' | 'succeeded';
  readonly phase: string;
  readonly cancellable: boolean;
  readonly updatedAtMs: number;
  readonly actionSha256?: string;
  readonly operatorOutcome?: 'executed' | 'not-executed';
  readonly evidenceSha256?: string;
  readonly canonicalId?: string;
}

export class JobsUnauthorized extends Error {}

function readJob(value: unknown): StudioJob {
  const job = value as StudioJob | null;
  if (!job || typeof job.operationId !== 'string' || !/^[a-zA-Z0-9-]{16,80}$/.test(job.operationId) ||
      !['explain', 'stage', 'approve', 'deploy'].includes(job.kind) ||
      !['running', 'cancelling', 'cancelled', 'failed', 'interrupted', 'uncertain', 'succeeded'].includes(job.state) ||
      typeof job.phase !== 'string' || typeof job.cancellable !== 'boolean' ||
      !Number.isSafeInteger(job.updatedAtMs) ||
      [job.actionSha256, job.evidenceSha256].some(digest =>
        digest !== undefined && (typeof digest !== 'string' || !/^[0-9a-f]{64}$/.test(digest))) ||
      (job.operatorOutcome !== undefined && !['executed', 'not-executed'].includes(job.operatorOutcome)) ||
      (job.canonicalId != null && typeof job.canonicalId !== 'string')) {
    throw new Error('Invalid job record');
  }
  return job;
}

function assertCompletedMutation(label: string, res: { status: number; ok: boolean; data: unknown }): void {
  if (res.status === 202) {
    throw new Error(`${label} requires additional approval (HTTP 202)`);
  }
  if (!res.ok) {
    const serverMsg =
      typeof res.data === 'object' &&
      res.data !== null &&
      typeof (res.data as Record<string, unknown>)['error'] === 'string'
        ? ((res.data as Record<string, unknown>)['error'] as string)
        : '';
    throw new Error(serverMsg || `${label} failed (HTTP ${res.status})`);
  }
}

export class WingwalkBridgeClient {
  readonly transport: BridgeTransport;
  readonly auth: AuthGateMachine;
  private readonly hooks: AuthHooks;
  private readonly deployIds = new Map<string, string>();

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
    const res = await this.auth.callWithGateRetry('/api/session/delete', {
      canonicalId,
      ...(pageOrigin ? { pageOrigin } : {}),
    });
    assertCompletedMutation('Delete session', res);
  }

  // Polling and cancellation must never initiate reauthentication or resubmit the action.
  private async requestJobs(operationId?: string, cancel = false): Promise<unknown> {
    const token = await this.hooks.getSessionToken();
    if (!token) throw new JobsUnauthorized('Unlock Studio to view jobs.');
    const res = await this.transport.requestJson(
      cancel ? '/api/jobs/cancel' : '/api/jobs',
      operationId ? { operationId } : {},
      { token }
    );
    if (res.status === 401 || (!cancel && res.status === 403)) {
      throw new JobsUnauthorized('Job access expired.');
    }
    assertCompletedMutation(cancel ? 'Cancel job' : 'Load jobs', res);
    return res.data;
  }

  async listUndoHistory(after?: string): Promise<UndoPage> {
    const token = await this.hooks.getSessionToken();
    if (!token) throw new JobsUnauthorized('Unlock Studio to view undo history.');
    const res = await this.transport.requestJson('/api/undo/history', after ? { after } : {}, { token });
    if (res.status === 401 || res.status === 403) throw new JobsUnauthorized('History access expired.');
    assertCompletedMutation('Load undo history', res);
    const page = res.data as UndoPage | null;
    if (!Array.isArray(page?.backups) || page.backups.length > 25 ||
        (page.next !== null && (typeof page.next !== 'string' || !page.next ||
          page.next !== page.backups.at(-1)?.backupId || page.next === after)) ||
        page.backups.some((entry: UndoRecord) =>
          !entry || typeof entry.canonicalId !== 'string' || !entry.canonicalId ||
          typeof entry.backupId !== 'string' || !entry.backupId ||
          !Number.isSafeInteger(entry.generation) || entry.generation < 0 ||
          !Number.isSafeInteger(entry.createdAtMs) || entry.createdAtMs < 0 ||
          !Number.isSafeInteger(entry.fileCount) || entry.fileCount < 1 ||
          typeof entry.patchSha256 !== 'string')) {
      throw new Error('Invalid undo history');
    }
    return page;
  }

  async listJobs(): Promise<StudioJob[]> {
    const response = await this.requestJobs() as { jobs?: unknown[] } | null;
    if (!Array.isArray(response?.jobs)) throw new Error('Invalid job list');
    return response.jobs.map(readJob);
  }

  async getJob(operationId: string): Promise<StudioJob> {
    return this.readOneJob(operationId, false);
  }

  async cancelJob(operationId: string): Promise<StudioJob> {
    return this.readOneJob(operationId, true);
  }

  private async readOneJob(operationId: string, cancel: boolean): Promise<StudioJob> {
    const job = readJob(await this.requestJobs(operationId, cancel));
    if (job.operationId !== operationId) throw new Error('Mismatched job ID');
    return job;
  }

  async uploadMedia(bytes: Uint8Array, mimeType: string, filename?: string): Promise<MediaUploadResult> {
    const token = await this.hooks.getSessionToken();
    return await this.transport.uploadBinary(bytes, mimeType, {
      token,
      ...(filename ? { filename } : {}),
    });
  }

  async explain(payload: {
    readonly operationId?: string;
    readonly title: string;
    readonly userPrompt: string;
    readonly deliberation: DeliberationMode;
    readonly selectedSeats?: readonly string[];
    readonly canonicalId?: string;
    readonly pageOrigin?: string;
    readonly expectedRepoPath?: string;
    readonly mediaRefId?: string;
    readonly appContext?: Record<string, unknown>;
  }): Promise<{ readonly canonicalId: string }> {
    const res = await this.auth.callWithGateRetry('/api/explain', {
      ...payload, operationId: payload.operationId ?? crypto.randomUUID(),
    });
    assertCompletedMutation('Explain', res);
    return res.data as { canonicalId: string };
  }

  async stageRepair(payload: {
    readonly operationId?: string;
    readonly canonicalId: string;
    readonly pageOrigin?: string;
    readonly edits?: Readonly<Record<string, string>>;
    readonly expectedRepoPath?: string;
    readonly resolverSeat?: string;
    readonly resolverModel?: string;
  }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry('/api/repair', {
      ...payload, operationId: payload.operationId ?? crypto.randomUUID(),
    });
    assertCompletedMutation('Stage repair', res);
    return res.data;
  }

  async approveDiff(payload: {
    readonly operationId?: string;
    readonly canonicalId: string;
    readonly patchSha256: string;
    readonly warningAck?: boolean;
    readonly typedPhrase?: string;
    readonly generation?: number;
    readonly pageOrigin?: string;
  }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry('/api/repair/approve', {
      ...payload, operationId: payload.operationId ?? crypto.randomUUID(),
    });
    assertCompletedMutation('Approve diff', res);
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
    assertCompletedMutation('Reject diff', res);
    return res.data;
  }

  async revert(payload: {
    readonly canonicalId: string;
    readonly pageOrigin?: string;
    readonly backupId?: string;
    readonly generation?: number;
  }): Promise<unknown> {
    const res = await this.auth.callWithGateRetry('/api/revert', payload as Record<string, unknown>);
    assertCompletedMutation('Revert', res);
    if (payload.backupId && (res.data as { reverted?: boolean } | null)?.reverted !== true) {
      throw new Error('Undo outcome unknown. Refresh history and inspect the workspace.');
    }
    return res.data;
  }

  async deploy(
    payload: { readonly canonicalId: string; readonly pageOrigin?: string },
    retry?: { workspace: string; storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> }
  ): Promise<unknown> {
    // Keep only an opaque receipt ID across tab refreshes. Never persist a token or project path.
    const key = 'wingwalk.deploy.' + await sha256Hex(JSON.stringify([retry?.workspace, payload.canonicalId]));
    const operationId = retry?.storage.getItem(key) ?? this.deployIds.get(key) ?? crypto.randomUUID();
    if (retry) retry.storage.setItem(key, operationId);
    else this.deployIds.set(key, operationId);
    const res = await this.auth.callWithGateRetry('/api/deploy', { ...payload, operationId });
    const receipt = res.data as {
      offlineValidated?: boolean; networkEnabled?: boolean; operationId?: string; operationRetired?: boolean;
    } | null;
    const forget = () => {
      if (retry?.storage.getItem(key) === operationId) retry.storage.removeItem(key);
      if (this.deployIds.get(key) === operationId) this.deployIds.delete(key);
    };
    // An explicit, durable refusal permits a new attempt only on the next user action.
    if (res.status === 403 && receipt?.operationRetired === true) forget();
    assertCompletedMutation('Offline check', res);
    if (receipt?.offlineValidated !== true || receipt.networkEnabled !== false || receipt.operationId !== operationId) {
      throw new Error('Deployment outcome is unknown. Check the target before trying again.');
    }
    forget();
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
    const res = await this.auth.callWithGateRetry('/api/studio/profile', {
      workspace: payload.workspacePath,
      ...payload,
    } as Record<string, unknown>);
    assertCompletedMutation('Switch profile', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async startWatch(payload?: { readonly enableMic?: boolean }): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry(
      '/api/watch/start',
      { ...payload, sequenced: true }
    );
    assertCompletedMutation('Watch start', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async recordWatchEvent(payload: Record<string, unknown> & { watchId: string; clientSeq: number }): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry('/api/watch/event', payload);
    assertCompletedMutation('Watch event', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async stopWatch(watchId: string): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry('/api/watch/stop', { watchId });
    assertCompletedMutation('Watch stop', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async panicDiscardWatch(watchId?: string): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry('/api/watch/panic-discard', { watchId });
    assertCompletedMutation('Panic discard', res);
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

  async connectSurface(req: SurfaceConnectRequest): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry(
      '/api/surface/connect',
      req as unknown as Record<string, unknown>
    );
    assertCompletedMutation('Surface connect', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async disconnectSurface(): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry('/api/surface/disconnect', {});
    assertCompletedMutation('Surface disconnect', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async fetchSurfaceFrame(signal?: AbortSignal): Promise<SurfaceFrameResult> {
    const token = await this.hooks.getSessionToken();
    if (!this.transport.requestBinary) {
      return { status: 204 };
    }
    const res = await this.transport.requestBinary('/api/surface/frame', {
      method: 'GET',
      token,
      ...(signal ? { signal } : {}),
    });
    if (res.status === 204) {
      return { status: 204 };
    }
    if (!res.ok || !res.blob) {
      throw new Error(`Surface frame fetch failed (HTTP ${res.status})`);
    }
    const seq = Number(res.headers['x-wingwalk-frame-seq'] ?? '0') || 0;
    const width = Number(res.headers['x-wingwalk-frame-width'] ?? '0') || 0;
    const height = Number(res.headers['x-wingwalk-frame-height'] ?? '0') || 0;
    return { status: 200, blob: res.blob, seq, width, height };
  }

  async captureRegion(region: CaptureRegionRequest): Promise<CaptureRegionResult> {
    const res = await this.auth.callWithGateRetry(
      '/api/surface/capture-region',
      region as unknown as Record<string, unknown>
    );
    assertCompletedMutation('Capture region', res);
    const d = (res.data ?? {}) as Record<string, unknown>;
    if (d['hasLiveFrame'] !== true || !d['mediaId']) throw new Error('No live frame was captured.');
    return {
      hasLiveFrame: true,
      mediaId: typeof d['mediaId'] === 'string' ? d['mediaId'] : String(d['media_id'] ?? ''),
      region: (d['region'] as CaptureRegionRequest | undefined) ?? region,
      width: typeof d['width'] === 'number' ? d['width'] : region.w,
      height: typeof d['height'] === 'number' ? d['height'] : region.h,
      sha256: typeof d['sha256'] === 'string' ? d['sha256'] : '',
    };
  }

  async transcribeVoice(mediaId: string): Promise<Record<string, unknown>> {
    const res = await this.auth.callWithGateRetry('/api/voice/transcribe', { mediaId });
    assertCompletedMutation('Voice transcribe', res);
    return (res.data ?? {}) as Record<string, unknown>;
  }

  async subscribe(
    canonicalId: string,
    opts: {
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
  ): Promise<SseSubscription> {
    const token = await this.hooks.getSessionToken();
    return this.transport.subscribeEvents(canonicalId, { ...opts, token });
  }
}
