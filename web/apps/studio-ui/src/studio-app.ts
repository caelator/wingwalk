import { WatchMicrophone } from './watch-microphone.ts';
import type {
  ApprovalGateKind,
  ApprovalViewModel,
  AuthTier,
  Diagnosis,
  DiffFileSummary,
  ExplainSessionDto,
  MurderboardObjection,
  RepairPhase,
  RepairProgress,
  RiskFlag,
  RiskFlagKind,
  RiskTier,
  SeatOpinion,
} from '@wingwalk/protocol';
import {
  PROTOCOL_HEADER,
  PROTOCOL_VERSION,
  validateLoopbackOrigin,
  validateLoopbackUrl,
} from '@wingwalk/protocol';
import {
  JobsUnauthorized,
  LoopbackHttpTransport,
  WingwalkBridgeClient,
  randomHex,
  type FetchLike,
  type SseSubscription,
  type StudioJob,
  type UndoRecord,
  type SurfaceConnectRequest,
} from '@wingwalk/bridge-client';
import {
  WingwalkStudioShell,
  type ExplainFormInput,
  type StageRepairFormInput,
  type StudioGuardrailsView,
  type StudioMetricsView,
  type StudioSessionListItem,
  type StudioSurfaceConnectInput,
  type StudioSurfaceKind,
  type StudioTargetStatus,
  type StudioWatchItem,
} from './studio-shell.ts';

export interface StudioConfig {
  readonly bridgeUrl: string;
  readonly authUrl?: string;
  readonly bridgeId: string;
  readonly enrollmentRequired: boolean;
  readonly enrollmentReady: boolean;
  readonly enrollmentFile: string;
  readonly bridgeToken?: string;
  readonly mode: string;
  readonly workspace: string;
  readonly protocolVersion: number;
  readonly webauthnMode?: string;
  readonly allowMutations?: boolean;
}

export interface NormalizedSessionRecord {
  readonly canonicalId: string;
  readonly session: ExplainSessionDto;
  readonly approval: ApprovalViewModel | null;
  readonly repair: RepairProgress | null;
  readonly listItem: StudioSessionListItem;
}

function asRec(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' ? (v as Record<string, unknown>) : {};
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function pickStr(r: Record<string, unknown>, ...keys: string[]): string {
  for (const k of keys) {
    const v = r[k];
    if (typeof v === 'string' && v.length > 0) return v;
  }
  return '';
}

function pickNum(r: Record<string, unknown>, fallback: number, ...keys: string[]): number {
  for (const k of keys) {
    const v = r[k];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
  }
  return fallback;
}

function pickBool(r: Record<string, unknown>, fallback: boolean, ...keys: string[]): boolean {
  for (const k of keys) {
    const v = r[k];
    if (typeof v === 'boolean') return v;
  }
  return fallback;
}

export function normalizeStudioConfig(raw: unknown): StudioConfig {
  const r = asRec(raw);
  const bridgeUrlRaw = pickStr(r, 'bridgeUrl', 'bridge_url');
  if (!bridgeUrlRaw) {
    throw new Error('studio-config.json missing required bridgeUrl');
  }
  const bridgeUrl = validateLoopbackOrigin(bridgeUrlRaw);
  const authUrlRaw = pickStr(r, 'authUrl', 'auth_url');
  const authUrl = authUrlRaw ? validateLoopbackUrl(authUrlRaw) : '';
  const bridgeToken = pickStr(r, 'bridgeToken', 'bridge_token', 'devToken', 'dev_token', 'token');
  const webauthnMode = pickStr(r, 'webauthnMode', 'webauthn_mode');
  const allowMutationsRaw = r['allowMutations'] ?? r['allow_mutations'];
  return {
    bridgeUrl,
    bridgeId: pickStr(r, 'bridgeId', 'bridge_id'),
    enrollmentRequired: pickBool(r, false, 'enrollmentRequired'),
    enrollmentReady: pickBool(r, false, 'enrollmentReady'),
    enrollmentFile: pickStr(r, 'enrollmentFile'),
    ...(authUrl ? { authUrl } : {}),
    ...(bridgeToken ? { bridgeToken } : {}),
    mode: pickStr(r, 'mode') || 'sim',
    workspace: pickStr(r, 'workspace', 'workspacePath', 'workspace_path') || '.',
    protocolVersion: pickNum(r, 0, 'protocolVersion', 'protocol_version'),
    ...(webauthnMode ? { webauthnMode } : {}),
    ...(typeof allowMutationsRaw === 'boolean' ? { allowMutations: allowMutationsRaw } : {}),
  };
}

function normalizeObjections(raw: unknown): MurderboardObjection[] {
  if (!Array.isArray(raw)) return [];
  return raw.map((item) => {
    const o = asRec(item);
    const sev = pickStr(o, 'severity').toLowerCase();
    const verdict = pickStr(o, 'verdict').toLowerCase();
    return {
      office: pickStr(o, 'office', 'role') || 'Panelist',
      seatId: pickStr(o, 'seatId', 'seat_id') || 'seat',
      severity: sev === 'blocker' || sev === 'major' || sev === 'minor' ? sev : 'major',
      summary: pickStr(o, 'summary', 'reason', 'message') || 'Objection raised',
      counterexample: pickStr(o, 'counterexample', 'counter_example', 'evidence'),
      verdict: verdict === 'kill' || verdict === 'amend' || verdict === 'approve' ? verdict : 'amend',
    };
  });
}

function normalizeSeatNotes(raw: unknown): SeatOpinion[] {
  if (!Array.isArray(raw)) return [];
  return raw.map((item) => {
    const o = asRec(item);
    const model = pickStr(o, 'model');
    return {
      office: pickStr(o, 'office', 'role') || 'Seat',
      seatId: pickStr(o, 'seatId', 'seat_id', 'id') || 'seat',
      adapter: pickStr(o, 'adapter', 'provider') || 'council',
      ...(model ? { model } : {}),
      summary: pickStr(o, 'summary', 'note', 'diagnosis', 'text') || '',
      elapsedMs: pickNum(o, 0, 'elapsedMs', 'elapsed_ms'),
    };
  });
}

function normalizeRiskTier(raw: unknown): RiskTier {
  const s = typeof raw === 'string' ? raw.toLowerCase() : '';
  if (s === 't0_read_only' || s === 't0') return 't0_read_only';
  if (s === 't2_high_impact' || s === 't2') return 't2_high_impact';
  if (s === 't3_critical_blast_radius' || s === 't3') return 't3_critical_blast_radius';
  return 't1_local_source';
}

export function normalizeApprovalViewModel(raw: unknown): ApprovalViewModel | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = asRec(raw);
  const patchSha256 = pickStr(r, 'patchSha256', 'patch_sha256');
  const diffText =
    typeof r['diffText'] === 'string'
      ? r['diffText']
      : typeof r['diff_text'] === 'string'
        ? r['diff_text']
        : null;
  if (!patchSha256 && !diffText) return null;

  const filesRaw = Array.isArray(r['files']) ? r['files'] : [];
  const files: DiffFileSummary[] = filesRaw.map((f) => {
    const fr = asRec(f);
    return {
      path: pickStr(fr, 'path') || 'unknown',
      addedLines: pickNum(fr, 0, 'addedLines', 'added_lines'),
      removedLines: pickNum(fr, 0, 'removedLines', 'removed_lines'),
      isNewFile: pickBool(fr, false, 'isNewFile', 'is_new_file'),
      isDeleted: pickBool(fr, false, 'isDeleted', 'is_deleted'),
      isTestFile: pickBool(fr, false, 'isTestFile', 'is_test_file'),
      touchesSensitiveSurface: pickBool(
        fr,
        false,
        'touchesSensitiveSurface',
        'touches_sensitive_surface'
      ),
    };
  });

  const flagsRaw = Array.isArray(r['riskFlags'] ?? r['risk_flags'])
    ? ((r['riskFlags'] ?? r['risk_flags']) as unknown[])
    : [];
  const riskFlags: RiskFlag[] = flagsRaw.map((f) => {
    const fr = asRec(f);
    const sev = pickStr(fr, 'severity').toLowerCase();
    const p = pickStr(fr, 'path');
    return {
      kind: (pickStr(fr, 'kind') || 'sensitive_build_or_config') as RiskFlagKind,
      severity: sev === 'critical' || sev === 'warn' || sev === 'info' ? sev : 'warn',
      summary: pickStr(fr, 'summary', 'message') || 'Risk flag raised',
      ...(p ? { path: p } : {}),
    };
  });

  const commandsRaw = r['commandsToRun'] ?? r['commands_to_run'];
  const commandsToRun = Array.isArray(commandsRaw)
    ? commandsRaw.filter((c): c is string => typeof c === 'string')
    : [];
  const questionsRaw = r['questionsForUser'] ?? r['questions_for_user'];
  const questionsForUser = Array.isArray(questionsRaw)
    ? questionsRaw.filter((q): q is string => typeof q === 'string')
    : [];
  const objections = normalizeObjections(
    r['murderboardObjections'] ?? r['murderboard_objections']
  );
  const wv = r['worktreeVerifyPassed'] ?? r['worktree_verify_passed'];

  return {
    protocolVersion: pickNum(r, PROTOCOL_VERSION, 'protocolVersion', 'protocol_version'),
    sessionId: pickStr(r, 'sessionId', 'session_id', 'canonicalId', 'canonical_id') || 'session',
    canonicalId: pickStr(r, 'canonicalId', 'canonical_id', 'sessionId', 'session_id') || 'session',
    requiredGate: (pickStr(r, 'requiredGate', 'required_gate') ||
      'live_promote') as ApprovalGateKind,
    riskTier: normalizeRiskTier(r['riskTier'] ?? r['risk_tier']),
    authTier: (pickStr(r, 'authTier', 'auth_tier') || 'hardware_key_strict') as AuthTier,
    patchSha256,
    headline: pickStr(r, 'headline') || 'Staged repair patch',
    summary: pickStr(r, 'summary'),
    workspacePath: pickStr(r, 'workspacePath', 'workspace_path') || '.',
    files,
    riskFlags,
    murderboardBlocked: pickBool(r, false, 'murderboardBlocked', 'murderboard_blocked'),
    ...(objections.length > 0 ? { murderboardObjections: objections } : {}),
    ...(questionsForUser.length > 0 ? { questionsForUser } : {}),
    ...(commandsToRun.length > 0 ? { commandsToRun } : {}),
    diffText,
    diffTruncated: pickBool(r, false, 'diffTruncated', 'diff_truncated'),
    ...(typeof wv === 'boolean' ? { worktreeVerifyPassed: wv } : {}),
    isolatedWorktree: pickBool(r, true, 'isolatedWorktree', 'isolated_worktree'),
  };
}

export function normalizeExplainDiagnosis(raw: unknown): Diagnosis | null {
  const r = asRec(raw);
  const diagRec = asRec(r['diagnosis'] ?? r['Diagnosed'] ?? r);
  const headline = pickStr(diagRec, 'headline', 'title');
  const whatHappened = pickStr(diagRec, 'whatHappened', 'what_happened', 'summary');
  const seatNotes = normalizeSeatNotes(
    diagRec['seatNotes'] ?? diagRec['seat_notes'] ?? r['seatNotes'] ?? r['seat_notes']
  );
  const objections = normalizeObjections(
    diagRec['murderboardObjections'] ??
      diagRec['murderboard_objections'] ?? diagRec['objections'] ??
      r['murderboardObjections'] ??
      r['murderboard_objections']
  );
  const qList = diagRec['questionsForUser'] ?? diagRec['questions_for_user'] ?? r['questionsForUser'] ?? r['questions_for_user'];
  const firstQ =
    pickStr(diagRec, 'questionForUser', 'question_for_user') ||
    (Array.isArray(qList) && typeof qList[0] === 'string' ? qList[0] : '');

  if (!headline && !whatHappened && seatNotes.length === 0 && objections.length === 0) {
    return null;
  }

  const sev = pickStr(diagRec, 'severity').toLowerCase();
  const delib = pickStr(diagRec, 'deliberation').toLowerCase();
  return {
    headline: headline || 'Council Diagnosis',
    whatHappened: whatHappened || 'Council deliberation completed.',
    severity: sev === 'critical' || sev === 'warn' || sev === 'info' ? sev : 'warn',
    canFix: pickBool(diagRec, true, 'canFix', 'can_fix'),
    fixTitle: pickStr(diagRec, 'fixTitle', 'fix_title') || headline || 'Apply Council Fix',
    fixPlan: pickStr(diagRec, 'fixPlan', 'fix_plan') || whatHappened,
    requiresRelaunch: pickBool(diagRec, false, 'requiresRelaunch', 'requires_relaunch'),
    questionForUser: firstQ,
    seatSummary:
      pickStr(diagRec, 'seatSummary', 'seat_summary') ||
      (seatNotes.length > 0
        ? `${seatNotes.length} council seats reported`
        : 'Council deliberation complete.'),
    modelsUsed: Array.isArray(diagRec['modelsUsed'] ?? diagRec['models_used'])
      ? ((diagRec['modelsUsed'] ?? diagRec['models_used']) as unknown[]).filter(
          (m): m is string => typeof m === 'string'
        )
      : [],
    seatNotes,
    deliberation:
      delib === 'parallel' || delib === 'murderboard' || delib === 'collaborate'
        ? delib
        : 'collaborate',
    roundCount: pickNum(diagRec, 1, 'roundCount', 'round_count'),
    murderboardObjections: objections,
    murderboardBlocked: pickBool(
      diagRec,
      pickBool(r, false, 'murderboardBlocked', 'murderboard_blocked'),
      'murderboardBlocked',
      'murderboard_blocked'
    ),
  };
}

export function normalizeSessionRecord(raw: unknown): NormalizedSessionRecord | null {
  const r = asRec(raw);
  const canonicalId = pickStr(r, 'canonicalId', 'canonical_id', 'session_id', 'sessionId');
  if (!canonicalId) return null;

  const explainVal = r['explain'] ?? r['session'] ?? r;
  const explainObj = asRec(explainVal);
  const diagnosed = asRec(r['diagnosis'] ?? explainObj['Diagnosed'] ?? explainObj['diagnosed'] ?? explainObj['diagnosis'] ?? explainObj);
  const diagnosis = normalizeExplainDiagnosis(
    Object.keys(diagnosed).length > 0 ? diagnosed : explainObj
  );
  const isExplaining =
    explainObj['state'] === 'running' || explainVal === 'Explaining' ||
    Boolean(explainObj['Explaining']) ||
    pickBool(explainObj, false, 'loading');

  const repairRaw = r['repair'];
  let phase: RepairPhase = 'IDLE';
  let statusLine = 'Idle';
  let approval: ApprovalViewModel | null = null;
  let patchDiff: string | null = null;
  let patchSha256: string | null = null;
  let canRevert = false;
  let verified = false;
  let reverted = false;
  let filesModified: string[] = [];
  let securityWarnings: string[] = [];

  if (typeof repairRaw === 'string') {
    if (repairRaw === 'Idle') {
      phase = 'IDLE';
      statusLine = 'Idle';
    }
  } else if (repairRaw && typeof repairRaw === 'object') {
    const wire = asRec(repairRaw);
    // Rust serializes RepairState with an internal snake_case state tag.
    const tags: Record<string, string> = {
      awaiting_approval: 'AwaitingApproval', applied: 'Applied', reverted: 'Reverted',
      rejected: 'Rejected', failed: 'Failed', staging: 'Staging', promoting: 'Promoting',
    };
    const tag = tags[pickStr(wire, 'state')];
    const rr = tag ? { [tag]: wire } : wire;
    if (rr['AwaitingApproval']) {
      const aw = asRec(rr['AwaitingApproval']);
      phase = 'AWAITING_DIFF_APPROVAL';
      approval = normalizeApprovalViewModel(aw['approval_vm'] ?? aw['approval']);
      if (approval && typeof aw['generation'] === 'number') {
        approval = { ...approval, generation: aw['generation'] };
      }
      const staged = asRec(aw['staged']);
      patchSha256 =
        approval?.patchSha256 || pickStr(staged, 'patch_sha256', 'patchSha256') || null;
      patchDiff = approval?.diffText ?? (typeof staged['diff_text'] === 'string' ? staged['diff_text'] : null);
      statusLine = approval?.headline || 'Awaiting diff approval';
      filesModified = approval ? approval.files.map((f) => f.path) : [];
    } else if (rr['Applied']) {
      const ap = asRec(rr['Applied']);
      const bm = asRec(ap['backup_manifest'] ?? ap);
      phase = 'COMPLETED';
      canRevert = pickBool(ap, Boolean(ap['backup_manifest']), 'can_revert', 'canRevert');
      verified = pickBool(ap, false, 'verified');
      if (Array.isArray(ap['files_modified'])) {
        filesModified = ap['files_modified'].filter((f): f is string => typeof f === 'string');
      }
      patchSha256 = pickStr(bm, 'patch_sha256', 'patchSha256') || null;
      statusLine = `Applied (backup ${pickStr(bm, 'backup_id', 'backupId') || 'ready'})`;
    } else if (rr['Promoting']) {
      phase = 'TESTING_AND_BUILDING';
      statusLine = 'Verifying and applying the approved repair…';
    } else if (rr['Reverted']) {
      phase = 'IDLE';
      reverted = true;
      statusLine = 'Reverted cleanly';
    } else if (rr['Rejected']) {
      const rj = asRec(rr['Rejected']);
      phase = 'IDLE';
      statusLine = `Rejected: ${pickStr(rj, 'reason') || 'user rejected'}`;
    } else if (rr['Failed']) {
      const fl = asRec(rr['Failed']);
      phase = 'FAILED';
      statusLine = pickStr(fl, 'error') || 'Repair failed';
    } else if (rr['Staging']) {
      phase = 'PATCHING_SOURCE';
      statusLine = 'Staging patch in isolated worktree…';
    } else if (typeof rr['phase'] === 'string') {
      phase = rr['phase'] as RepairPhase;
      statusLine = pickStr(rr, 'statusLine', 'status_line') || phase;
      patchDiff = typeof rr['patchDiff'] === 'string' ? rr['patchDiff'] : null;
      patchSha256 = pickStr(rr, 'patchSha256', 'patch_sha256') || null;
      canRevert = pickBool(rr, false, 'canRevert', 'can_revert');
      reverted = pickBool(rr, false, 'reverted');
      if (Array.isArray(rr['filesModified'])) {
        filesModified = rr['filesModified'].filter((f): f is string => typeof f === 'string');
      }
      if (Array.isArray(rr['securityWarnings'])) {
        securityWarnings = rr['securityWarnings'].filter((w): w is string => typeof w === 'string');
      }
    }
  }

  if (!approval && r['approval']) {
    approval = normalizeApprovalViewModel(r['approval']);
    if (approval && phase === 'IDLE') {
      phase = 'AWAITING_DIFF_APPROVAL';
      statusLine = approval.headline;
      patchSha256 = approval.patchSha256;
      patchDiff = approval.diffText ?? null;
    }
  }

  const session: ExplainSessionDto = {
    canonicalId,
    title: diagnosis?.headline || canonicalId,
    category: 'Studio',
    currentValue: '',
    uiHint: diagnosis?.whatHappened || '',
    startedAtMs: pickNum(explainObj, Date.now(), 'startedAtMs', 'started_at_ms'),
    deliberation: diagnosis?.deliberation ?? 'collaborate',
    loading: isExplaining,
    ...(explainObj['state'] === 'failed' ? { error: pickStr(explainObj, 'error') || 'Diagnosis failed' } : {}),
    currentRound: 1,
    totalRounds: 1,
    diagnosis,
    liveSeats: [],
    history: [],
    hasVisual: false,
    hasWatch: false,
  };

  const repair: RepairProgress | null =
    statusLine !== 'Idle' || phase !== 'IDLE' || canRevert || reverted || Boolean(approval)
      ? {
          phase,
          statusLine,
          modelsUsed: diagnosis?.modelsUsed ?? [],
          startedAtMs: Date.now(),
          filesModified,
          relaunchScheduled: false,
          patchDiff,
          patchSha256,
          verified: verified || Boolean(approval?.worktreeVerifyPassed),
          securityWarnings,
          canRevert,
          reverted,
        }
      : null;

  return {
    canonicalId,
    session,
    approval,
    repair,
    listItem: {
      canonicalId,
      headline: diagnosis?.headline || approval?.headline || canonicalId,
      phase,
      ...(approval ? { riskTier: approval.riskTier } : {}),
      canRevert,
      murderboardBlocked: Boolean(diagnosis?.murderboardBlocked || approval?.murderboardBlocked),
    },
  };
}

export function normalizeMetrics(raw: unknown): StudioMetricsView {
  const r = asRec(raw);
  const ft = r['frame_telemetry'] ?? r['frameTelemetry'];
  const frameStr =
    typeof ft === 'string'
      ? ft
      : ft && typeof ft === 'object'
        ? (() => {
            const f = asRec(ft);
            const frames = pickNum(f, 0, 'frames_published', 'framesPublished', 'total_frames');
            const drops = pickNum(f, 0, 'dropped_frames', 'droppedFrames');
            return `${frames} frames (${drops} dropped)`;
          })()
        : '0 frames';

  return {
    uptimeSecs: pickNum(r, 0, 'uptime_secs', 'uptimeSecs'),
    activeSessions: pickNum(r, 0, 'active_sessions', 'activeSessions'),
    sseClients: pickNum(r, 0, 'sse_clients', 'sseClients'),
    apiRequestsTotal: pickNum(r, 0, 'api_requests_total', 'apiRequestsTotal'),
    errorsTotal: pickNum(r, 0, 'errors_total', 'errorsTotal'),
    activeProfile: pickStr(r, 'active_profile', 'activeProfile') || 'default',
    watchLive: pickBool(r, false, 'watch_live', 'watchLive'),
    micLive: pickBool(r, false, 'mic_live', 'micLive'),
    frameTelemetry: frameStr,
  };
}

export interface MountStudioOptions {
  readonly doc: Document;
  readonly root: HTMLElement;
  readonly origin: string;
  readonly fetchImpl?: FetchLike;
  readonly openWindow?: (url: string) => void;
}

/**
 * Orchestrates live StudioShellHost `/studio-config.json` discovery, `BridgeServer`
 * handshake, REST workflows, and push SSE `/api/events`.
 */
export class StudioAppController {
  readonly shell: WingwalkStudioShell;
  readonly #doc: Document;
  readonly #origin: string;
  readonly #fetchImpl: FetchLike;
  readonly #openWindow: (url: string) => void;

  #config: StudioConfig | null = null;
  #transport: LoopbackHttpTransport | null = null;
  #client: WingwalkBridgeClient | null = null;
  #sse: SseSubscription | null = null;
  #sessionToken = '';
  #sessionSite = '';
  #watchId = '';
  #watchClientSeq = 0;
  #watchDelivery = Promise.resolve();
  #watchHeartbeatAt = 0;
  #watchProducer = false;
  #stoppingWatch = false;
  #pendingDiscard = '';
  #discardRetryAt = 0;
  #surfaceOwner = false;
  #disconnectPending = false;
  #mic: WatchMicrophone | null = null;
  #starting = false;
  #mutationPending = false;
  #jobRequest = 0;
  #jobPollBusy = false;
  #pendingJobs = 0;
  #activeJobs = false;
  #undoRequest = 0;
  #jobs: StudioJob[] | null = null;
  #scopeEpoch = 0;
  #captureEpoch = 0;

  #sessions = new Map<string, NormalizedSessionRecord>();
  #selectedId: string | null = null;
  #watchEvents: StudioWatchItem[] = [];
  #watchLive = false;
  #micLive = false;
  #micMuted = false;
  #micEnabledForSession = false;
  #watchStartedAtMs = 0;
  #watchSeq = 0;
  #sseConnected = false;
  #authRequired = false;
  #connectionLabel = 'Connecting…';
  #lastUpdatedMs = 0;
  #lastErrorSummary = '';
  #sseReconnectInfo = '';
  #mutationsEnabled = false;
  #autoTestInWorktree = false;
  #isolatedWorktree = true;
  #requireDiffApproval = true;
  #requireSignedHead = false;
  #allowedExtensions: string[] = [];
  #webauthnMode = 'strict';
  #enrolledKeys = 0;
  #profileName = 'Wingwalk';
  #workspacePath = '.';
  #gitBranch = 'main';
  #dirtyFiles = 0;
  #detectedClis: string[] = [];
  #surfaceConnected = false;
  #surfaceKind: StudioSurfaceKind = 'screen';
  #surfaceLabel = '';
  #surfaceWidth = 0;
  #surfaceHeight = 0;
  #surfaceSeq = 0;
  #surfaceFps = 0;
  #surfaceDropped = 0;
  #surfacePausedReason = '';
  #surfaceConsecutiveErrors = 0;
  #lastFrameTsMs = 0;
  #framePollTimer: ReturnType<typeof setInterval> | null = null;
  #frameFetchInFlight = false;
  #watchTimer: ReturnType<typeof setInterval> | null = null;
  #disposed = false;

  constructor(opts: MountStudioOptions) {
    this.#doc = opts.doc;
    this.#origin = opts.origin;
    this.#fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.#openWindow =
      opts.openWindow ??
      ((url: string) => {
        if (typeof window !== 'undefined' && typeof window.open === 'function') {
          window.open(url, '_blank', 'noopener,noreferrer');
        }
      });

    this.shell = new WingwalkStudioShell(opts.doc, {
      onWorkspaceChange: (tab) => {
        if (tab === 'threads_diff') {
          void this.#refreshSessions();
        } else if (tab === 'project_guardrails') {
          void this.#refreshMetrics();
        }
      },
      onRetryConnection: () => void this.#handleRetryConnection(),
      onStartWatch: (opts) => void this.#handleStartWatch(Boolean(opts?.enableMic)),
      onRecordWatchEvent: (eventType, note) => void this.#handleRecordWatchEvent(eventType, note),
      onStopAndReview: () => void this.#handleStopWatch(),
      onPanicDiscard: () => void this.#handlePanicDiscard(),
      onToggleMuteMic: () => {
        if (!this.#watchLive || !this.#micEnabledForSession) {
          this.#micLive = false;
          this.#syncChrome();
          this.shell.showStatus(
            'Microphone capture is not active for this session. Enable "Include Mic" before starting Watch Me.',
            'info'
          );
          return;
        }
        this.#micMuted = !this.#micMuted;
        this.#mic?.mute(this.#micMuted);
        this.#syncChrome();
        this.shell.showStatus(
          this.#micMuted ? 'Microphone muted.' : 'Microphone active.',
          'info'
        );
      },
      onScrubTimeMs: (tMs) => {
        this.shell.setScrubTimeMs(tMs);
      },
      onSubmitExplain: (input) => void this.#handleExplain(input),
      onTranscribeVoiceFile: (file) => void this.#handleTranscribeVoiceFile(file),
      onSubmitQuestionAnswer: (answer) => void this.#handleQuestionAnswer(answer),
      onSelectSession: (id) => this.#selectSession(id),
      onDeleteSession: (id) => void this.#handleDeleteSession(id),
      onRefreshSessions: () => void this.#refreshSessions(),
      onRefreshJobs: () => void this.#refreshJobs(),
      onRefreshUndo: after => void this.#refreshUndo(after),
      onRestoreBackup: entry => void this.#runMutation(() => this.#restoreBackup(entry)),
      onCancelJob: id => void this.#cancelJob(id),
      onStageRepair: () => {
        const canonicalId = this.#selectedId;
        if (canonicalId) void this.#runMutation(() => this.#handleStageRepair({ canonicalId }));
      },
      onStageRepairForm: (input) => void this.#runMutation(() => this.#handleStageRepair(input)),
      onApproveDiff: (...args) => void this.#runMutation(() => this.#handleApproveDiff(...args)),
      onRejectDiff: () => void this.#runMutation(() => this.#handleRejectDiff()),
      onRevertDiff: () => void this.#runMutation(() => this.#handleRevertDiff()),
      onDeploy: () => void this.#runMutation(() => this.#handleDeploy()),
      onSwitchProfile: (workspacePath, name) => void this.#handleSwitchProfile(workspacePath, name),
      onRefreshMetrics: () => void this.#refreshMetrics(),
      onConnectSurface: (input) => void this.#handleConnectSurface(input),
      onDisconnectSurface: () => void this.#handleDisconnectSurface(),
      onCaptureRegion: (region) => void this.#handleCaptureRegion(region),
      onSubmitAuthToken: (tok) => void this.#applyManualToken(tok),
      onOpenAuthCeremony: () => void this.#unlock(),
      onLock: () => void this.#lock(),
      onEnrollKey: () => {
        const auth = new URL(this.#config?.authUrl || `${this.#origin}/auth`);
        this.#openWindow(`${auth.origin}/auth?enroll=1`);
      },
    });

    opts.root.replaceChildren(this.shell.root);
    this.shell.setTheme('dark');
    this.#syncChrome();
    this.#syncTargetStatus('Connecting…');
    this.#syncFreshness();
    this.#syncGuardrails();
    this.shell.updateMetrics(normalizeMetrics({}));

    this.#doc.addEventListener('keydown', this.#handleGlobalKeydown);
    this.#watchTimer = setInterval(() => {
      if (!this.#jobPollBusy && (this.#pendingJobs || this.#activeJobs)) void this.#refreshJobs();
      if (this.#watchLive) this.#syncChrome();
      if (this.#watchLive && !this.#stoppingWatch && Date.now() >= this.#watchHeartbeatAt) void this.#renewWatch();
      if (this.#pendingDiscard && Date.now() >= this.#discardRetryAt) void this.#confirmDiscard();
      this.#syncFreshness();
    }, 1000);
  }

  readonly #handleGlobalKeydown = (e: KeyboardEvent): void => {
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 's') {
      e.preventDefault();
      this.shell.setWorkspace('cockpit');
      this.shell.toggleSelectArea();
    }
  };

  async start(): Promise<void> {
    try {
      const cfgRes = await this.#fetchImpl(`${this.#origin}/studio-config.json`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (!cfgRes.ok) {
        throw new Error(`Failed to load /studio-config.json (HTTP ${cfgRes.status})`);
      }
      const cfgRaw = await cfgRes.json();
      const cfg = normalizeStudioConfig(cfgRaw);
      this.#config = cfg;
      this.#workspacePath = cfg.workspace;
      if (cfg.webauthnMode) this.#webauthnMode = cfg.webauthnMode;
      if (typeof cfg.allowMutations === 'boolean') this.#mutationsEnabled = cfg.allowMutations;
      if (cfg.protocolVersion !== PROTOCOL_VERSION || !cfg.bridgeId) {
        throw new Error('Studio configuration is missing its bridge identity or protocol version.');
      }

      this.#transport = new LoopbackHttpTransport(cfg.bridgeUrl, this.#fetchImpl);
      this.#client = new WingwalkBridgeClient(this.#transport, {
        getSessionToken: async () => this.#sessionToken,
        setSessionToken: async (tok, site, bridgeId) => {
          if (this.#disposed || !this.#transport || !site || bridgeId !== cfg.bridgeId) {
            throw new Error('Invalid or stale session scope.');
          }
          this.#transport.setSessionScope(tok, site);
          await this.#performHandshake(tok);
          this.#sessionToken = tok;
          this.#sessionSite = site;
        },
        openWebAuthnWindow: async (url, cid) => {
          const dest = new URL(url);
          if (dest.origin !== new URL(cfg.authUrl || this.#origin).origin ||
              dest.pathname !== '/auth' || dest.searchParams.get('cid') !== cid) {
            throw new Error('Unexpected ceremony destination.');
          }
          this.#openWindow(url);
          return {};
        },
        requestOobApprovalCode: async (gate) => window.prompt(gate.message),
      });

      await this.#performHandshake(cfg.bridgeToken ?? '');
      this.#sessionToken = cfg.bridgeToken ?? '';
      if (!this.#sessionToken) {
        this.#authRequired = true;
        const hint = cfg.enrollmentRequired
          ? cfg.enrollmentReady
            ? `Enroll a security key with the code in ${cfg.enrollmentFile || 'the local file shown at launch'}. Then select WebAuthn Unlock.`
            : 'Enrollment requires attestation trust settings. Configure trust, restart Wingwalk, then enroll.'
          : undefined;
        this.shell.setAuthRequired(true, hint);
        this.#syncChrome();
        this.#syncTargetStatus('Auth Required');
        this.#syncFreshness();
        return;
      }
      await this.#refreshAll();
      this.#connectSse();
    } catch (err) {
      const msg = errorMessage(err);
      this.#lastErrorSummary = msg;
      this.#sseConnected = false;
      this.#syncTargetStatus('Offline');
      this.#syncFreshness();
      this.shell.showStatus(`Studio bootstrap failed: ${msg} — click Retry once bridge is running.`, 'error');
    }
  }

  async #handleRetryConnection(): Promise<void> {
    this.#lastErrorSummary = '';
    this.#sseReconnectInfo = '';
    this.#syncTargetStatus('Reconnecting…');
    this.#syncFreshness();
    if (!this.#config || !this.#transport) {
      await this.start();
      return;
    }
    try {
      await this.#performHandshake();
      if (!this.#sessionToken) {
        this.#authRequired = true;
        this.shell.setAuthRequired(true);
        this.#syncTargetStatus('Auth Required');
        this.#syncFreshness();
        return;
      }
      await this.#refreshAll();
      this.#connectSse();
      if (this.#surfaceConnected && this.#surfacePausedReason) {
        this.#surfacePausedReason = '';
        this.#surfaceConsecutiveErrors = 0;
        this.#syncSurfaceUi();
        this.#startSurfacePolling();
      }
      this.shell.showStatus('Reconnected to Wingwalk bridge.', 'success');
    } catch (err) {
      const msg = errorMessage(err);
      this.#lastErrorSummary = msg;
      this.#syncTargetStatus('Offline');
      this.#syncFreshness();
      this.shell.showStatus(`Reconnect failed: ${msg}`, 'error');
    }
  }

  #markSynced(): void {
    this.#lastUpdatedMs = Date.now();
    this.#lastErrorSummary = '';
    this.#syncFreshness();
  }

  #syncFreshness(): void {
    if (this.#authRequired) {
      this.shell.updateFreshness('Locked', false, false);
      return;
    }
    if (this.#sseReconnectInfo) {
      this.shell.updateFreshness(this.#sseReconnectInfo, true, true);
      return;
    }
    if (this.#lastUpdatedMs === 0) {
      this.shell.updateFreshness(
        this.#lastErrorSummary ? 'Disconnected' : 'Syncing…',
        Boolean(this.#lastErrorSummary),
        Boolean(this.#lastErrorSummary)
      );
      return;
    }
    const ageSecs = Math.max(0, Math.floor((Date.now() - this.#lastUpdatedMs) / 1000));
    const stale = !this.#sseConnected || ageSecs >= 30 || Boolean(this.#lastErrorSummary);
    const prefix = this.#lastErrorSummary
      ? 'Stale · error · '
      : !this.#sseConnected
        ? 'Disconnected · '
        : '';
    this.shell.updateFreshness(`${prefix}Updated ${ageSecs}s ago`, stale, !this.#sseConnected || Boolean(this.#lastErrorSummary));
  }

  dispose(): void {
    if (this.#disposed) return;
    this.#disposed = true;
    // Page teardown may drop this request. Stopping the polls also lets the
    // server expire the surface and any unrecovered Watch independently.
    if (this.#surfaceOwner && this.#sessionToken) {
      void this.#transport?.requestJson('/api/surface/disconnect', {}, { token: this.#sessionToken }).catch(() => {});
    }
    this.#clearJobs();
    this.#finishMic(true);
    this.#captureEpoch++;
    this.#stopSurfacePolling();
    this.shell.setSurfaceFrameUrl(null);
    this.#sse?.close();
    this.#sse = null;
    if (this.#watchTimer) {
      clearInterval(this.#watchTimer);
      this.#watchTimer = null;
    }
    this.#doc.removeEventListener('keydown', this.#handleGlobalKeydown);
  }

  async #performHandshake(token = this.#sessionToken): Promise<void> {
    if (!this.#transport || !this.#config?.bridgeId) throw new Error('No configured bridge identity.');
    if (token) {
      const proof = await this.#transport.verifyBridgeHandshake(token, this.#origin);
      if (proof.bridgeId !== this.#config.bridgeId) throw new Error('Bridge identity changed.');
      return;
    }
    const res = await this.#transport.requestJson(`/api/handshake?nonce=${randomHex(16)}`, undefined, { method: 'GET' });
    const data = asRec(res.data);
    if (!res.ok || data['protocolVersion'] !== PROTOCOL_VERSION ||
        data['protocol'] !== 'wingwalk-bridge-v2' || data['bridgeId'] !== this.#config.bridgeId) {
      throw new Error('Missing or incompatible bridge identity.');
    }
  }

  async #lock(): Promise<void> {
    if (!this.#transport || !this.#sessionToken) return;
    const transport = this.#transport;
    const token = this.#sessionToken;
    // Logout synchronously releases owned producers. A panic discard would
    // also cancel work attached to a completed Watch.
    const revokeTransport = new LoopbackHttpTransport(transport.origin, this.#fetchImpl);
    revokeTransport.setSessionScope(token, this.#sessionSite);
    this.#clearScope();
    try {
      const logout = await revokeTransport.requestJson('/api/auth/logout', {}, { token });
      if (!logout.ok) throw new Error();
      this.shell.showStatus('Locked. Unlock to reconnect.', 'info');
    } catch {
      this.shell.showStatus('Locked locally. The bridge did not confirm shutdown and logout.', 'warn');
    }
  }

  async #unlock(): Promise<void> {
    try {
      if (!this.#client) throw new Error('Connect to the bridge first.');
      await this.#performHandshake('');
      await this.#client.auth.unlockSession();
      await this.#refreshAll();
      this.#connectSse();
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #applyManualToken(token: string): Promise<void> {
    try {
      await this.#performHandshake(token);
      this.#sessionToken = token;
      await this.#refreshAll();
      this.#connectSse();
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  #clearScope(): void {
    this.#scopeEpoch++;
    this.#clearJobs();
    this.#mutationPending = false;
    this.shell.setExplainBusy(false);
    this.shell.showStatus('');
    this.#sse?.close();
    this.#sse = null;
    this.#sseConnected = false;
    this.#sessionToken = '';
    this.#sessionSite = '';
    this.#transport?.setSessionScope('', '');
    this.#pendingDiscard = '';
    this.#discardLocalCapture();
    this.#sessions.clear();
    this.#selectedId = null;
    this.shell.clearPrivateInputs();
    this.shell.updateMetrics(normalizeMetrics({}));
    this.#renderSessionsView();
    this.#authRequired = true;
    this.#syncTargetStatus('Auth Required');
    this.shell.setAuthRequired(true);
    this.#syncFreshness();
  }

  #connectSse(): void {
    if (this.#disposed || !this.#transport || !this.#sessionToken) return;
    this.#sse?.close();
    this.#sseConnected = false;
    this.#sseReconnectInfo = '';
    this.#syncTargetStatus('Connecting SSE…');
    this.#syncFreshness();
    this.#sse = this.#transport.subscribeEvents('', {
      token: this.#sessionToken,
      onOpen: () => {
        this.#sseConnected = true;
        this.#sseReconnectInfo = '';
        this.#markSynced();
        this.#syncTargetStatus('Live · SSE v2');
      },
      onUpdate: () => {
        this.#sseConnected = true;
        this.#sseReconnectInfo = '';
        this.#markSynced();
        this.#syncTargetStatus('Live · SSE v2');
        void this.#refreshSessions();
        void this.#refreshStudioState();
      },
      onUnauthorized: () => {
        this.#clearScope();
        this.#syncTargetStatus('Auth Required');
        this.#syncFreshness();
        this.shell.showStatus('Bridge session unauthorized — provide token or unlock via WebAuthn.', 'warn');
      },
      onError: (err) => {
        this.#sseConnected = false;
        this.#lastErrorSummary = err.message;
        this.#syncTargetStatus('Disconnected');
        this.#syncFreshness();
      },
      onReconnecting: (attempt, delayMs) => {
        this.#sseConnected = false;
        const secs = Math.max(1, Math.round(delayMs / 1000));
        this.#sseReconnectInfo = `Reconnecting (#${attempt} in ${secs}s)`;
        this.#syncTargetStatus(`Reconnecting (#${attempt})`);
        this.#syncFreshness();
      },
      onClose: () => {
        this.#sseConnected = false;
        this.#syncTargetStatus('Disconnected');
        this.#syncFreshness();
      },
    });
  }

  async #refreshAll(): Promise<void> {
    await Promise.allSettled([
      this.#refreshHealth(),
      this.#refreshStudioState(),
      this.#refreshSessions(),
      this.#refreshJobs(),
      this.#refreshMetrics(),
    ]);
  }

  async #refreshUndo(after?: string): Promise<void> {
    if (!this.#client || !this.#sessionToken || this.#disposed) return;
    const request = ++this.#undoRequest;
    this.shell.renderUndo(null, false);
    try {
      const page = await this.#client.listUndoHistory(after);
      if (!this.#disposed && request === this.#undoRequest) this.shell.renderUndo(page, this.#mutationsEnabled);
    } catch (err) {
      if (this.#disposed || request !== this.#undoRequest) return;
      if (err instanceof JobsUnauthorized) return this.#clearScope();
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #restoreBackup({ canonicalId, backupId, generation }: UndoRecord): Promise<void> {
    if (!this.#client || !this.#mutationsEnabled || this.#disposed) return;
    const epoch = this.#scopeEpoch;
    try {
      await this.#client.revert({ canonicalId, backupId, generation });
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus('Restored backup ' + backupId + '.', 'success');
      await Promise.all([this.#refreshUndo(), this.#refreshSessions()]);
    } catch (err) {
      if (!this.#disposed && epoch === this.#scopeEpoch) this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  #clearJobs(): void {
    this.#undoRequest++;
    this.#jobRequest++;
    this.#pendingJobs = 0;
    this.#activeJobs = this.#jobPollBusy = false;
    this.#jobs = null;
    this.shell.renderJobs(null);
  }

  async #refreshJobs(): Promise<void> {
    if (!this.#client || !this.#sessionToken || this.#disposed) return;
    const request = ++this.#jobRequest;
    this.#jobPollBusy = true;
    try {
      const jobs = await this.#client.listJobs();
      if (request !== this.#jobRequest) return;
      const active = jobs.some(job => job.state === 'running' || job.state === 'cancelling');
      if (this.#activeJobs && !active) void this.#refreshSessions();
      this.#activeJobs = active;
      if (JSON.stringify(this.#jobs) !== JSON.stringify(jobs)) this.shell.renderJobs(jobs);
      this.#jobs = jobs;
    } catch (err) {
      if (request !== this.#jobRequest) return;
      if (err instanceof JobsUnauthorized) return this.#clearScope();
      this.shell.renderJobs(this.#jobs ?? [], true);
      this.#activeJobs = false;
      this.#jobs = null;
    } finally {
      if (request === this.#jobRequest) this.#jobPollBusy = false;
    }
  }

  async #cancelJob(id: string): Promise<void> {
    if (!this.#client || !this.#sessionToken || this.#disposed) return;
    const epoch = this.#scopeEpoch;
    this.#jobs = null;
    try {
      await this.#client.cancelJob(id);
    } catch (err) {
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      if (err instanceof JobsUnauthorized) return this.#clearScope();
      this.shell.showStatus(errorMessage(err), 'warn');
    }
    if (epoch === this.#scopeEpoch) await this.#refreshJobs();
  }

  // A network error only ends the HTTP request. Query the journal even on failure.
  async #trackJob<T>(request: Promise<T>): Promise<T> {
    const epoch = this.#scopeEpoch;
    this.#pendingJobs++;
    try {
      return await request;
    } catch (err) {
      // A fast job can finish before the first poll and lose its HTTP response.
      if (!this.#disposed && epoch === this.#scopeEpoch) void this.#refreshSessions();
      throw err;
    } finally {
      if (!this.#disposed && epoch === this.#scopeEpoch) {
        this.#pendingJobs--;
        void this.#refreshJobs();
      }
    }
  }

  async #refreshHealth(): Promise<void> {
    if (!this.#transport) return;
    try {
      const epoch = this.#scopeEpoch;
      const res = await this.#transport.requestJson('/api/health', undefined, {
        method: 'GET',
        token: this.#sessionToken,
      });
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      if (res.status === 401) {
        this.#clearScope();
        this.#syncTargetStatus('Auth Required');
        this.#syncFreshness();
        return;
      }
      if (!res.ok) {
        const msg = `Health check failed (HTTP ${res.status})`;
        this.#lastErrorSummary = msg;
        this.#syncFreshness();
        this.shell.showStatus(`${msg} — click Retry to reconnect.`, 'warn');
        return;
      }
      this.#authRequired = false;
      this.shell.setAuthRequired(false);
      const data = asRec(res.data);
      this.#mutationsEnabled = pickBool(data, this.#mutationsEnabled, 'mutationsEnabled', 'mutations_enabled');
      this.#enrolledKeys = pickNum(data, this.#enrolledKeys, 'enrolledKeys', 'enrolled_keys');
      const wm = pickStr(data, 'webauthnMode', 'webauthn_mode');
      if (wm) this.#webauthnMode = wm;
      const prof = pickStr(data, 'profile');
      if (prof) this.#profileName = prof;
      const repo = asRec(data['repo'] ?? data['workspace']);
      const wp = pickStr(repo, 'workspace_path', 'workspacePath');
      if (wp) this.#workspacePath = wp;
      const br = pickStr(repo, 'branch');
      if (br) this.#gitBranch = br;
      this.#dirtyFiles = pickNum(repo, this.#dirtyFiles, 'dirty_files', 'dirtyFiles');
      if (typeof repo['isolatedWorktree'] === 'boolean') this.#isolatedWorktree = repo['isolatedWorktree'];
      else if (typeof repo['isolated_worktree'] === 'boolean') this.#isolatedWorktree = repo['isolated_worktree'];
      const repoExts = repo['allowedExtensions'] ?? repo['allowed_extensions'];
      if (Array.isArray(repoExts)) {
        this.#allowedExtensions = repoExts.filter((e): e is string => typeof e === 'string');
      }
      this.#markSynced();
      this.#syncChrome();
      this.#syncTargetStatus(this.#sseConnected ? 'Live · SSE v2' : 'Connected · HTTP');
      this.#syncGuardrails();
    } catch (err) {
      const msg = errorMessage(err);
      this.#lastErrorSummary = msg;
      this.#syncTargetStatus('Offline');
      this.#syncFreshness();
      this.shell.showStatus(`Bridge health request failed: ${msg}`, 'error');
    }
  }

  async #refreshStudioState(): Promise<void> {
    if (!this.#client) return;
    try {
      const epoch = this.#scopeEpoch;
      const capture = this.#captureEpoch;
      const data = await this.#client.getStudioState();
      if (this.#disposed || epoch !== this.#scopeEpoch || capture !== this.#captureEpoch) return;
      const profName = pickStr(data, 'active_profile_name', 'activeProfileName', 'profile');
      if (profName) this.#profileName = profName;
      const repo = asRec(data['repo_identity'] ?? data['repoIdentity'] ?? data['workspace']);
      const wp =
        pickStr(data, 'workspaceRoot', 'workspace_root', 'workspace_path', 'workspacePath', 'workspace') ||
        pickStr(repo, 'workspace_path', 'workspacePath');
      if (wp) this.#workspacePath = wp;
      const br = pickStr(repo, 'branch');
      if (br) this.#gitBranch = br;
      this.#dirtyFiles = pickNum(repo, this.#dirtyFiles, 'dirty_files', 'dirtyFiles');
      const sensors = asRec(data['watch_sensors'] ?? data['watchSensors']);
      const activeId = pickStr(sensors, 'watchId');
      if (!this.#pendingDiscard && !this.#starting && !this.#stoppingWatch) {
        if (activeId && pickBool(sensors, false, 'watchLive', 'watch_live')) {
          if (activeId !== this.#watchId) {
            // Recover only the server-authorized handle. Never reopen a mic.
            this.#finishMic(true);
            this.#watchId = activeId;
            this.#watchProducer = false;
            this.#watchLive = true;
            this.#watchEvents = [];
            this.#watchSeq = 0;
            this.#watchClientSeq = 0;
            this.shell.renderWatchEvents([]);
            this.shell.setWatchAvailable(false);
          }
          this.#watchClientSeq = Math.max(this.#watchClientSeq, pickNum(sensors, 0, 'ackThrough'));
        } else if (this.#watchLive) {
          this.#finishMic(true);
          this.#watchLive = false;
          this.#watchId = '';
        }
      }
      const elapsedSecs = pickNum(sensors, -1, 'elapsedSecs', 'elapsed_secs');
      if (this.#watchLive && elapsedSecs >= 0) {
        this.#watchStartedAtMs = Date.now() - elapsedSecs * 1000;
      }

      const gr = asRec(data['guardrails']);
      if (Object.keys(gr).length > 0) {
        this.#autoTestInWorktree = pickBool(gr, this.#autoTestInWorktree, 'autoTestInWorktree', 'auto_test_in_worktree');
        this.#isolatedWorktree = pickBool(gr, this.#isolatedWorktree, 'isolatedWorktree', 'isolated_worktree');
        this.#requireDiffApproval = pickBool(gr, this.#requireDiffApproval, 'requireDiffApproval', 'require_diff_approval');
        this.#requireSignedHead = pickBool(gr, this.#requireSignedHead, 'requireSignedHead', 'require_signed_head');
        this.#mutationsEnabled = pickBool(gr, this.#mutationsEnabled, 'mutationsEnabled', 'mutations_enabled');
        const grExts = gr['allowedExtensions'] ?? gr['allowed_extensions'];
        if (Array.isArray(grExts)) {
          this.#allowedExtensions = grExts.filter((e): e is string => typeof e === 'string');
        }
      }
      if (typeof data['mutationsEnabled'] === 'boolean') {
        this.#mutationsEnabled = data['mutationsEnabled'];
      }
      const rawClis = data['detectedClis'] ?? data['detected_clis'];
      if (Array.isArray(rawClis)) {
        this.#detectedClis = rawClis.filter((c): c is string => typeof c === 'string');
        this.shell.updateDetectedClis(this.#detectedClis);
      }
      const surf = asRec(data['activeSurface'] ?? data['active_surface']);
      if (typeof surf['connected'] === 'boolean' && !this.#pendingDiscard &&
          (!this.#disconnectPending || surf['kind'] === 'none')) {
        if (surf['kind'] === 'none') {
          this.#disconnectPending = this.#surfaceOwner = false;
          this.#surfacePausedReason = '';
        }
        this.#surfaceConnected = surf['connected'] || surf['status'] === 'connecting' || surf['status'] === 'stalled';
        const k = pickStr(surf, 'kind');
        if (k === 'screen' || k === 'browser' || k === 'ssh_pty' || k === 'device') {
          this.#surfaceKind = k;
        }
        this.#surfaceLabel = pickStr(surf, 'label') || this.#surfaceKind;
        const surfStatus = pickStr(surf, 'status').toLowerCase();
        if (surfStatus === 'degraded' || surfStatus === 'error') {
          this.#surfacePausedReason = pickStr(surf, 'error', 'reason', 'warning') || surfStatus;
        } else if (surfStatus === 'connecting' || surfStatus === 'stalled') {
          this.#surfacePausedReason = surfStatus === 'connecting' ? 'waiting for first frame' : 'no recent frame';
          this.shell.setSurfaceFrameUrl(null);
        } else if (this.#surfaceConnected) {
          this.#surfacePausedReason = '';
        }
        const ft = asRec(surf['frameTelemetry'] ?? surf['frame_telemetry']);
        this.#surfaceDropped = pickNum(
          ft,
          this.#surfaceDropped,
          'framesDropped',
          'frames_dropped',
          'dropped_frames',
          'droppedFrames'
        );
        const fpsX10 = pickNum(ft, -1, 'fpsX10', 'fps_x10');
        if (fpsX10 >= 0) this.#surfaceFps = fpsX10 / 10;
        this.#surfaceSeq = pickNum(ft, this.#surfaceSeq, 'seq');
        this.#surfaceWidth = pickNum(ft, this.#surfaceWidth, 'width');
        this.#surfaceHeight = pickNum(ft, this.#surfaceHeight, 'height');
        this.#syncSurfaceUi();
        if (this.#surfaceConnected) this.#startSurfacePolling();
        else this.#stopSurfacePolling();
      }
      this.#markSynced();
      this.#syncChrome();
      this.#syncTargetStatus(this.#sseConnected ? 'Live · SSE v2' : 'Connected · HTTP');
      this.#syncGuardrails();
    } catch (err) {
      const msg = errorMessage(err);
      if (!msg.includes('HTTP 404')) {
        this.#lastErrorSummary = msg;
        this.#syncFreshness();
        this.shell.showStatus(`Failed to refresh Studio state: ${msg}`, 'warn');
      }
    }
  }

  async #refreshSessions(): Promise<void> {
    if (!this.#transport) return;
    try {
      const epoch = this.#scopeEpoch;
      const res = await this.#transport.requestJson('/api/sessions', undefined, {
        method: 'GET',
        token: this.#sessionToken,
      });
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      if (res.status === 401) {
        this.#clearScope();
        this.#syncTargetStatus('Auth Required');
        this.#syncFreshness();
        return;
      }
      if (!res.ok) {
        const msg = `Failed to load sessions (HTTP ${res.status})`;
        this.#lastErrorSummary = msg;
        this.#syncFreshness();
        this.shell.showStatus(msg, 'warn');
        return;
      }
      const data = asRec(res.data);
      const list = Array.isArray(data['sessions']) ? data['sessions'] : [];
      const nextMap = new Map<string, NormalizedSessionRecord>();
      for (const item of list) {
        const norm = normalizeSessionRecord(item);
        if (!norm) continue;
        // Preserve richer diagnosis & approval diff fields from previous explain/stage responses if list entry is compact
        const prev = this.#sessions.get(norm.canonicalId);
        const keepDiag =
          prev && norm.session.diagnosis?.headline === prev.session.diagnosis?.headline &&
          norm.session.diagnosis?.whatHappened === prev.session.diagnosis?.whatHappened &&
          !norm.session.diagnosis?.seatNotes.length && prev.session.diagnosis?.seatNotes.length
            ? prev.session.diagnosis
            : norm.session.diagnosis;
        const keepApproval =
          prev?.approval &&
          norm.approval?.patchSha256 === prev.approval.patchSha256 &&
          norm.approval.generation === prev.approval.generation &&
          !norm.approval.diffText && prev.approval.diffText &&
          norm.repair?.phase === 'AWAITING_DIFF_APPROVAL'
            ? prev.approval
            : norm.approval;
        nextMap.set(norm.canonicalId, {
          ...norm,
          session: { ...norm.session, ...(keepDiag !== undefined ? { diagnosis: keepDiag } : {}) },
          approval: keepApproval,
        });
      }
      this.#sessions = nextMap;
      if (this.#selectedId && !this.#sessions.has(this.#selectedId)) {
        this.#selectedId = null;
      }
      if (!this.#selectedId && this.#sessions.size > 0) {
        this.#selectedId = Array.from(this.#sessions.keys())[0] ?? null;
      }
      this.#markSynced();
      this.#renderSessionsView();
    } catch (err) {
      const msg = errorMessage(err);
      this.#lastErrorSummary = msg;
      this.#syncFreshness();
      this.shell.showStatus(`Session list request failed: ${msg}`, 'warn');
    }
  }

  async #refreshMetrics(): Promise<void> {
    if (!this.#client) return;
    try {
      const epoch = this.#scopeEpoch;
      const raw = await this.#client.getMetrics();
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.updateMetrics(normalizeMetrics(raw));
      this.#markSynced();
    } catch (err) {
      const msg = errorMessage(err);
      if (!msg.includes('HTTP 404')) {
        this.#lastErrorSummary = msg;
        this.#syncFreshness();
        this.shell.showStatus(`Failed to refresh bridge metrics: ${msg}`, 'warn');
      }
    }
  }

  #selectSession(canonicalId: string): void {
    this.#selectedId = canonicalId;
    this.#renderSessionsView();
  }

  #renderSessionsView(): void {
    const items = Array.from(this.#sessions.values()).map((s) => s.listItem);
    this.shell.renderSessions(items, this.#selectedId, {
      onSelectSession: (id) => this.#selectSession(id),
      onDeleteSession: (id) => void this.#handleDeleteSession(id),
    });
    const active = this.#selectedId ? this.#sessions.get(this.#selectedId) ?? null : null;
    this.shell.updateCouncil(active ? active.session : null, this.#mutationsEnabled);
    if (active?.approval && active.repair) {
      this.shell.updateApproval(active.approval, active.repair);
    } else if (active?.repair && active.repair.canRevert) {
      const syntheticVm: ApprovalViewModel = active.approval ?? {
        protocolVersion: PROTOCOL_VERSION,
        sessionId: active.canonicalId,
        canonicalId: active.canonicalId,
        requiredGate: 'revert',
        riskTier: 't2_high_impact',
        authTier: 'hardware_key_strict',
        patchSha256: active.repair.patchSha256 ?? '',
        headline: active.session.title,
        summary: active.repair.statusLine,
        workspacePath: this.#workspacePath,
        files: [],
        riskFlags: [],
        murderboardBlocked: false,
        diffTruncated: false,
        isolatedWorktree: true,
      };
      this.shell.updateApproval(syntheticVm, active.repair);
    } else {
      this.shell.clearApproval();
    }
  }

  async #handleExplain(input: ExplainFormInput): Promise<void> {
    if (!this.#client || !this.#sessionToken) {
      this.shell.showStatus('Unlock Studio first.', 'error');
      return;
    }
    const epoch = this.#scopeEpoch;
    this.shell.setExplainBusy(true);
    try {
      const payload = {
        ...(input.canonicalId ? { canonicalId: input.canonicalId } : {}),
        title: input.title,
        userPrompt: input.description,
        deliberation: input.deliberation,
        ...(input.includeWatch && this.#watchId && !this.#watchLive ? { watchId: this.#watchId } : {}),
        ...(input.targetUrl ? { route: input.targetUrl } : {}),
        ...(input.selector ? { selector: input.selector } : {}),
        ...(input.attachment
          ? {
              mediaRefId: input.attachment.mediaId,
              mediaId: input.attachment.mediaId,
              mediaIds: [input.attachment.mediaId],
              region: input.attachment.region,
            }
          : {}),
      };
      const capture = this.#captureEpoch;
      const res = await this.#trackJob(this.#client.explain(payload));
      if (capture !== this.#captureEpoch && (payload['watchId'] || payload['mediaId'])) return;
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      const data = asRec(res);
      const cid = pickStr(data, 'canonicalId', 'canonical_id');
      if (!cid) throw new Error('Explanation returned no canonical ID. Refresh the session list.');
      const diagnosis = normalizeExplainDiagnosis(data);
      if (!diagnosis) throw new Error('No diagnosis returned. Refresh the session.');
      const rec: NormalizedSessionRecord = {
        canonicalId: cid,
        session: {
          canonicalId: cid,
          title: diagnosis?.headline || input.title,
          category: 'Studio',
          currentValue: '',
          uiHint: input.description,
          startedAtMs: Date.now(),
          deliberation: input.deliberation,
          loading: false,
          currentRound: 1,
          totalRounds: 1,
          diagnosis,
          liveSeats: [],
          history: [],
          hasVisual: Boolean(input.attachment),
          hasWatch: Boolean(payload['watchId']),
        },
        approval: null,
        repair: null,
        listItem: {
          canonicalId: cid,
          headline: diagnosis?.headline || input.title,
          phase: 'IDLE',
          canRevert: false,
          murderboardBlocked: Boolean(diagnosis?.murderboardBlocked),
        },
      };
      this.#sessions.set(cid, rec);
      this.#selectedId = cid;
      if (input.attachment) {
        this.shell.setCapturedRegionAttachment(null);
      }
      this.#renderSessionsView();
      this.shell.showStatus(`Council diagnosed session ${cid}.`, 'success');
      void this.#refreshSessions();
    } catch (err) {
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus(errorMessage(err), 'error');
    } finally {
      if (!this.#disposed && epoch === this.#scopeEpoch) this.shell.setExplainBusy(false);
    }
  }

  async #handleTranscribeVoiceFile(file: File): Promise<void> {
    if (!this.#client) {
      this.shell.showStatus('Bridge is not connected yet.', 'error');
      return;
    }
    this.shell.setVoiceBusy(true);
    try {
      const epoch = this.#scopeEpoch;
      const capture = this.#captureEpoch;
      const buf = await file.arrayBuffer();
      if (this.#disposed || epoch !== this.#scopeEpoch || capture !== this.#captureEpoch) return;
      const uploaded = await this.#client.uploadMedia(new Uint8Array(buf), 'audio/wav', file.name);
      const mediaId = uploaded.mediaRefId || pickStr(asRec(uploaded), 'mediaId', 'media_id');
      if (!mediaId) {
        throw new Error('Bridge upload did not return a media reference ID.');
      }
      if (this.#disposed || epoch !== this.#scopeEpoch || capture !== this.#captureEpoch) return;
      const stt = await this.#client.transcribeVoice(mediaId);
      if (capture !== this.#captureEpoch) return;
      const text = pickStr(stt, 'text', 'transcript');
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      const warning = pickStr(stt, 'warning');
      if (text) {
        this.shell.appendTranscriptToExplain(text);
        this.shell.showStatus(
          warning ? `Transcribed on-device (warning: ${warning}).` : 'On-device transcript added to Explain.',
          warning ? 'warn' : 'success'
        );
      } else {
        this.shell.showStatus(warning || 'On-device transcription returned empty text.', 'warn');
      }
    } catch (err) {
      this.shell.showStatus(
        `Voice transcription failed: ${errorMessage(err)}`,
        'error'
      );
    } finally {
      this.shell.setVoiceBusy(false);
    }
  }

  async #handleQuestionAnswer(answer: string): Promise<void> {
    if (!this.#selectedId) return;
    await this.#handleExplain({
      canonicalId: this.#selectedId,
      title: `Follow-up for ${this.#selectedId}`,
      description: answer,
      deliberation: 'collaborate',
    });
  }

  async #runMutation(action: () => Promise<void>): Promise<void> {
    if (!this.#sessionToken) return;
    const epoch = this.#scopeEpoch;
    if (this.#mutationPending) {
      this.shell.showStatus('Wait for the pending action to finish.', 'info');
      return;
    }
    this.#mutationPending = true;
    try {
      await action();
    } finally {
      if (epoch === this.#scopeEpoch) this.#mutationPending = false;
    }
  }

  async #handleStageRepair(input: StageRepairFormInput): Promise<void> {
    if (!this.#client) return;
    const epoch = this.#scopeEpoch;
    if (this.#sessions.get(input.canonicalId)?.listItem.murderboardBlocked) {
      this.shell.showStatus('Resolve blocking objections before staging a repair.', 'warn');
      return;
    }
    if (!input.filePath && this.#config?.mode !== 'live') {
      this.shell.setWorkspace('threads_diff');
      this.shell.showStatus('Simulation requires a relative file path and full replacement contents.', 'info');
      return;
    }
    try {
      const body = {
        canonicalId: input.canonicalId,
        ...(input.headline ? { headline: input.headline } : {}),
        ...(input.filePath
          ? { edits: { [input.filePath]: input.fileContent ?? '' } }
          : {}),
      };
      const raw = await this.#trackJob(this.#client.stageRepair(body));
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      const data = asRec(raw);
      const normalized = normalizeSessionRecord({
        session_id: input.canonicalId,
        repair: { state: 'awaiting_approval', generation: data['generation'], approval_vm: data['approval'] ?? data },
      });
      if (!normalized?.approval?.patchSha256) throw new Error('No reviewable patch. Refresh the session.');
      const previous = this.#sessions.get(input.canonicalId);
      this.#sessions.set(input.canonicalId, {
        ...normalized,
        session: previous?.session ?? normalized.session,
      });
      this.#selectedId = input.canonicalId;
      this.shell.setWorkspace('threads_diff');
      this.#renderSessionsView();
      this.shell.showStatus(`Staged repair diff for ${input.canonicalId}.`, 'success');
      void this.#refreshSessions();
    } catch (err) {
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleApproveDiff(patchSha256: string, warningAck: boolean, typedPhrase: string, generation?: number): Promise<void> {
    if (!this.#client || !this.#selectedId) return;
    const epoch = this.#scopeEpoch;
    try {
      const approved = this.#sessions.get(this.#selectedId)?.approval;
      if (!approved || approved.patchSha256 !== patchSha256 || approved.generation !== generation) {
        throw new Error('This patch changed. Refresh the session and review it again.');
      }
      await this.#trackJob(this.#client.approveDiff({
        canonicalId: this.#selectedId, patchSha256, warningAck, typedPhrase,
        ...(generation !== undefined ? { generation } : {}),
      }));
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus(`Approved & applied patch ${patchSha256.slice(0, 12)}…`, 'success');
      await this.#refreshSessions();
    } catch (err) {
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleRejectDiff(): Promise<void> {
    if (!this.#client || !this.#selectedId) return;
    try {
      await this.#client.rejectDiff({
        canonicalId: this.#selectedId,
        reason: 'Rejected in Wingwalk Studio',
      });
      this.shell.showStatus(`Rejected staged patch for ${this.#selectedId}.`, 'warn');
      await this.#refreshSessions();
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleRevertDiff(): Promise<void> {
    if (!this.#client || !this.#selectedId) return;
    try {
      await this.#client.revert({ canonicalId: this.#selectedId });
      this.shell.showStatus(`Reverted patch for ${this.#selectedId} cleanly.`, 'success');
      await this.#refreshSessions();
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleDeploy(): Promise<void> {
    if (!this.#client || !this.#selectedId) return;
    const epoch = this.#scopeEpoch;
    const canonicalId = this.#selectedId;
    try {
      await this.#trackJob(this.#client.deploy(
        { canonicalId },
        { workspace: this.#workspacePath, storage: window.sessionStorage }
      ));
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus(`Offline check completed for ${canonicalId}. No target was published.`, 'success');
    } catch (err) {
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleDeleteSession(canonicalId: string): Promise<void> {
    if (!this.#client) return;
    try {
      await this.#client.deleteSession(canonicalId);
      this.#sessions.delete(canonicalId);
      if (this.#selectedId === canonicalId) {
        this.#selectedId = Array.from(this.#sessions.keys())[0] ?? null;
      }
      this.#renderSessionsView();
      this.shell.showStatus(`Deleted session ${canonicalId}.`, 'info');
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  #finishMic(discard: boolean): File | null {
    const file = this.#mic?.close(discard) ?? null;
    this.#mic = null;
    this.#micLive = false;
    this.#micMuted = false;
    this.#micEnabledForSession = false;
    return file;
  }

  #discardLocalCapture(): void {
    this.#captureEpoch++;
    this.#finishMic(true);
    this.#watchLive = false;
    this.#watchId = '';
    this.#watchDelivery = Promise.resolve();
    this.#watchClientSeq = 0;
    this.#stoppingWatch = this.#surfaceOwner = this.#disconnectPending = false;
    this.#watchEvents = [];
    this.#watchSeq = 0;
    this.shell.renderWatchEvents([]);
    this.shell.setWatchAvailable(false);
    this.#stopSurfacePolling();
    this.#surfaceConnected = false;
    this.#surfacePausedReason = '';
    this.shell.setCapturedRegionAttachment(null);
    this.shell.setSurfaceFrameUrl(null);
    this.#syncSurfaceUi();
    this.#syncChrome();
  }

  async #renewWatch(): Promise<void> {
    const id = this.#watchId;
    if (!this.#transport || !this.#sessionToken || !id) return;
    this.#watchHeartbeatAt = Date.now() + 4_000;
    // An open tab can recover and stop another tab's Watch under the same
    // session. Merely viewing its state must not keep the producer alive.
    if (!this.#watchProducer) return this.#refreshStudioState();
    try {
      const res = await this.#transport.requestJson('/api/watch/heartbeat', { watchId: id }, {
        token: this.#sessionToken, timeoutMs: 3_000,
      });
      if (!res.ok || asRec(res.data)['watchLive'] !== true) throw new Error('Watch unavailable.');
    } catch {
      if (this.#disposed || this.#watchId !== id || this.#stoppingWatch || !this.#watchLive) return;
      this.#finishMic(true);
      this.#watchLive = false;
      this.#watchId = '';
      this.#syncChrome();
      this.shell.showStatus('Watch lost contact. Local recording stopped. Refresh to check the bridge.', 'warn');
    }
  }

  async #handleStartWatch(enableMic: boolean): Promise<void> {
    if (!this.#client || this.#starting || this.#watchLive || this.#stoppingWatch) return;
    if (this.#pendingDiscard) {
      await this.#confirmDiscard();
      if (this.#pendingDiscard) return;
    }
    this.#starting = true;
    const epoch = this.#captureEpoch;
    try {
      const res = await this.#client.startWatch({ enableMic });
      const id = pickStr(res, 'watchId');
      if (!id || res['watchLive'] !== true) throw new Error('Watch did not start.');
      if (this.#disposed || epoch !== this.#captureEpoch) {
        await this.#client.stopWatch(id);
        return;
      }
      this.#watchId = id;
      this.#watchLive = true;
      this.#watchClientSeq = 0;
      this.#watchProducer = true;
      this.#watchHeartbeatAt = Date.now() + 4_000;
      this.shell.setWatchAvailable(false);
      this.#micMuted = false;
      this.#watchStartedAtMs = Date.now();
      this.#watchEvents = [];
      this.#watchSeq = 0;
      this.shell.renderWatchEvents(this.#watchEvents);
      this.#syncChrome();
      if (enableMic) {
        const mic = await WatchMicrophone.open(() => void this.#handleStopWatch());
        if (this.#disposed || this.#stoppingWatch || !this.#watchLive || epoch !== this.#captureEpoch || this.#watchId !== id) {
          mic.close(true);
          return;
        }
        this.#mic = mic;
        this.#micEnabledForSession = true;
        this.#micLive = true;
        this.#syncChrome();
      }
      this.shell.showStatus(
        this.#micLive ? 'Recording microphone for up to two minutes. Stop to transcribe on device.' : 'Watch is live with microphone off.',
        'success'
      );
    } catch (err) {
      const reason = errorMessage(err);
      this.shell.showStatus(this.#watchLive ? `Watch continues without microphone. ${reason}` : reason, 'error');
    } finally {
      this.#starting = false;
      if (!this.#watchLive && !this.#disposed && epoch === this.#captureEpoch) void this.#refreshStudioState();
    }
  }

  #handleRecordWatchEvent(eventType: string, note: string): Promise<void> {
    if (!this.#watchId || !this.#watchLive || this.#stoppingWatch) return Promise.resolve();
    const watchId = this.#watchId;
    const tMs = Math.max(0, Date.now() - this.#watchStartedAtMs);
    this.#watchDelivery = this.#watchDelivery.then(() => this.#deliverWatchEvent(watchId, eventType, note, tMs));
    return this.#watchDelivery;
  }

  async #deliverWatchEvent(watchId: string, eventType: string, note: string, tMs: number): Promise<void> {
    if (!this.#client || watchId !== this.#watchId || !this.#watchLive || this.#disposed) return;
    try {
      const body: Record<string, unknown> =
        eventType === 'app_log'
          ? { type: 'app_log', tMs, level: 'warn', source: 'studio-manual', message: note }
          : eventType === 'frame_spike'
            ? { type: 'frame_spike', tMs, dtMs: 120, fps: 8.3, severity: 'freeze', note }
            : eventType === 'scroll'
              ? { type: 'scroll', tMs, dx: 0, dy: 240, x: 0, y: 0, note }
              : eventType === 'route_change'
                ? { type: 'route_change', tMs, from: '/', to: note }
                : {
                    type: 'pointer_click',
                    tMs,
                    x: 0,
                    y: 0,
                    button: 'left',
                    modifiers: [],
                    targetText: note,
                    doubleClick: false,
                  };
      const clientSeq = this.#watchClientSeq + 1;
      const payload = { ...body, watchId, clientSeq };
      const res = await this.#client.recordWatchEvent(payload).catch(err => {
        if (watchId !== this.#watchId || !this.#client || this.#disposed) throw err;
        return this.#client.recordWatchEvent(payload);
      });
      if (watchId !== this.#watchId || !this.#watchLive || this.#disposed) return;
      if (pickNum(res, 0, 'ackThrough') < clientSeq) throw new Error('Watch event was not confirmed.');
      this.#watchClientSeq = clientSeq;
      this.#watchProducer = true;
      this.#watchSeq = pickNum(res, this.#watchSeq + 1, 'seq');
      this.#watchEvents = [
        ...this.#watchEvents,
        {
          seq: this.#watchSeq,
          kind: eventType,
          summary: note,
          anomaly: pickBool(res, false, 'anomaly'),
          timestampMs: Date.now(),
        },
      ];
      this.shell.renderWatchEvents(this.#watchEvents);
      this.shell.showStatus(`Recorded ${eventType} event #${this.#watchSeq}.`, 'info');
    } catch (err) {
      if (watchId !== this.#watchId || this.#disposed) return;
      this.shell.showStatus(errorMessage(err), 'error');
      await this.#refreshStudioState();
    }
  }

  async #handleStopWatch(): Promise<void> {
    if (!this.#client || !this.#watchLive || !this.#watchId || this.#stoppingWatch) return;
    const watchId = this.#watchId;
    this.#stoppingWatch = true;
    const recording = this.#finishMic(false);
    this.#syncChrome();
    try {
      await this.#watchDelivery;
      if (this.#watchId !== watchId || this.#disposed) return;
      const res = await this.#client.stopWatch(watchId).catch(err => {
        if (watchId !== this.#watchId || !this.#client || this.#disposed) throw err;
        return this.#client.stopWatch(watchId);
      });
      if (this.#watchId !== watchId || this.#disposed) return;
      this.#watchLive = false;
      this.#syncChrome();
      this.shell.setWatchAvailable(true);
      const anomalies = Array.isArray(res['anomalies']) ? res['anomalies'] : [];
      if (anomalies.length > 0) {
        for (const a of anomalies) {
          const ar = asRec(a);
          this.#watchSeq += 1;
          this.#watchEvents = [
            ...this.#watchEvents,
            {
              seq: this.#watchSeq,
              kind: pickStr(ar, 'kind') || 'Anomaly',
              summary: pickStr(ar, 'summary', 'description') || 'Detected causal anomaly',
              anomaly: true,
              timestampMs: Date.now(),
            },
          ];
        }
        this.shell.renderWatchEvents(this.#watchEvents);
      }
      this.shell.showStatus('Watch stopped. Select the attachment in Explain to include this session.', 'info');
      if (recording) await this.#handleTranscribeVoiceFile(recording);
    } catch (err) {
      if (watchId === this.#watchId && !this.#disposed) {
        this.shell.showStatus(`Watch stop unconfirmed. Retry Stop. ${errorMessage(err)}`, 'error');
      }
    } finally {
      if (watchId === this.#watchId) this.#stoppingWatch = false;
    }
  }

  async #handlePanicDiscard(): Promise<void> {
    const id = this.#pendingDiscard || this.#watchId;
    this.shell.clearPrivateInputs();
    if (!id) return this.#handleDisconnectSurface();
    this.#pendingDiscard = id;
    this.#discardLocalCapture();
    await this.#confirmDiscard();
  }

  async #confirmDiscard(): Promise<void> {
    const watchId = this.#pendingDiscard;
    if (!watchId || !this.#transport || !this.#sessionToken) return;
    this.#discardRetryAt = Date.now() + 4_000;
    try {
      const res = await this.#transport.requestJson('/api/watch/panic-discard', { watchId }, {
        token: this.#sessionToken, timeoutMs: 3_000,
      });
      if (this.#disposed || this.#pendingDiscard !== watchId) return;
      if (res.status === 401) return this.#clearScope();
      if (!res.ok || asRec(res.data)['discarded'] !== true) throw new Error();
      this.#pendingDiscard = '';
      this.shell.showStatus('Watch stopped and current capture discarded.', 'warn');
      await this.#refreshSessions();
    } catch {
      if (!this.#disposed && this.#pendingDiscard === watchId) {
        this.shell.showStatus('Local collection stopped. Retrying discard until the bridge confirms.', 'warn');
      }
    }
  }

  async #handleSwitchProfile(workspacePath: string, name?: string): Promise<void> {
    if (!this.#client) return;
    try {
      await this.#client.switchStudioProfile({
        workspacePath,
        ...(name ? { name } : {}),
      });
      // Discard all old UI, form and worker state, including late completions.
      this.#clearScope();
      this.dispose();
      this.shell.showStatus('Workspace changed. Reconnect to unlock it.', 'info');
      this.#doc.defaultView?.location.reload();
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleConnectSurface(input: StudioSurfaceConnectInput): Promise<void> {
    if (!this.#client) return;
    try {
      if (this.#pendingDiscard) return;
      const req = buildSurfaceConnectRequest(input);
      this.#disconnectPending = false;
      this.#stopSurfacePolling();
      const capture = ++this.#captureEpoch;
      this.shell.setSurfaceFrameUrl(null);
      this.shell.setCapturedRegionAttachment(null);
      this.#lastFrameTsMs = 0;
      const res = await this.#client.connectSurface(req);
      const statusStr = pickStr(res, 'status').toLowerCase();
      if (this.#disposed || capture !== this.#captureEpoch) return;
      this.#surfaceConnected = statusStr === 'connecting' || statusStr === 'live' || res['connected'] === true;
      this.#surfaceOwner = this.#surfaceConnected;
      this.#surfaceKind = input.kind;
      this.#surfaceLabel = pickStr(res, 'label') || input.target || input.kind;
      this.#surfaceConsecutiveErrors = 0;
      this.#surfacePausedReason =
        !this.#surfaceConnected
          ? pickStr(res, 'error', 'reason', 'warning') || statusStr
          : '';
      const ft = asRec(res['frameTelemetry'] ?? res['frame_telemetry']);
      this.#surfaceSeq = pickNum(ft, 0, 'seq');
      this.#surfaceWidth = pickNum(ft, 0, 'width');
      this.#surfaceHeight = pickNum(ft, 0, 'height');
      this.#surfaceDropped = pickNum(ft, 0, 'framesDropped', 'frames_dropped', 'dropped_frames');
      const fpsX10 = pickNum(ft, 0, 'fpsX10', 'fps_x10');
      this.#surfaceFps = fpsX10 / 10;
      this.#syncSurfaceUi();
      if (this.#surfaceConnected && !this.#surfacePausedReason) {
        this.#surfacePausedReason = 'waiting for first frame';
        this.#syncSurfaceUi();
        this.#startSurfacePolling();
        this.shell.showStatus(`Waiting for ${input.kind} frames (${this.#surfaceLabel}).`, 'info');
      } else {
        this.#stopSurfacePolling();
        this.shell.showStatus(
          `Surface ${input.kind} (${this.#surfaceLabel}): ${this.#surfacePausedReason || 'not live'}.`,
          'warn'
        );
      }
    } catch (err) {
      // A rejected replacement can leave the previous helper running.
      if (!this.#disposed && this.#sessionToken) await this.#refreshStudioState();
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  async #handleDisconnectSurface(): Promise<void> {
    const capture = ++this.#captureEpoch;
    this.#disconnectPending = true;
    this.#stopSurfacePolling();
    this.shell.setCapturedRegionAttachment(null);
    this.shell.setSurfaceFrameUrl(null);
    this.#surfacePausedReason = 'waiting for disconnect acknowledgement';
    this.#syncSurfaceUi();
    try {
      const result = await this.#client?.disconnectSurface();
      if (capture !== this.#captureEpoch || this.#disposed) return;
      if (!result || result['connected'] !== false) throw new Error('No disconnect acknowledgement.');
      this.#surfaceConnected = this.#surfaceOwner = this.#disconnectPending = false;
      this.#surfacePausedReason = '';
      this.#surfaceConsecutiveErrors = 0;
      this.#surfaceWidth = this.#surfaceHeight = this.#surfaceSeq = this.#surfaceFps = 0;
      this.#syncSurfaceUi();
      this.shell.showStatus('Disconnected target surface.', 'info');
    } catch (err) {
      if (capture !== this.#captureEpoch || this.#disposed || !this.#disconnectPending) return;
      this.#surfacePausedReason = 'disconnect unconfirmed, retry Disconnect';
      this.#syncSurfaceUi();
      this.shell.showStatus(this.#surfacePausedReason + '. ' + errorMessage(err), 'warn');
    }
  }

  async #handleCaptureRegion(region: {
    readonly x: number;
    readonly y: number;
    readonly w: number;
    readonly h: number;
  }): Promise<void> {
    if (!this.#client) {
      this.shell.showStatus(
        'Connect to a live surface before capturing a region.',
        'info'
      );
      return;
    }
    try {
      const epoch = this.#scopeEpoch;
      const capture = this.#captureEpoch;
      const res = await this.#client.captureRegion(region);
      if (capture !== this.#captureEpoch) return;
      if (this.#disposed || epoch !== this.#scopeEpoch) return;
      this.shell.setCapturedRegionAttachment({
        mediaId: res.mediaId,
        width: res.width,
        height: res.height,
        sha256: res.sha256,
        region: res.region,
      });
      this.shell.showStatus(
        `Captured region ${res.mediaId} (${res.width}x${res.height}) attached to Explain.`,
        'success'
      );
    } catch (err) {
      this.shell.showStatus(errorMessage(err), 'error');
    }
  }

  #startSurfacePolling(): void {
    if (this.#disposed || this.#framePollTimer || this.#disconnectPending || !this.#surfaceOwner) return;
    void this.#pollSurfaceFrameOnce();
    this.#framePollTimer = setInterval(() => {
      void this.#pollSurfaceFrameOnce();
    }, 250);
  }

  #stopSurfacePolling(): void {
    if (this.#framePollTimer) {
      clearInterval(this.#framePollTimer);
      this.#framePollTimer = null;
    }
    this.#frameFetchInFlight = false;
  }

  async #pollSurfaceFrameOnce(): Promise<void> {
    if (this.#disposed || !this.#client || !this.#surfaceConnected || this.#disconnectPending || this.#frameFetchInFlight) return;
    this.#frameFetchInFlight = true;
    try {
      const capture = this.#captureEpoch;
      const frame = await this.#client.fetchSurfaceFrame();
      if (capture !== this.#captureEpoch) return;
      if (this.#disposed || !this.#surfaceConnected) return;
      if (frame.status === 200) {
        if (!this.#lastFrameTsMs) this.shell.showStatus('Receiving live frames.', 'success');
        this.#surfaceConsecutiveErrors = 0;
        this.#surfacePausedReason = '';
        const now = Date.now();
        if (this.#lastFrameTsMs > 0 && frame.seq > this.#surfaceSeq) {
          const dt = Math.max(1, now - this.#lastFrameTsMs);
          this.#surfaceFps = 1000 / dt;
        }
        this.#lastFrameTsMs = now;
        this.#surfaceSeq = frame.seq;
        this.#surfaceWidth = frame.width;
        this.#surfaceHeight = frame.height;
        if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
          const url = URL.createObjectURL(frame.blob);
          this.shell.setSurfaceFrameUrl(url);
        }
        this.#syncSurfaceUi();
      } else {
        this.#surfaceConsecutiveErrors = 0;
        if (this.#lastFrameTsMs > 0 && Date.now() - this.#lastFrameTsMs > 2000) {
          this.shell.setSurfaceFrameUrl(null);
          this.#surfacePausedReason = 'no recent frame';
          this.#surfaceFps = 0;
          this.#syncSurfaceUi();
        }
      }
    } catch (err) {
      const msg = errorMessage(err);
      if (msg.includes('HTTP 401')) {
        this.#stopSurfacePolling();
        this.#clearScope();
        this.#surfacePausedReason = 'auth required';
        this.#surfaceFps = 0;
        this.shell.setAuthRequired(true);
        this.#syncTargetStatus('Auth Required');
        this.#syncSurfaceUi();
        this.#syncFreshness();
        return;
      }
      this.#surfaceConsecutiveErrors += 1;
      if (this.#surfaceConsecutiveErrors >= 3) {
        this.#stopSurfacePolling();
        this.shell.setSurfaceFrameUrl(null);
        this.#surfacePausedReason = 'stream paused — click Reconnect';
        this.#surfaceFps = 0;
        this.#syncSurfaceUi();
        this.shell.showStatus(`Live surface frame poll paused: ${msg}`, 'warn');
      }
    } finally {
      this.#frameFetchInFlight = false;
    }
  }

  #syncSurfaceUi(): void {
    this.shell.updateSurfaceState({
      connected: this.#surfaceConnected,
      kind: this.#surfaceKind,
      label: this.#surfaceLabel,
      width: this.#surfaceWidth,
      height: this.#surfaceHeight,
      seq: this.#surfaceSeq,
      fps: this.#surfaceFps,
      dropped: this.#surfaceDropped,
      ...(this.#surfacePausedReason ? { pausedReason: this.#surfacePausedReason } : {}),
    });
  }

  #syncChrome(): void {
    const mode = this.#watchLive
      ? this.#micLive
        ? 'watch_speak'
        : 'watch'
      : this.#micLive
        ? 'speak'
        : 'idle';
    const sim = (this.#config?.mode ?? 'sim').toLowerCase() === 'sim';
    this.shell.updateChrome({
      mode,
      executionMode: this.#mutationsEnabled ? 'worktree' : 'read_only',
      targetLabel: this.#profileName,
      workspaceLabel: this.#workspacePath,
      micAvailable: this.#micEnabledForSession,
      micLive: this.#micLive && !this.#micMuted,
      watchLive: this.#watchLive,
      simulated: sim,
      elapsedMs: this.#watchLive ? Math.max(0, Date.now() - this.#watchStartedAtMs) : 0,
    });
  }

  #syncTargetStatus(connectionLabel: string): void {
    this.#connectionLabel = connectionLabel;
    const sim = (this.#config?.mode ?? 'sim').toLowerCase() === 'sim';
    const status: StudioTargetStatus = {
      profileName: this.#profileName,
      workspacePath: this.#workspacePath,
      branch: this.#gitBranch,
      dirtyFiles: this.#dirtyFiles,
      modeLabel: sim ? 'SIM · WORKTREE' : 'LIVE · WORKTREE',
      mutationsEnabled: this.#mutationsEnabled,
      connectionLabel: this.#connectionLabel,
      protocolVersion: this.#config?.protocolVersion ?? PROTOCOL_VERSION,
      watchLive: this.#watchLive,
      micLive: this.#micLive && !this.#micMuted,
      sseConnected: this.#sseConnected,
    };
    this.shell.updateTargetStatus(status);
  }

  #syncGuardrails(): void {
    const view: StudioGuardrailsView = {
      workspacePath: this.#workspacePath,
      profileName: this.#profileName,
      autoTestInWorktree: this.#autoTestInWorktree,
      isolatedWorktree: this.#isolatedWorktree,
      requireDiffApproval: this.#requireDiffApproval,
      requireSignedHead: this.#requireSignedHead,
      webauthnMode: this.#webauthnMode,
      allowMutations: this.#mutationsEnabled,
      ...(this.#allowedExtensions.length > 0 ? { allowedExtensions: this.#allowedExtensions } : {}),
      enrolledKeys: this.#enrolledKeys,
      protocolVersion: this.#config?.protocolVersion ?? PROTOCOL_VERSION,
    };
    this.shell.updateGuardrails(view);
  }
}

export function buildSurfaceConnectRequest(input: StudioSurfaceConnectInput): SurfaceConnectRequest {
  const t = input.target.trim();
  if (input.kind === 'browser') {
    return { kind: 'browser', ...(t ? { url: t, label: t } : {}) };
  }
  if (input.kind === 'device') {
    if (!t) throw new Error('Enter the configured device stream URL.');
    return { kind: 'device', url: t, nativeCapture: true };
  }
  if (input.kind === 'ssh_pty') {
    let user = '';
    let hostPort = t;
    const atIdx = t.indexOf('@');
    if (atIdx > 0) {
      user = t.slice(0, atIdx);
      hostPort = t.slice(atIdx + 1);
    }
    const bracketed = /^\[([^\]]+)\](?::(\d+))?$/.exec(hostPort);
    const simple = /^([^:]+)(?::(\d+))?$/.exec(hostPort);
    const match = bracketed ?? simple;
    const host = match?.[1] ?? hostPort;
    const port = match?.[2] ? Number(match[2]) : undefined;
    if (!host || /[\s@\[\]]/.test(host) || (!match && hostPort.split(':').length < 3) ||
        (port !== undefined && (!Number.isInteger(port) || port < 1 || port > 65535))) {
      throw new Error('Enter a configured SSH target as user@host:port.');
    }
    return {
      kind: 'ssh_pty',
      nativeCapture: true,
      host,
      ...(user ? { user } : {}),
      ...(port ? { port } : {}),
      ...(t ? { label: t } : {}),
    };
  }
  return { kind: 'screen', nativeCapture: true, ...(t ? { label: t } : {}) };
}

export function mountStudioApp(opts: MountStudioOptions): StudioAppController {
  const controller = new StudioAppController(opts);
  void controller.start();
  return controller;
}
