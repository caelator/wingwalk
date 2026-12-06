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
import { PROTOCOL_HEADER, PROTOCOL_VERSION, validateLoopbackOrigin } from '@wingwalk/protocol';
import {
  LoopbackHttpTransport,
  WingwalkBridgeClient,
  randomHex,
  type FetchLike,
  type SseSubscription,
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
  const authUrl = pickStr(r, 'authUrl', 'auth_url');
  const bridgeToken = pickStr(r, 'bridgeToken', 'bridge_token', 'devToken', 'dev_token', 'token');
  const webauthnMode = pickStr(r, 'webauthnMode', 'webauthn_mode');
  const allowMutationsRaw = r['allowMutations'] ?? r['allow_mutations'];
  return {
    bridgeUrl,
    ...(authUrl ? { authUrl } : {}),
    ...(bridgeToken ? { bridgeToken } : {}),
    mode: pickStr(r, 'mode') || 'sim',
    workspace: pickStr(r, 'workspace', 'workspacePath', 'workspace_path') || '.',
    protocolVersion: pickNum(r, PROTOCOL_VERSION, 'protocolVersion', 'protocol_version'),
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
      diagRec['murderboard_objections'] ??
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
  const diagnosed = asRec(explainObj['Diagnosed'] ?? explainObj['diagnosed'] ?? explainObj['diagnosis'] ?? explainObj);
  const diagnosis = normalizeExplainDiagnosis(
    Object.keys(diagnosed).length > 0 ? diagnosed : explainObj
  );
  const isExplaining =
    explainVal === 'Explaining' ||
    Boolean(explainObj['Explaining']) ||
    pickBool(explainObj, false, 'loading');

  const repairRaw = r['repair'];
  let phase: RepairPhase = 'IDLE';
  let statusLine = 'Idle';
  let approval: ApprovalViewModel | null = null;
  let patchDiff: string | null = null;
  let patchSha256: string | null = null;
  let canRevert = false;
  let reverted = false;
  let filesModified: string[] = [];
  let securityWarnings: string[] = [];

  if (typeof repairRaw === 'string') {
    if (repairRaw === 'Idle') {
      phase = 'IDLE';
      statusLine = 'Idle';
    }
  } else if (repairRaw && typeof repairRaw === 'object') {
    const rr = asRec(repairRaw);
    if (rr['AwaitingApproval']) {
      const aw = asRec(rr['AwaitingApproval']);
      phase = 'AWAITING_DIFF_APPROVAL';
      approval = normalizeApprovalViewModel(aw['approval_vm'] ?? aw['approval']);
      const staged = asRec(aw['staged']);
      patchSha256 =
        approval?.patchSha256 || pickStr(staged, 'patch_sha256', 'patchSha256') || null;
      patchDiff = approval?.diffText ?? (typeof staged['diff_text'] === 'string' ? staged['diff_text'] : null);
      statusLine = approval?.headline || 'Awaiting diff approval';
      filesModified = approval ? approval.files.map((f) => f.path) : [];
    } else if (rr['Applied']) {
      const ap = asRec(rr['Applied']);
      const bm = asRec(ap['backup_manifest']);
      phase = 'COMPLETED';
      canRevert = true;
      patchSha256 = pickStr(bm, 'patch_sha256', 'patchSha256') || null;
      statusLine = `Applied (backup ${pickStr(bm, 'backup_id', 'backupId') || 'ready'})`;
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
    currentRound: 1,
    totalRounds: 1,
    diagnosis,
    liveSeats: [],
    history: [],
    hasVisual: false,
    hasWatch: false,
  };

  const repair: RepairProgress | null =
    phase !== 'IDLE' || canRevert || reverted || Boolean(approval)
      ? {
          phase,
          statusLine,
          modelsUsed: diagnosis?.modelsUsed ?? [],
          startedAtMs: Date.now(),
          filesModified,
          relaunchScheduled: false,
          patchDiff,
          patchSha256,
          verified: Boolean(approval?.worktreeVerifyPassed),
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
  private readonly doc: Document;
  private readonly origin: string;
  private readonly fetchImpl: FetchLike;
  private readonly openWindow: (url: string) => void;

  private config: StudioConfig | null = null;
  private transport: LoopbackHttpTransport | null = null;
  private client: WingwalkBridgeClient | null = null;
  private sse: SseSubscription | null = null;
  private sessionToken = '';

  private sessions = new Map<string, NormalizedSessionRecord>();
  private selectedId: string | null = null;
  private watchEvents: StudioWatchItem[] = [];
  private watchLive = false;
  private micLive = false;
  private micMuted = false;
  private watchStartedAtMs = 0;
  private watchSeq = 0;
  private sseConnected = false;
  private mutationsEnabled = false;
  private webauthnMode = 'strict';
  private enrolledKeys = 0;
  private profileName = 'Wingwalk';
  private workspacePath = '.';
  private gitBranch = 'main';
  private dirtyFiles = 0;
  private detectedClis: string[] = [];
  private surfaceConnected = false;
  private surfaceKind: StudioSurfaceKind = 'screen';
  private surfaceLabel = '';
  private surfaceWidth = 0;
  private surfaceHeight = 0;
  private surfaceSeq = 0;
  private surfaceFps = 0;
  private surfaceDropped = 0;
  private lastFrameTsMs = 0;
  private framePollTimer: ReturnType<typeof setInterval> | null = null;
  private frameFetchInFlight = false;
  private watchTimer: ReturnType<typeof setInterval> | null = null;
  private disposed = false;

  constructor(opts: MountStudioOptions) {
    this.doc = opts.doc;
    this.origin = opts.origin;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.openWindow =
      opts.openWindow ??
      ((url: string) => {
        if (typeof window !== 'undefined' && typeof window.open === 'function') {
          window.open(url, '_blank', 'noopener,noreferrer');
        }
      });

    this.shell = new WingwalkStudioShell(opts.doc, {
      onWorkspaceChange: (tab) => {
        if (tab === 'threads_diff') {
          void this.refreshSessions();
        } else if (tab === 'project_guardrails') {
          void this.refreshMetrics();
        }
      },
      onStartWatch: () => void this.handleStartWatch(),
      onRecordWatchEvent: (kind, note) => void this.handleRecordWatchEvent(kind, note),
      onStopAndReview: () => void this.handleStopWatch(),
      onPanicDiscard: () => void this.handlePanicDiscard(),
      onToggleMuteMic: () => {
        this.micMuted = !this.micMuted;
        this.micLive = !this.micMuted;
        this.syncChrome();
      },
      onSubmitExplain: (input) => void this.handleExplain(input),
      onSubmitQuestionAnswer: (answer) => void this.handleQuestionAnswer(answer),
      onSelectSession: (id) => this.selectSession(id),
      onDeleteSession: (id) => void this.handleDeleteSession(id),
      onRefreshSessions: () => void this.refreshSessions(),
      onStageRepair: (overrideMurderboard) => {
        if (!this.selectedId) return;
        void this.handleStageRepair({ canonicalId: this.selectedId, overrideMurderboard });
      },
      onStageRepairForm: (input) => void this.handleStageRepair(input),
      onApproveDiff: (patchSha256) => void this.handleApproveDiff(patchSha256),
      onRejectDiff: () => void this.handleRejectDiff(),
      onRevertDiff: () => void this.handleRevertDiff(),
      onDeploy: () => void this.handleDeploy(),
      onSwitchProfile: (workspacePath, name) => void this.handleSwitchProfile(workspacePath, name),
      onRefreshMetrics: () => void this.refreshMetrics(),
      onConnectSurface: (input) => void this.handleConnectSurface(input),
      onDisconnectSurface: () => void this.handleDisconnectSurface(),
      onCaptureRegion: (region) => void this.handleCaptureRegion(region),
      onSubmitAuthToken: (tok) => void this.applyManualToken(tok),
      onOpenAuthCeremony: () => {
        const url = this.config?.authUrl || `${this.origin}/auth`;
        this.openWindow(url);
      },
    });

    opts.root.replaceChildren(this.shell.root);
    this.shell.setTheme('dark');
    this.syncChrome();
    this.syncTargetStatus('Connecting…');
    this.syncGuardrails();
    this.shell.updateMetrics(normalizeMetrics({}));

    this.doc.addEventListener('keydown', this.handleGlobalKeydown);
    this.watchTimer = setInterval(() => {
      if (this.watchLive) this.syncChrome();
    }, 1000);
  }

  private readonly handleGlobalKeydown = (e: KeyboardEvent): void => {
    if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === 's') {
      e.preventDefault();
      this.shell.setWorkspace('cockpit');
      this.shell.toggleSelectArea();
    }
  };

  async start(): Promise<void> {
    try {
      const cfgRes = await this.fetchImpl(`${this.origin}/studio-config.json`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (!cfgRes.ok) {
        throw new Error(`Failed to load /studio-config.json (HTTP ${cfgRes.status})`);
      }
      const cfgRaw = await cfgRes.json();
      const cfg = normalizeStudioConfig(cfgRaw);
      this.config = cfg;
      this.workspacePath = cfg.workspace;
      if (cfg.webauthnMode) this.webauthnMode = cfg.webauthnMode;
      if (typeof cfg.allowMutations === 'boolean') this.mutationsEnabled = cfg.allowMutations;
      if (cfg.bridgeToken) this.sessionToken = cfg.bridgeToken;

      this.transport = new LoopbackHttpTransport(cfg.bridgeUrl, this.fetchImpl);
      this.client = new WingwalkBridgeClient(this.transport, {
        getSessionToken: async () => this.sessionToken,
        setSessionToken: async (tok) => {
          this.sessionToken = tok;
        },
        openWebAuthnWindow: async (url) => {
          this.openWindow(url);
          return {};
        },
        requestOobApprovalCode: async () => null,
      });

      await this.performHandshake();
      await this.refreshAll();
      this.connectSse();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.syncTargetStatus('Offline');
      this.shell.showStatus(`Studio bootstrap warning: ${msg}`, 'warn');
    }
  }

  dispose(): void {
    this.disposed = true;
    this.stopSurfacePolling();
    this.shell.setSurfaceFrameUrl(null);
    this.sse?.close();
    this.sse = null;
    if (this.watchTimer) {
      clearInterval(this.watchTimer);
      this.watchTimer = null;
    }
    this.doc.removeEventListener('keydown', this.handleGlobalKeydown);
  }

  private async performHandshake(): Promise<void> {
    if (!this.transport || !this.config) return;
    if (this.sessionToken) {
      try {
        await this.transport.verifyBridgeHandshake(this.sessionToken, this.origin);
        return;
      } catch {
        // Fall through to protocol check if token is a WebAuthn session token rather than static bridge secret
      }
    }
    const nonce = randomHex(16);
    const res = await this.fetchImpl(
      `${this.config.bridgeUrl}/api/handshake?nonce=${encodeURIComponent(nonce)}`,
      {
        method: 'GET',
        headers: { [PROTOCOL_HEADER]: String(PROTOCOL_VERSION) },
      }
    );
    if (!res.ok) {
      throw new Error(`Bridge handshake failed (HTTP ${res.status})`);
    }
    const data = asRec(await res.json().catch(() => ({})));
    const pv = pickNum(data, PROTOCOL_VERSION, 'protocolVersion');
    if (pv !== PROTOCOL_VERSION) {
      throw new Error(`Protocol mismatch: expected v${PROTOCOL_VERSION}, got v${pv}`);
    }
  }

  private async applyManualToken(token: string): Promise<void> {
    this.sessionToken = token;
    this.shell.setAuthRequired(false);
    this.shell.showStatus('Authenticating with bridge…', 'info');
    await this.refreshAll();
    this.connectSse();
  }

  private connectSse(): void {
    if (this.disposed || !this.transport) return;
    this.sse?.close();
    this.sse = this.transport.subscribeEvents('', {
      token: this.sessionToken,
      onUpdate: () => {
        this.sseConnected = true;
        this.syncTargetStatus('Connected · SSE');
        void this.refreshSessions();
        void this.refreshStudioState();
      },
      onUnauthorized: () => {
        this.sseConnected = false;
        this.shell.setAuthRequired(true);
        this.syncTargetStatus('Auth Required');
        this.shell.showStatus('Bridge session unauthorized — provide token or unlock via WebAuthn.', 'warn');
      },
      onError: () => {
        this.sseConnected = false;
        this.syncTargetStatus('Connected · HTTP');
      },
      onClose: () => {
        this.sseConnected = false;
      },
    });
    this.sseConnected = true;
    this.syncTargetStatus('Connected · v2');
  }

  private async refreshAll(): Promise<void> {
    await Promise.allSettled([
      this.refreshHealth(),
      this.refreshStudioState(),
      this.refreshSessions(),
      this.refreshMetrics(),
    ]);
  }

  private async refreshHealth(): Promise<void> {
    if (!this.transport) return;
    const res = await this.transport.requestJson('/api/health', undefined, {
      method: 'GET',
      token: this.sessionToken,
    });
    if (res.status === 401) {
      this.shell.setAuthRequired(true);
      this.syncTargetStatus('Auth Required');
      return;
    }
    if (!res.ok) return;
    this.shell.setAuthRequired(false);
    const data = asRec(res.data);
    this.mutationsEnabled = pickBool(data, this.mutationsEnabled, 'mutationsEnabled', 'mutations_enabled');
    this.enrolledKeys = pickNum(data, this.enrolledKeys, 'enrolledKeys', 'enrolled_keys');
    const wm = pickStr(data, 'webauthnMode', 'webauthn_mode');
    if (wm) this.webauthnMode = wm;
    const prof = pickStr(data, 'profile');
    if (prof) this.profileName = prof;
    const repo = asRec(data['repo'] ?? data['workspace']);
    const wp = pickStr(repo, 'workspace_path', 'workspacePath');
    if (wp) this.workspacePath = wp;
    const br = pickStr(repo, 'branch');
    if (br) this.gitBranch = br;
    this.dirtyFiles = pickNum(repo, this.dirtyFiles, 'dirty_files', 'dirtyFiles');
    this.watchLive = pickBool(data, this.watchLive, 'watchLive', 'watch_live');
    this.micLive = pickBool(data, this.micLive, 'micLive', 'mic_live');
    this.syncChrome();
    this.syncTargetStatus(this.sseConnected ? 'Connected · v2' : 'Connected · HTTP');
    this.syncGuardrails();
  }

  private async refreshStudioState(): Promise<void> {
    if (!this.client) return;
    try {
      const data = await this.client.getStudioState();
      const profName = pickStr(data, 'active_profile_name', 'activeProfileName', 'profile');
      if (profName) this.profileName = profName;
      const repo = asRec(data['repo_identity'] ?? data['repoIdentity'] ?? data['workspace']);
      const wp =
        pickStr(data, 'workspace_path', 'workspacePath', 'workspace') ||
        pickStr(repo, 'workspace_path', 'workspacePath');
      if (wp) this.workspacePath = wp;
      const br = pickStr(repo, 'branch');
      if (br) this.gitBranch = br;
      this.dirtyFiles = pickNum(repo, this.dirtyFiles, 'dirty_files', 'dirtyFiles');
      const sensors = asRec(data['watch_sensors'] ?? data['watchSensors']);
      if (typeof sensors['watch_live'] === 'boolean') this.watchLive = sensors['watch_live'];
      else if (typeof data['watch_live'] === 'boolean') this.watchLive = data['watch_live'];
      else if (typeof data['watchLive'] === 'boolean') this.watchLive = data['watchLive'];
      if (typeof sensors['mic_live'] === 'boolean') this.micLive = sensors['mic_live'];
      else if (typeof data['mic_live'] === 'boolean') this.micLive = data['mic_live'];
      else if (typeof data['micLive'] === 'boolean') this.micLive = data['micLive'];
      if (typeof data['mutationsEnabled'] === 'boolean') {
        this.mutationsEnabled = data['mutationsEnabled'];
      }
      const rawClis = data['detectedClis'] ?? data['detected_clis'];
      if (Array.isArray(rawClis)) {
        this.detectedClis = rawClis.filter((c): c is string => typeof c === 'string');
        this.shell.updateDetectedClis(this.detectedClis);
      }
      const surf = asRec(data['activeSurface'] ?? data['active_surface']);
      if (typeof surf['connected'] === 'boolean') {
        this.surfaceConnected = surf['connected'];
        const k = pickStr(surf, 'kind');
        if (k === 'screen' || k === 'browser' || k === 'ssh_pty' || k === 'device') {
          this.surfaceKind = k;
        }
        this.surfaceLabel = pickStr(surf, 'label') || this.surfaceKind;
        const ft = asRec(surf['frameTelemetry'] ?? surf['frame_telemetry']);
        this.surfaceDropped = pickNum(
          ft,
          this.surfaceDropped,
          'framesDropped',
          'frames_dropped',
          'dropped_frames',
          'droppedFrames'
        );
        const fpsX10 = pickNum(ft, -1, 'fpsX10', 'fps_x10');
        if (fpsX10 >= 0) this.surfaceFps = fpsX10 / 10;
        this.surfaceSeq = pickNum(ft, this.surfaceSeq, 'seq');
        this.surfaceWidth = pickNum(ft, this.surfaceWidth, 'width');
        this.surfaceHeight = pickNum(ft, this.surfaceHeight, 'height');
        this.syncSurfaceUi();
        if (this.surfaceConnected) this.startSurfacePolling();
        else this.stopSurfacePolling();
      }
      this.syncChrome();
      this.syncTargetStatus(this.sseConnected ? 'Connected · v2' : 'Connected · HTTP');
      this.syncGuardrails();
    } catch {
      // Optional route fallback when older bridge lacks /api/studio/state
    }
  }

  private async refreshSessions(): Promise<void> {
    if (!this.transport) return;
    const res = await this.transport.requestJson('/api/sessions', undefined, {
      method: 'GET',
      token: this.sessionToken,
    });
    if (res.status === 401) {
      this.shell.setAuthRequired(true);
      return;
    }
    if (!res.ok) return;
    const data = asRec(res.data);
    const list = Array.isArray(data['sessions']) ? data['sessions'] : [];
    const nextMap = new Map<string, NormalizedSessionRecord>();
    for (const item of list) {
      const norm = normalizeSessionRecord(item);
      if (!norm) continue;
      // Preserve richer diagnosis/approval fields from previous explain/stage responses if list entry is compact
      const prev = this.sessions.get(norm.canonicalId);
      const merged: NormalizedSessionRecord =
        prev && !norm.session.diagnosis?.seatNotes.length && prev.session.diagnosis?.seatNotes.length
          ? { ...norm, session: { ...norm.session, diagnosis: prev.session.diagnosis } }
          : norm;
      nextMap.set(merged.canonicalId, merged);
    }
    this.sessions = nextMap;
    if (this.selectedId && !this.sessions.has(this.selectedId)) {
      this.selectedId = null;
    }
    if (!this.selectedId && this.sessions.size > 0) {
      this.selectedId = Array.from(this.sessions.keys())[0] ?? null;
    }
    this.renderSessionsView();
  }

  private async refreshMetrics(): Promise<void> {
    if (!this.client) return;
    try {
      const raw = await this.client.getMetrics();
      this.shell.updateMetrics(normalizeMetrics(raw));
    } catch {
      // Metrics endpoint optional on minimal test doubles
    }
  }

  private selectSession(canonicalId: string): void {
    this.selectedId = canonicalId;
    this.renderSessionsView();
  }

  private renderSessionsView(): void {
    const items = Array.from(this.sessions.values()).map((s) => s.listItem);
    this.shell.renderSessions(items, this.selectedId, {
      onSelectSession: (id) => this.selectSession(id),
      onDeleteSession: (id) => void this.handleDeleteSession(id),
    });
    const active = this.selectedId ? this.sessions.get(this.selectedId) ?? null : null;
    this.shell.updateCouncil(active ? active.session : null, this.mutationsEnabled);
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
        workspacePath: this.workspacePath,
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

  private async handleExplain(input: ExplainFormInput): Promise<void> {
    if (!this.client) {
      this.shell.showStatus('Bridge is not connected yet.', 'error');
      return;
    }
    this.shell.setExplainBusy(true);
    try {
      const payload: Record<string, unknown> = {
        title: input.title,
        userPrompt: input.description,
        deliberation: input.deliberation,
        selectedSeats: ['physicist', 'jurist', 'verifier'],
        ...(input.targetUrl ? { route: input.targetUrl } : {}),
        ...(input.selector ? { selector: input.selector } : {}),
        ...(input.attachment
          ? {
              mediaRefId: input.attachment.mediaId,
              mediaId: input.attachment.mediaId,
              region: input.attachment.region,
            }
          : {}),
      };
      const res = await this.client.auth.callWithGateRetry('/api/explain', payload);
      if (!res.ok) {
        const errObj = asRec(res.data);
        throw new Error(pickStr(errObj, 'error') || `Explain failed (HTTP ${res.status})`);
      }
      const data = asRec(res.data);
      const cid = pickStr(data, 'canonicalId', 'canonical_id') || `studio:${Date.now()}`;
      const diagnosis = normalizeExplainDiagnosis(data);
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
          diagnosis: diagnosis ?? {
            headline: input.title,
            whatHappened: input.description,
            severity: 'warn',
            canFix: true,
            fixTitle: input.title,
            fixPlan: input.description,
            requiresRelaunch: false,
            questionForUser: '',
            seatSummary: 'Council deliberation complete.',
            modelsUsed: [],
            seatNotes: [],
            deliberation: input.deliberation,
            roundCount: 1,
            murderboardObjections: [],
            murderboardBlocked: false,
          },
          liveSeats: [],
          history: [],
          hasVisual: false,
          hasWatch: this.watchEvents.length > 0,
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
      this.sessions.set(cid, rec);
      this.selectedId = cid;
      this.renderSessionsView();
      this.shell.showStatus(`Council diagnosed session ${cid}.`, 'success');
      void this.refreshSessions();
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      this.shell.setExplainBusy(false);
    }
  }

  private async handleQuestionAnswer(answer: string): Promise<void> {
    if (!this.selectedId) return;
    await this.handleExplain({
      title: `Follow-up for ${this.selectedId}`,
      description: answer,
      deliberation: 'collaborate',
    });
  }

  private async handleStageRepair(input: StageRepairFormInput): Promise<void> {
    if (!this.client) return;
    try {
      const body: Record<string, unknown> = {
        canonicalId: input.canonicalId,
        overrideMurderboard: input.overrideMurderboard,
        ...(input.headline ? { headline: input.headline } : {}),
        ...(input.filePath
          ? { edits: { [input.filePath]: input.fileContent ?? '' } }
          : {}),
      };
      const raw = await this.client.stageRepair(body as Parameters<WingwalkBridgeClient['stageRepair']>[0]);
      const data = asRec(raw);
      const approval = normalizeApprovalViewModel(data['approval'] ?? data);
      if (approval) {
        const prev = this.sessions.get(input.canonicalId);
        const repair: RepairProgress = {
          phase: 'AWAITING_DIFF_APPROVAL',
          statusLine: approval.headline,
          modelsUsed: prev?.session.diagnosis?.modelsUsed ?? [],
          startedAtMs: Date.now(),
          filesModified: approval.files.map((f) => f.path),
          relaunchScheduled: false,
          patchDiff: approval.diffText ?? null,
          patchSha256: approval.patchSha256,
          verified: Boolean(approval.worktreeVerifyPassed),
          securityWarnings: [],
          canRevert: false,
          reverted: false,
        };
        if (prev) {
          this.sessions.set(input.canonicalId, {
            ...prev,
            approval,
            repair,
            listItem: {
              ...prev.listItem,
              phase: 'AWAITING_DIFF_APPROVAL',
              riskTier: approval.riskTier,
              murderboardBlocked: approval.murderboardBlocked,
            },
          });
        }
        this.selectedId = input.canonicalId;
        this.shell.setWorkspace('threads_diff');
        this.renderSessionsView();
      }
      this.shell.showStatus(`Staged repair diff for ${input.canonicalId}.`, 'success');
      void this.refreshSessions();
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleApproveDiff(patchSha256: string): Promise<void> {
    if (!this.client || !this.selectedId) return;
    try {
      await this.client.approveDiff({ canonicalId: this.selectedId, patchSha256 });
      this.shell.showStatus(`Approved & applied patch ${patchSha256.slice(0, 12)}…`, 'success');
      await this.refreshSessions();
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleRejectDiff(): Promise<void> {
    if (!this.client || !this.selectedId) return;
    try {
      await this.client.rejectDiff({
        canonicalId: this.selectedId,
        reason: 'Rejected in Wingwalk Studio',
      });
      this.shell.showStatus(`Rejected staged patch for ${this.selectedId}.`, 'warn');
      await this.refreshSessions();
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleRevertDiff(): Promise<void> {
    if (!this.client || !this.selectedId) return;
    try {
      await this.client.revert({ canonicalId: this.selectedId });
      this.shell.showStatus(`Reverted patch for ${this.selectedId} cleanly.`, 'success');
      await this.refreshSessions();
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleDeploy(): Promise<void> {
    if (!this.client || !this.selectedId) return;
    try {
      await this.client.deploy({ canonicalId: this.selectedId });
      this.shell.showStatus(`Gate 2 deploy completed for ${this.selectedId}.`, 'success');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleDeleteSession(canonicalId: string): Promise<void> {
    if (!this.client) return;
    try {
      await this.client.deleteSession(canonicalId);
      this.sessions.delete(canonicalId);
      if (this.selectedId === canonicalId) {
        this.selectedId = Array.from(this.sessions.keys())[0] ?? null;
      }
      this.renderSessionsView();
      this.shell.showStatus(`Deleted session ${canonicalId}.`, 'info');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleStartWatch(): Promise<void> {
    if (!this.client) return;
    try {
      await this.client.startWatch({ enableMic: false });
      this.watchLive = true;
      this.watchStartedAtMs = Date.now();
      this.watchEvents = [];
      this.watchSeq = 0;
      this.shell.renderWatchEvents(this.watchEvents);
      this.syncChrome();
      this.shell.showStatus('Watch Me session live.', 'success');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleRecordWatchEvent(kind: string, note: string): Promise<void> {
    if (!this.client) return;
    try {
      const res = await this.client.recordWatchEvent({ kind, note, durationMs: 420 });
      this.watchSeq = pickNum(res, this.watchSeq + 1, 'seq');
      this.watchEvents = [
        ...this.watchEvents,
        {
          seq: this.watchSeq,
          kind,
          summary: note,
          anomaly: pickBool(res, true, 'anomaly'),
          timestampMs: Date.now(),
        },
      ];
      this.shell.renderWatchEvents(this.watchEvents);
      this.shell.showStatus(`Recorded Watch event #${this.watchSeq}.`, 'info');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleStopWatch(): Promise<void> {
    if (!this.client) return;
    try {
      const res = await this.client.stopWatch();
      this.watchLive = false;
      this.micLive = false;
      this.syncChrome();
      const anomalies = Array.isArray(res['anomalies']) ? res['anomalies'] : [];
      if (anomalies.length > 0) {
        for (const a of anomalies) {
          const ar = asRec(a);
          this.watchSeq += 1;
          this.watchEvents = [
            ...this.watchEvents,
            {
              seq: this.watchSeq,
              kind: pickStr(ar, 'kind') || 'Anomaly',
              summary: pickStr(ar, 'summary', 'description') || 'Detected causal anomaly',
              anomaly: true,
              timestampMs: Date.now(),
            },
          ];
        }
        this.shell.renderWatchEvents(this.watchEvents);
      }
      this.shell.showStatus('Watch Me stopped for review.', 'info');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handlePanicDiscard(): Promise<void> {
    if (!this.client) return;
    try {
      await this.client.panicDiscardWatch();
      this.watchLive = false;
      this.micLive = false;
      this.watchEvents = [];
      this.watchSeq = 0;
      this.shell.renderWatchEvents(this.watchEvents);
      this.syncChrome();
      this.shell.showStatus('Panic Discard executed — all capture buffers purged.', 'warn');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleSwitchProfile(workspacePath: string, name?: string): Promise<void> {
    if (!this.client) return;
    try {
      const res = await this.client.switchStudioProfile({
        workspacePath,
        ...(name ? { name } : {}),
      });
      this.watchLive = false;
      this.micLive = false;
      this.workspacePath = pickStr(res, 'workspacePath', 'workspace_path', 'workspace') || workspacePath;
      this.profileName = pickStr(res, 'active_profile_name', 'activeProfileName', 'profile', 'name') || name || workspacePath;
      this.syncChrome();
      this.syncTargetStatus(this.sseConnected ? 'Connected · v2' : 'Connected · HTTP');
      this.syncGuardrails();
      this.shell.showStatus(`Switched active workspace to ${this.workspacePath} (sensors stopped).`, 'success');
      await this.refreshAll();
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleConnectSurface(input: StudioSurfaceConnectInput): Promise<void> {
    if (!this.client) return;
    try {
      const req = buildSurfaceConnectRequest(input);
      const res = await this.client.connectSurface(req);
      this.surfaceConnected = true;
      this.surfaceKind = input.kind;
      this.surfaceLabel = pickStr(res, 'label') || input.target || input.kind;
      const ft = asRec(res['frameTelemetry'] ?? res['frame_telemetry']);
      this.surfaceSeq = pickNum(ft, 0, 'seq');
      this.surfaceWidth = pickNum(ft, 0, 'width');
      this.surfaceHeight = pickNum(ft, 0, 'height');
      this.surfaceDropped = pickNum(ft, 0, 'framesDropped', 'frames_dropped', 'dropped_frames');
      const fpsX10 = pickNum(ft, 0, 'fpsX10', 'fps_x10');
      this.surfaceFps = fpsX10 / 10;
      this.syncSurfaceUi();
      this.startSurfacePolling();
      this.shell.showStatus(`Connected ${input.kind} surface (${this.surfaceLabel}).`, 'success');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleDisconnectSurface(): Promise<void> {
    this.stopSurfacePolling();
    this.surfaceConnected = false;
    this.surfaceWidth = 0;
    this.surfaceHeight = 0;
    this.surfaceSeq = 0;
    this.surfaceFps = 0;
    this.syncSurfaceUi();
    if (!this.client) return;
    try {
      await this.client.disconnectSurface();
      this.shell.showStatus('Disconnected target surface.', 'info');
    } catch (err) {
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private async handleCaptureRegion(region: {
    readonly x: number;
    readonly y: number;
    readonly w: number;
    readonly h: number;
  }): Promise<void> {
    if (!this.client) {
      this.shell.showStatus(
        `Captured region(${region.x}, ${region.y}, ${region.w}x${region.h}) locally.`,
        'info'
      );
      return;
    }
    try {
      const res = await this.client.captureRegion(region);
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
      this.shell.showStatus(err instanceof Error ? err.message : String(err), 'error');
    }
  }

  private startSurfacePolling(): void {
    if (this.disposed || this.framePollTimer) return;
    void this.pollSurfaceFrameOnce();
    this.framePollTimer = setInterval(() => {
      void this.pollSurfaceFrameOnce();
    }, 250);
  }

  private stopSurfacePolling(): void {
    if (this.framePollTimer) {
      clearInterval(this.framePollTimer);
      this.framePollTimer = null;
    }
    this.frameFetchInFlight = false;
  }

  private async pollSurfaceFrameOnce(): Promise<void> {
    if (this.disposed || !this.client || !this.surfaceConnected || this.frameFetchInFlight) return;
    this.frameFetchInFlight = true;
    try {
      const frame = await this.client.fetchSurfaceFrame();
      if (this.disposed || !this.surfaceConnected) return;
      if (frame.status === 200) {
        const now = Date.now();
        if (this.lastFrameTsMs > 0 && frame.seq > this.surfaceSeq) {
          const dt = Math.max(1, now - this.lastFrameTsMs);
          this.surfaceFps = 1000 / dt;
        }
        this.lastFrameTsMs = now;
        this.surfaceSeq = frame.seq;
        this.surfaceWidth = frame.width;
        this.surfaceHeight = frame.height;
        if (typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
          const url = URL.createObjectURL(frame.blob);
          this.shell.setSurfaceFrameUrl(url);
        }
        this.syncSurfaceUi();
      }
    } catch {
      // Transient frame poll errors are silent to avoid spamming status banner
    } finally {
      this.frameFetchInFlight = false;
    }
  }

  private syncSurfaceUi(): void {
    this.shell.updateSurfaceState({
      connected: this.surfaceConnected,
      kind: this.surfaceKind,
      label: this.surfaceLabel,
      width: this.surfaceWidth,
      height: this.surfaceHeight,
      seq: this.surfaceSeq,
      fps: this.surfaceFps,
      dropped: this.surfaceDropped,
    });
  }

  private syncChrome(): void {
    const mode = this.watchLive
      ? this.micLive
        ? 'watch_speak'
        : 'watch'
      : this.micLive
        ? 'speak'
        : 'idle';
    const sim = (this.config?.mode ?? 'sim').toLowerCase() === 'sim';
    this.shell.updateChrome({
      mode,
      executionMode: this.mutationsEnabled ? 'worktree' : 'read_only',
      targetLabel: this.profileName,
      workspaceLabel: this.workspacePath,
      micLive: this.micLive && !this.micMuted,
      watchLive: this.watchLive,
      simulated: sim,
      elapsedMs: this.watchLive ? Math.max(0, Date.now() - this.watchStartedAtMs) : 0,
    });
  }

  private syncTargetStatus(connectionLabel: string): void {
    const sim = (this.config?.mode ?? 'sim').toLowerCase() === 'sim';
    const status: StudioTargetStatus = {
      profileName: this.profileName,
      workspacePath: this.workspacePath,
      branch: this.gitBranch,
      dirtyFiles: this.dirtyFiles,
      modeLabel: sim ? 'SIM · WORKTREE' : 'LIVE · WORKTREE',
      mutationsEnabled: this.mutationsEnabled,
      connectionLabel,
      protocolVersion: this.config?.protocolVersion ?? PROTOCOL_VERSION,
      watchLive: this.watchLive,
      micLive: this.micLive,
      sseConnected: this.sseConnected,
    };
    this.shell.updateTargetStatus(status);
  }

  private syncGuardrails(): void {
    const view: StudioGuardrailsView = {
      workspacePath: this.workspacePath,
      profileName: this.profileName,
      autoTestInWorktree: false,
      isolatedWorktree: true,
      requireDiffApproval: true,
      requireSignedHead: false,
      webauthnMode: this.webauthnMode,
      allowMutations: this.mutationsEnabled,
      enrolledKeys: this.enrolledKeys,
      protocolVersion: this.config?.protocolVersion ?? PROTOCOL_VERSION,
    };
    this.shell.updateGuardrails(view);
  }
}

export function buildSurfaceConnectRequest(input: StudioSurfaceConnectInput): SurfaceConnectRequest {
  const t = input.target.trim();
  if (input.kind === 'browser') {
    return { kind: 'browser', ...(t ? { url: t, label: t } : {}) };
  }
  if (input.kind === 'ssh_pty') {
    let user = '';
    let hostPort = t;
    const atIdx = t.indexOf('@');
    if (atIdx > 0) {
      user = t.slice(0, atIdx);
      hostPort = t.slice(atIdx + 1);
    }
    let host = hostPort;
    let port: number | undefined;
    const colonIdx = hostPort.lastIndexOf(':');
    if (colonIdx > 0) {
      const maybePort = Number(hostPort.slice(colonIdx + 1));
      if (Number.isInteger(maybePort) && maybePort > 0 && maybePort <= 65535) {
        host = hostPort.slice(0, colonIdx);
        port = maybePort;
      }
    }
    return {
      kind: 'ssh_pty',
      ...(host ? { host } : {}),
      ...(user ? { user } : {}),
      ...(port ? { port } : {}),
      ...(t ? { label: t } : {}),
    };
  }
  return { kind: input.kind, ...(t ? { label: t } : {}) };
}

export function mountStudioApp(opts: MountStudioOptions): StudioAppController {
  const controller = new StudioAppController(opts);
  void controller.start();
  return controller;
}
