export const PROTOCOL_VERSION = 2 as const;
export const PROTOCOL_HEADER = 'X-Wingwalk-Protocol' as const;

/** Canonical snake_case RiskTier matching `crates/wingwalk-protocol/src/risk.rs`. */
export type RiskTier =
  | 't0_read_only'
  | 't1_local_source'
  | 't2_high_impact'
  | 't3_critical_blast_radius';

/** Canonical snake_case AuthTier matching `crates/wingwalk-protocol/src/risk.rs`. */
export type AuthTier = 'hardware_key_strict' | 'platform_passkey';

export type WebAuthnMode = 'off' | 'gates_only' | 'strict';

export type DeliberationMode = 'parallel' | 'collaborate' | 'murderboard';

export type RoutingMode =
  | 'auto_tiered'
  | 'single_random_no_repeat'
  | 'council_all'
  | { pinned_seat: string };

export type SurfaceKind =
  | 'web'
  | 'extension'
  | 'widget'
  | 'desktop'
  | 'device'
  | 'terminal'
  | 'browser_view';

export type RepairPhase =
  | 'IDLE'
  | 'DELIBERATING_FIX_PLAN'
  | 'PATCHING_SOURCE'
  | 'AWAITING_DIFF_APPROVAL'
  | 'TESTING_AND_BUILDING'
  | 'SIGNING_AND_INSTALLING'
  | 'RELAUNCHING'
  | 'COMPLETED'
  | 'FAILED';

export const ACTIVE_REPAIR_PHASES: ReadonlySet<RepairPhase> = new Set<RepairPhase>([
  'DELIBERATING_FIX_PLAN',
  'PATCHING_SOURCE',
  'TESTING_AND_BUILDING',
  'SIGNING_AND_INSTALLING',
  'RELAUNCHING',
]);

export function isActiveRepairPhase(phase: RepairPhase): boolean {
  return ACTIVE_REPAIR_PHASES.has(phase);
}

/** Canonical snake_case ApprovalGateKind matching `crates/wingwalk-protocol/src/risk.rs`. */
export type ApprovalGateKind =
  | 'none'
  | 'worktree_apply'
  | 'live_promote'
  | 'deploy'
  | 'remote_apply'
  | 'container_apply'
  | 'revert';

export type ActionIntent =
  | 'session:unlock'
  | 'enroll:key'
  | 'gate1:approve'
  | 'gate2:deploy'
  | 'gate1:revert';

export type RiskFlagKind =
  | 'sensitive_build_or_config'
  | 'unsafe_code'
  | 'process_execution'
  | 'test_modification'
  | 'file_deletion'
  | 'safety_invariant_removal'
  | 'worktree_verify_failed'
  | 'direct_live_edit'
  | 'large_or_truncated_diff'
  | 'murderboard_blocked'
  | 'remote_or_container_mutation'
  | 'deploy_execution'
  | 'security_or_auth_surface';

export interface RiskFlag {
  readonly kind: RiskFlagKind;
  readonly severity: 'info' | 'warn' | 'critical';
  readonly summary: string;
  readonly path?: string;
}

export interface DiffFileSummary {
  readonly path: string;
  readonly addedLines: number;
  readonly removedLines: number;
  readonly isNewFile: boolean;
  readonly isDeleted: boolean;
  readonly isTestFile: boolean;
  readonly touchesSensitiveSurface: boolean;
}

/**
 * Cross-surface WYSIWYS approval view model aligned 1:1 with
 * `crates/wingwalk-protocol/src/risk.rs::ApprovalViewModel`.
 */
export interface ApprovalViewModel {
  readonly generation?: number;
  readonly protocolVersion: number;
  readonly sessionId: string;
  readonly canonicalId: string;
  readonly requiredGate: ApprovalGateKind;
  readonly riskTier: RiskTier;
  readonly authTier: AuthTier;
  readonly patchSha256: string;
  readonly headline: string;
  readonly summary: string;
  readonly workspacePath: string;
  readonly files: readonly DiffFileSummary[];
  readonly riskFlags: readonly RiskFlag[];
  readonly murderboardBlocked: boolean;
  readonly murderboardObjections?: readonly MurderboardObjection[];
  readonly questionsForUser?: readonly string[];
  readonly commandsToRun?: readonly string[];
  readonly diffText?: string | null;
  readonly diffTruncated: boolean;
  readonly worktreeVerifyPassed?: boolean | null;
  readonly isolatedWorktree: boolean;
}

/**
 * Discriminated union unifying BOTH v1 legacy fields (`webauthnRequired` / `approvalRequired`)
 * and v2 canonical `gateRequired` responses on HTTP 202 / 401.
 */
export type GateRequired =
  | {
      readonly kind: 'webauthn';
      readonly challengeId: string;
      readonly authUrl: string;
      readonly intent?: ActionIntent;
      readonly artifactDigest?: string;
    }
  | {
      readonly kind: 'oob_terminal';
      readonly challengeId: string;
      readonly action: string;
      readonly message: string;
    };

export interface SeatInfo {
  readonly id: string;
  readonly label?: string;
  readonly adapter?: string;
  readonly enabled: boolean;
  readonly model?: string;
  readonly detectedModel?: string;
}

export interface SeatLiveStatus {
  readonly seatId: string;
  readonly office: string;
  readonly adapter: string;
  readonly model?: string;
  readonly round: number;
  readonly state: 'running' | 'idle_warn' | 'done' | 'failed' | 'canceled';
  readonly startedAtMs: number;
  readonly lastActivityMs: number;
  readonly bytesReceived: number;
  readonly lastNote: string;
}

export interface SeatOpinion {
  readonly office: string;
  readonly seatId: string;
  readonly adapter: string;
  readonly model?: string;
  readonly summary: string;
  readonly elapsedMs: number;
}

export interface MurderboardObjection {
  readonly office: string;
  readonly seatId: string;
  readonly severity: 'blocker' | 'major' | 'minor';
  readonly summary: string;
  readonly counterexample: string;
  readonly verdict: 'approve' | 'amend' | 'kill';
}

export interface Diagnosis {
  readonly headline: string;
  readonly whatHappened: string;
  readonly severity: 'info' | 'warn' | 'critical';
  readonly canFix: boolean;
  readonly fixTitle: string;
  readonly fixPlan: string;
  readonly requiresRelaunch: boolean;
  readonly questionForUser: string;
  readonly seatSummary: string;
  readonly modelsUsed: readonly string[];
  readonly seatNotes: readonly SeatOpinion[];
  readonly deliberation: DeliberationMode;
  readonly roundCount: number;
  readonly murderboardObjections: readonly MurderboardObjection[];
  readonly murderboardBlocked: boolean;
}

export interface RepairProgress {
  readonly phase: RepairPhase;
  readonly statusLine: string;
  readonly modelsUsed: readonly string[];
  readonly startedAtMs: number;
  readonly summary?: string | null;
  readonly filesModified: readonly string[];
  readonly verificationNote?: string | null;
  readonly relaunchScheduled: boolean;
  readonly error?: string | null;
  readonly patchDiff?: string | null;
  readonly patchSha256?: string | null;
  readonly verified: boolean;
  readonly securityWarnings: readonly string[];
  readonly canRevert: boolean;
  readonly reverted: boolean;
  readonly deployStatus?: string | null;
  readonly resolverSeat?: string | null;
  readonly resolverModel?: string | null;
  readonly workspacePath?: string | null;
  readonly worktreePath?: string | null;
  readonly worktreeVerifyPassed?: boolean | null;
  readonly worktreeVerifySummary?: string | null;
}

export interface RepoIdentity {
  readonly workspacePath: string;
  readonly isGitRepo: boolean;
  readonly gitRoot?: string;
  readonly branch?: string;
  readonly headSha?: string;
  readonly headSubject?: string;
  readonly remoteOrigin?: string;
  readonly dirtyFiles: number;
  readonly isolatedWorktree: boolean;
  readonly allowedExtensions: readonly string[];
  readonly verifyCmd?: string;
  readonly deployCmd?: string;
}

export interface ExplainSessionDto {
  readonly canonicalId: string;
  readonly title: string;
  readonly category: string;
  readonly currentValue: string;
  readonly uiHint: string;
  readonly startedAtMs: number;
  readonly deliberation: DeliberationMode;
  readonly loading: boolean;
  readonly currentRound: number;
  readonly totalRounds: number;
  readonly idleWarning?: string | null;
  readonly diagnosis?: Diagnosis | null;
  readonly error?: string | null;
  readonly liveSeats: readonly SeatLiveStatus[];
  readonly history: readonly { readonly role: string; readonly text: string }[];
  readonly hasVisual: boolean;
  readonly hasWatch: boolean;
}

export interface CouncilResponse {
  readonly canonicalId: string;
  readonly session: ExplainSessionDto | null;
  readonly repair: RepairProgress | null;
  readonly workspace?: RepoIdentity | null;
}

export interface BridgeCapabilities {
  readonly binaryMediaUpload: boolean;
  readonly authLongPoll: boolean;
  readonly sessionsApi: boolean;
  readonly nativeMessaging: boolean;
}

export interface HealthResponse {
  readonly ok: boolean;
  readonly protocolVersion?: number;
  readonly capabilities?: Partial<BridgeCapabilities>;
  readonly seats: readonly SeatInfo[];
  readonly mutationsEnabled: boolean;
  readonly site: string | null;
  readonly siteAllowed: boolean;
  readonly webauthnMode: WebAuthnMode;
  readonly enrolledKeys: number;
  readonly workspace?: RepoIdentity | null;
}

export interface MediaUploadResult {
  readonly mediaRefId: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly mimeType: string;
}

export interface AuthChallengeInfo {
  readonly summary?: string;
  readonly protocolVersion?: number;
  readonly challengeId: string;
  readonly intent: ActionIntent;
  readonly site: string;
  readonly canonicalId?: string;
  readonly workspacePath?: string;
  readonly artifactDigest?: string;
  readonly riskTier?: RiskTier;
  readonly authTier?: AuthTier;
  readonly files?: readonly DiffFileSummary[];
  readonly riskFlags?: readonly RiskFlag[];
  readonly commandsToRun?: readonly string[];
  readonly challenge: string;
  readonly allowCredentials?: readonly {
    readonly type: 'public-key';
    readonly id: string;
    readonly transports?: readonly string[];
  }[];
  readonly userVerification: 'required' | 'preferred' | 'discouraged';
}

export type AuthPollResult =
  | { readonly status: 'pending' }
  | {
      readonly status: 'completed';
      readonly site?: string;
      readonly bridgeId?: string;
      readonly intent: ActionIntent;
      readonly token: string;
      readonly canonicalId: string;
      readonly artifactDigest: string;
      readonly keyLabel: string;
    }
  | { readonly status: 'expired'; readonly error?: string };

export function classifyRiskTier(input: {
  readonly intent: ActionIntent;
  readonly touchesSensitivePath?: boolean;
  readonly touchesLockOrBuild?: boolean;
  readonly murderboardBlocked?: boolean;
  readonly remoteTarget?: boolean;
  readonly deletesFiles?: boolean;
  readonly isolatedWorktree?: boolean;
  readonly worktreeVerifyPassed?: boolean;
}): RiskTier {
  if (
    input.intent === 'gate2:deploy' ||
    input.remoteTarget ||
    input.murderboardBlocked ||
    input.touchesLockOrBuild
  ) {
    return 't3_critical_blast_radius';
  }
  if (
    input.touchesSensitivePath ||
    input.deletesFiles ||
    input.isolatedWorktree === false ||
    input.worktreeVerifyPassed === false ||
    input.intent === 'gate1:revert'
  ) {
    return 't2_high_impact';
  }
  if (input.intent === 'gate1:approve') {
    return 't1_local_source';
  }
  return 't0_read_only';
}
