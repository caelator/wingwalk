import type { StudioJob, UndoPage, UndoRecord } from '@wingwalk/bridge-client';
import type {
  ApprovalViewModel,
  DeliberationMode,
  ExplainSessionDto,
  RepairProgress,
  RiskTier,
} from '@wingwalk/protocol';
import {
  DissentFirstCouncilDrawer,
  RiskTieredApprovalCockpit,
  SafetyChromeBar,
  type SafetyChromeState,
} from '@wingwalk/overlay-ui';

export type StudioWorkspaceTab = 'cockpit' | 'threads_diff' | 'project_guardrails';
export type StudioThemeKind = 'dark' | 'light' | 'high-contrast';

export const STUDIO_WORKSPACES: readonly {
  readonly id: StudioWorkspaceTab;
  readonly label: string;
}[] = [
  { id: 'cockpit', label: 'Cockpit' },
  { id: 'threads_diff', label: 'Threads & Diff' },
  { id: 'project_guardrails', label: 'Project & Guardrails' },
] as const;

export function nextWorkspaceTabForKey(
  current: StudioWorkspaceTab,
  key: string
): StudioWorkspaceTab | null {
  const ids = STUDIO_WORKSPACES.map((w) => w.id);
  const idx = ids.indexOf(current);
  if (idx === -1) return null;
  if (key === 'ArrowRight') return ids[(idx + 1) % ids.length]!;
  if (key === 'ArrowLeft') return ids[(idx - 1 + ids.length) % ids.length]!;
  if (key === 'Home') return ids[0]!;
  if (key === 'End') return ids[ids.length - 1]!;
  return null;
}

export type StudioSurfaceKind = 'screen' | 'browser' | 'ssh_pty' | 'device';

export interface StudioSurfaceConnectInput {
  readonly kind: StudioSurfaceKind;
  readonly target: string;
}

export interface StudioSurfaceStateView {
  readonly connected: boolean;
  readonly kind: StudioSurfaceKind;
  readonly label: string;
  readonly width: number;
  readonly height: number;
  readonly seq: number;
  readonly fps: number;
  readonly dropped: number;
  readonly pausedReason?: string;
}

export interface RectLike {
  readonly left: number;
  readonly top: number;
  readonly width: number;
  readonly height: number;
}

/**
 * Maps a drag marquee measured relative to `stageRect` into source frame pixels,
 * accounting for `object-fit: contain` letterboxing inside `imgRect`.
 */
export function mapViewportRectToFrame(
  drag: { readonly x: number; readonly y: number; readonly w: number; readonly h: number },
  stageRect: RectLike,
  imgRect: RectLike | null,
  naturalW: number,
  naturalH: number
): { readonly x: number; readonly y: number; readonly w: number; readonly h: number } {
  if (!imgRect || imgRect.width <= 0 || imgRect.height <= 0 || naturalW <= 0 || naturalH <= 0) {
    return {
      x: Math.max(0, Math.round(drag.x)),
      y: Math.max(0, Math.round(drag.y)),
      w: Math.max(24, Math.round(drag.w)),
      h: Math.max(24, Math.round(drag.h)),
    };
  }
  const boxAspect = imgRect.width / imgRect.height;
  const imgAspect = naturalW / naturalH;
  let contentW = imgRect.width;
  let contentH = imgRect.height;
  let padX = 0;
  let padY = 0;
  if (imgAspect > boxAspect) {
    contentH = imgRect.width / imgAspect;
    padY = (imgRect.height - contentH) / 2;
  } else if (imgAspect < boxAspect) {
    contentW = imgRect.height * imgAspect;
    padX = (imgRect.width - contentW) / 2;
  }
  const contentLeft = imgRect.left - stageRect.left + padX;
  const contentTop = imgRect.top - stageRect.top + padY;
  const scaleX = naturalW / contentW;
  const scaleY = naturalH / contentH;

  const relX0 = Math.max(0, Math.min(contentW, drag.x - contentLeft));
  const relY0 = Math.max(0, Math.min(contentH, drag.y - contentTop));
  const relX1 = Math.max(relX0, Math.min(contentW, drag.x + drag.w - contentLeft));
  const relY1 = Math.max(relY0, Math.min(contentH, drag.y + drag.h - contentTop));

  const minW = Math.min(24, naturalW);
  const minH = Math.min(24, naturalH);
  const rw = Math.max(minW, Math.round((relX1 - relX0) * scaleX));
  const rh = Math.max(minH, Math.round((relY1 - relY0) * scaleY));
  const rx = Math.max(0, Math.min(naturalW - rw, Math.round(relX0 * scaleX)));
  const ry = Math.max(0, Math.min(naturalH - rh, Math.round(relY0 * scaleY)));
  return { x: rx, y: ry, w: rw, h: rh };
}

export interface CapturedRegionAttachment {
  readonly mediaId: string;
  readonly width: number;
  readonly height: number;
  readonly sha256: string;
  readonly region: { readonly x: number; readonly y: number; readonly w: number; readonly h: number };
}

export interface ExplainFormInput {
  readonly canonicalId?: string;
  readonly title: string;
  readonly description: string;
  readonly targetUrl?: string;
  readonly selector?: string;
  readonly deliberation: DeliberationMode;
  readonly attachment?: CapturedRegionAttachment;
  readonly includeWatch?: boolean;
}

export interface StageRepairFormInput {
  readonly canonicalId: string;
  readonly filePath?: string;
  readonly fileContent?: string;
  readonly headline?: string;
}

export interface StudioSessionListItem {
  readonly canonicalId: string;
  readonly headline: string;
  readonly phase: string;
  readonly riskTier?: RiskTier;
  readonly canRevert: boolean;
  readonly murderboardBlocked: boolean;
}

export interface StudioWatchItem {
  readonly seq: number;
  readonly kind: string;
  readonly summary: string;
  readonly anomaly: boolean;
  readonly timestampMs: number;
}

export interface StudioTargetStatus {
  readonly profileName: string;
  readonly workspacePath: string;
  readonly branch: string;
  readonly dirtyFiles: number;
  readonly modeLabel: string;
  readonly mutationsEnabled: boolean;
  readonly connectionLabel: string;
  readonly protocolVersion: number;
  readonly watchLive: boolean;
  readonly micLive: boolean;
  readonly sseConnected: boolean;
}

export const STUDIO_GUARDRAIL_LABELS = {
  activeProfile: 'Active Profile',
  workspaceRoot: 'Workspace Root',
  autoTestWorktree: 'Auto-Test Worktree',
  isolatedWorktree: 'Isolated Worktree',
  diffApproval: 'Diff Approval',
  signedHead: 'Signed HEAD',
  webauthnMode: 'WebAuthn Mode',
  mutations: 'Mutations',
  allowedExts: 'Allowed Exts',
  enrolledKeys: 'Enrolled Keys',
  protocolVersion: 'Protocol Version',
} as const;

export function formatWorkspacePathDisplay(fullPath: string): string {
  const trimmed = fullPath.trim();
  if (trimmed.length <= 28) return trimmed || '—';
  const parts = trimmed.split('/').filter(Boolean);
  if (parts.length >= 2) {
    return `…/${parts.slice(-2).join('/')}`;
  }
  return `…${trimmed.slice(-24)}`;
}

export interface StudioGuardrailsView {
  readonly workspacePath: string;
  readonly profileName: string;
  readonly autoTestInWorktree: boolean;
  readonly isolatedWorktree: boolean;
  readonly requireDiffApproval: boolean;
  readonly requireSignedHead: boolean;
  readonly webauthnMode: string;
  readonly allowMutations: boolean;
  readonly allowedExtensions?: readonly string[];
  readonly enrolledKeys: number;
  readonly protocolVersion: number;
}

export interface StudioMetricsView {
  readonly uptimeSecs: number;
  readonly activeSessions: number;
  readonly sseClients: number;
  readonly apiRequestsTotal: number;
  readonly errorsTotal: number;
  readonly activeProfile: string;
  readonly watchLive: boolean;
  readonly micLive: boolean;
  readonly frameTelemetry: string;
}

export interface StudioShellCallbacks {
  readonly onWorkspaceChange?: (tab: StudioWorkspaceTab) => void;
  readonly onThemeChange?: (theme: StudioThemeKind) => void;
  readonly onRetryConnection?: () => void;
  readonly onStartWatch?: (opts?: { readonly enableMic?: boolean }) => void;
  readonly onRecordWatchEvent?: (eventType: string, note: string) => void;
  readonly onStopAndReview: () => void;
  readonly onPanicDiscard: () => void;
  readonly onToggleMuteMic?: () => void;
  readonly onScrubTimeMs?: (tMs: number) => void;
  readonly onSubmitExplain?: (input: ExplainFormInput) => void;
  readonly onTranscribeVoiceFile?: (file: File) => void;
  readonly onSubmitQuestionAnswer?: (answer: string) => void;
  readonly onSelectSession?: (canonicalId: string) => void;
  readonly onDeleteSession?: (canonicalId: string) => void;
  readonly onRefreshSessions?: () => void;
  readonly onRefreshUndo?: (after?: string) => void;
  readonly onRestoreBackup?: (entry: UndoRecord) => void;
  readonly onRefreshJobs?: () => void;
  readonly onCancelJob?: (operationId: string) => void;
  readonly onStageRepair?: () => void;
  readonly onStageRepairForm?: (input: StageRepairFormInput) => void;
  readonly onCheckin?: (action: 'extend' | 'proceed' | 'cancel', extraSecs?: number) => void;
  readonly onApproveDiff: (patchSha256: string, warningAck: boolean, typedPhrase: string, generation?: number) => void;
  readonly onRejectDiff: () => void;
  readonly onRevertDiff?: () => void;
  readonly onDeploy?: () => void;
  readonly onSwitchProfile?: (workspacePath: string, name?: string) => void;
  readonly onRefreshMetrics?: () => void;
  readonly onConnectSurface?: (input: StudioSurfaceConnectInput) => void;
  readonly onDisconnectSurface?: () => void;
  readonly onCaptureRegion?: (region: { readonly x: number; readonly y: number; readonly w: number; readonly h: number }) => void;
  readonly onClearAttachment?: () => void;
  readonly onSubmitAuthToken?: (token: string) => void;
  readonly onOpenAuthCeremony?: () => void;
  readonly onEnrollKey?: () => void;
  readonly onLock?: () => void;
}

function addKvItem(
  doc: Document,
  grid: HTMLElement,
  key: string,
  value: string,
  opts?: { readonly title?: string; readonly isPath?: boolean }
): void {
  const cell = doc.createElement('div');
  cell.className = 'ww-kv';
  const k = doc.createElement('span');
  k.className = 'ww-kv-k ww-kv-label';
  k.textContent = key;
  const v = doc.createElement('span');
  v.className = opts?.isPath ? 'ww-kv-v ww-path-val' : 'ww-kv-v';
  v.textContent = value;
  if (opts?.title) {
    v.title = opts.title;
  }
  cell.append(k, v);
  grid.appendChild(cell);
}

/**
 * Live Interactive Wingwalk Studio Shell:
 * - 4-slot Global Safety/Mode/Target/Sensor Chrome + quick Watch Me & Theme switcher.
 * - 3-Workspace WAI-ARIA IA (`Cockpit` / `Threads & Diff` / `Project & Guardrails`).
 * - Tab 1: Target status, Explain/Diagnose form + Dissent-First Council Drawer,
 *   Watch Me timeline & causal anomalies, and interactive Select Area trigger/canvas.
 * - Tab 2: Active Sessions list, Stage Repair panel, and full Risk-Tiered T0–T3 Approval Cockpit.
 * - Tab 3: Workspace Profile switcher, Guardrails policy summary, and live Bridge `/api/metrics`.
 */
export class WingwalkStudioShell {
  readonly root: HTMLElement;
  readonly safetyChrome: SafetyChromeBar;
  readonly councilDrawer: DissentFirstCouncilDrawer;
  readonly approvalCockpit: RiskTieredApprovalCockpit;
  readonly gpuViewportSlot: HTMLDivElement;
  readonly scrubberInput: HTMLInputElement;

  private readonly doc: Document;
  private activeWorkspace: StudioWorkspaceTab = 'cockpit';
  private activeTheme: StudioThemeKind = 'dark';
  private selectedSessionId: string | null = null;
  private selectAreaActive = false;

  private readonly panels = new Map<StudioWorkspaceTab, HTMLElement>();
  private readonly tabButtons = new Map<StudioWorkspaceTab, HTMLButtonElement>();

  // Top chrome controls
  private readonly connectionPill: HTMLSpanElement;
  private readonly freshnessEl: HTMLSpanElement;
  private readonly retryConnBtn: HTMLButtonElement;
  private readonly quickWatchBtn: HTMLButtonElement;
  private readonly themeSelect: HTMLSelectElement;
  private readonly bannerEl: HTMLDivElement;
  private readonly bannerTextEl: HTMLSpanElement;
  readonly renderUndo: (page: UndoPage | null, enabled: boolean) => void;
  readonly renderJobs: (jobs: readonly StudioJob[] | null, unavailable?: boolean) => void;
  private readonly authBannerEl: HTMLDivElement;
  private readonly authHintEl: HTMLSpanElement;
  private readonly authTokenInput: HTMLInputElement;
  private readonly mainEl: HTMLElement;

  // Cockpit elements
  private readonly targetKvGrid: HTMLDivElement;
  private readonly explainTitleInput: HTMLInputElement;
  private readonly explainDescInput: HTMLTextAreaElement;
  private readonly explainUrlInput: HTMLInputElement;
  private readonly explainSelectorInput: HTMLInputElement;
  private readonly explainModeSelect: HTMLSelectElement;
  private readonly explainSubmitBtn: HTMLButtonElement;
  private readonly voiceFileInput: HTMLInputElement;
  private readonly voiceTranscribeBtn: HTMLButtonElement;
  private readonly cropBadgeEl: HTMLDivElement;
  private readonly cropBadgeText: HTMLSpanElement;
  private attachedCrop: CapturedRegionAttachment | null = null;
  private readonly lockButton: HTMLButtonElement;
  private readonly watchAttachment: HTMLInputElement;
  private readonly surfaceKindSelect: HTMLSelectElement;
  private readonly surfaceTargetInput: HTMLInputElement;
  private readonly surfaceConnectBtn: HTMLButtonElement;
  private readonly surfaceDisconnectBtn: HTMLButtonElement;
  private readonly surfaceTelemetryEl: HTMLSpanElement;
  private readonly viewportImgEl: HTMLImageElement;
  private readonly marqueeBoxEl: HTMLDivElement;
  private activeFrameBlobUrl: string | null = null;
  private frameNaturalW = 0;
  private frameNaturalH = 0;
  private dragStart: { x: number; y: number } | null = null;
  private activePointerId: number | null = null;
  private readonly watchStatusText: HTMLSpanElement;
  private readonly watchMicCheckbox: HTMLInputElement;
  private readonly watchStartBtn: HTMLButtonElement;
  private readonly watchEventTypeSelect: HTMLSelectElement;
  private readonly watchEventNoteInput: HTMLInputElement;
  private readonly watchEventBtn: HTMLButtonElement;
  private readonly watchStopBtn: HTMLButtonElement;
  private readonly watchDiscardBtn: HTMLButtonElement;
  private readonly scrubberReadoutEl: HTMLSpanElement;
  private readonly watchListEl: HTMLUListElement;
  private watchItemsCache: readonly StudioWatchItem[] = [];
  private activeScrubIndex = -1;
  private readonly selectAreaBtn: HTMLButtonElement;
  private readonly selectAreaReadout: HTMLDivElement;

  // Threads & Diff elements
  private readonly sessionsListEl: HTMLUListElement;
  private readonly stageSessionLabel: HTMLSpanElement;
  private readonly stageFilePathInput: HTMLInputElement;
  private readonly stageFileContentInput: HTMLTextAreaElement;
  private readonly stageSubmitBtn: HTMLButtonElement;
  private readonly stageHelperEl: HTMLParagraphElement;
  private readonly approvalEmptyEl: HTMLDivElement;

  // Project & Guardrails elements
  private readonly profilePathInput: HTMLInputElement;
  private readonly profileNameInput: HTMLInputElement;
  private readonly guardrailsKvGrid: HTMLDivElement;
  private readonly detectedClisEl: HTMLDivElement;
  private detectedClisCache: readonly string[] = [];
  private readonly metricsKvGrid: HTMLDivElement;

  constructor(doc: Document, callbacks: StudioShellCallbacks) {
    this.doc = doc;
    function element<K extends keyof HTMLElementTagNameMap>(tag: K, className: string, text?: string) {
      const node = doc.createElement(tag);
      node.className = className;
      if (text !== undefined) node.textContent = text;
      return node;
    }

    const shell = element('div', 'ww-studio-shell');
    shell.dataset['wingwalkStudio'] = '2';

    // --- Header + Global 4-Slot Safety Chrome ---
    const header = element('header', 'ww-studio-header');

    const topbar = element('div', 'ww-studio-topbar');

    const brand = element('div', 'ww-studio-brand');
    const title = element('h1', 'ww-studio-title', 'Wingwalk Studio');
    this.connectionPill = element('span', 'ww-slot');
    this.connectionPill.dataset['testid'] = 'connection-status';
    this.connectionPill.textContent = 'Connecting…';
    this.freshnessEl = element('span', 'ww-freshness');
    this.freshnessEl.dataset['testid'] = 'freshness-status';
    this.freshnessEl.textContent = 'Not synced yet';
    this.retryConnBtn = element('button', 'ww-btn ghost');
    this.retryConnBtn.type = 'button';
    this.retryConnBtn.dataset['testid'] = 'retry-connection-btn';
    this.retryConnBtn.textContent = 'Retry';
    this.retryConnBtn.hidden = true;
    this.retryConnBtn.addEventListener('click', () => callbacks.onRetryConnection?.());
    brand.append(title, this.connectionPill, this.freshnessEl, this.retryConnBtn);

    const controls = element('div', 'ww-studio-controls');

    this.quickWatchBtn = element('button', 'ww-btn primary');
    this.quickWatchBtn.type = 'button';
    this.quickWatchBtn.dataset['testid'] = 'chrome-watch-btn';
    this.quickWatchBtn.textContent = 'Watch Me';
    this.quickWatchBtn.addEventListener('click', () =>
      callbacks.onStartWatch?.({ enableMic: Boolean(this.watchMicCheckbox?.checked) })
    );

    const themeLabel = element('label', 'ww-muted', 'Theme');
    themeLabel.htmlFor = 'ww-theme-select';

    this.themeSelect = doc.createElement('select');
    this.themeSelect.id = 'ww-theme-select';
    this.themeSelect.className = 'ww-select ww-select-inline';
    this.themeSelect.setAttribute('aria-label', 'Color theme');
    for (const [val, lbl] of [
      ['dark', 'Dark'],
      ['light', 'Light'],
      ['high-contrast', 'High Contrast'],
    ] as const) {
      const opt = doc.createElement('option');
      opt.value = val;
      opt.textContent = lbl;
      this.themeSelect.appendChild(opt);
    }
    this.themeSelect.addEventListener('change', () => {
      const next = this.themeSelect.value as StudioThemeKind;
      this.setTheme(next);
      callbacks.onThemeChange?.(next);
    });

    this.lockButton = element('button', 'ww-btn', 'Lock');
    this.lockButton.hidden = true;
    this.lockButton.addEventListener('click', () => callbacks.onLock?.());
    controls.append(this.quickWatchBtn, themeLabel, this.themeSelect, this.lockButton);
    topbar.append(brand, controls);

    this.safetyChrome = new SafetyChromeBar(doc, {
      onStopAndReview: callbacks.onStopAndReview,
      onPanicDiscard: callbacks.onPanicDiscard,
      ...(callbacks.onToggleMuteMic ? { onToggleMuteMic: callbacks.onToggleMuteMic } : {}),
    });

    // Live feedback banner
    this.bannerEl = element('div', 'ww-banner');
    this.bannerEl.setAttribute('role', 'status');
    this.bannerEl.setAttribute('aria-live', 'polite');
    this.bannerEl.hidden = true;
    this.bannerTextEl = doc.createElement('span');
    this.bannerEl.appendChild(this.bannerTextEl);

    // Optional Auth Unlock bar (shown cleanly on HTTP 401)
    this.authBannerEl = element('div', 'ww-banner warn ww-auth-banner');
    this.authBannerEl.hidden = true;
    const authRow = element('form', 'ww-auth-row');
    const authMsg = doc.createElement('span');
    authMsg.textContent = 'Bridge authentication required:';
    this.authHintEl = element('span', 'ww-auth-hint');
    this.authHintEl.hidden = true;
    this.authTokenInput = element('input', 'ww-input');
    this.authTokenInput.type = 'password';
    this.authTokenInput.placeholder = 'Paste session/bridge bearer token…';
    this.authTokenInput.setAttribute('aria-label', 'Bridge bearer token');
    const authSubmit = element('button', 'ww-btn primary', 'Connect Token');
    authSubmit.type = 'submit';
    const authCeremonyBtn = element('button', 'ww-btn', 'WebAuthn Unlock');
    authCeremonyBtn.type = 'button';
    authCeremonyBtn.addEventListener('click', () => callbacks.onOpenAuthCeremony?.());
    authRow.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = this.authTokenInput.value.trim();
      if (!val) return;
      this.authTokenInput.value = '';
      callbacks.onSubmitAuthToken?.(val);
    });
    const enroll = element('button', 'ww-btn', 'Enroll security key');
    enroll.type = 'button';
    enroll.addEventListener('click', () => callbacks.onEnrollKey?.());
    authRow.append(authMsg, this.authTokenInput, authSubmit, authCeremonyBtn, enroll);
    this.authBannerEl.append(authRow, this.authHintEl);

    const activity = element('details', 'ww-jobs');
    const summary = element('summary', 'ww-jobs-heading');
    summary.setAttribute('aria-live', 'polite');
    const refresh = element('button', 'ww-btn ghost', 'Refresh jobs');
    refresh.addEventListener('click', () => callbacks.onRefreshJobs?.());
    const list = element('ul', 'ww-job-list');
    const loadHistory = element('button', 'ww-btn ghost', 'Load undo history');
    loadHistory.addEventListener('click', () => callbacks.onRefreshUndo?.());
    const history = element('ul', 'ww-job-list');
    const older = element('button', 'ww-btn ghost', 'Older backups');
    older.hidden = true;
    let next: string | null = null;
    older.addEventListener('click', () => { if (next) callbacks.onRefreshUndo?.(next); });
    this.renderUndo = (page, enabled) => {
      history.replaceChildren();
      next = page?.next ?? null;
      older.hidden = !next;
      loadHistory.textContent = page ? 'Latest undo history' : 'Load undo history';
      if (!page) return;
      if (!page.backups.length) history.append(element('li', 'ww-muted', 'No applied backups in this project.'));
      for (const entry of page.backups) {
        const row = element('li', 'ww-job');
        const info = element('div', 'ww-job-info');
        info.append(element('strong', 'ww-job-title', entry.canonicalId),
          element('small', 'ww-muted', [new Date(entry.createdAtMs).toLocaleString(),
            'Generation ' + entry.generation, entry.fileCount + ' file(s)', entry.backupId].join(' · ')));
        const restore = element('button', 'ww-btn', 'Review undo');
        restore.disabled = !enabled;
        const review = element('span', 'ww-job-warning',
          'Restore the previous files for this backup. Later edits will block undo. ');
        const cancel = element('button', 'ww-btn ghost', 'Cancel');
        const reset = () => {
          review.remove();
          restore.textContent = 'Review undo';
        };
        cancel.addEventListener('click', reset);
        review.append(cancel);
        restore.addEventListener('click', () => {
          if (review.parentNode) {
            reset();
            callbacks.onRestoreBackup?.(entry);
            return;
          }
          restore.textContent = 'Confirm undo';
          info.append(review);
        });
        row.append(info, restore);
        history.appendChild(row);
      }
    };
    activity.append(summary, list, refresh, loadHistory, history, older);
    activity.hidden = true;
    header.append(topbar, this.safetyChrome.root, this.authBannerEl, this.bannerEl, activity);

    let needsAttention = false;
    this.renderJobs = (jobs, unavailable = false) => {
      activity.hidden = !jobs;
      list.replaceChildren();
      if (!jobs) {
        this.renderUndo(null, false);
        summary.textContent = '';
        needsAttention = activity.open = false;
        return;
      }
      const priority = (job: StudioJob) => {
        if (job.state === 'running' || job.state === 'cancelling') return 0;
        if (job.state === 'uncertain' || (job.state === 'interrupted' && job.phase !== 'reviewed')) return 1;
        return 2;
      };
      const active = jobs.filter(job => priority(job) === 0).length;
      const review = jobs.filter(job => priority(job) === 1).length;
      const attention = active + review > 0 || unavailable;
      if (attention && !needsAttention) activity.open = true;
      needsAttention = attention;
      summary.textContent = unavailable
        ? 'Job status unavailable. Refresh before retrying.'
        : `Jobs & undo · ${active} active · ${review} to review · ${jobs.length} recent`;
      for (const job of [...jobs].sort((a, b) => priority(a) - priority(b) || b.updatedAtMs - a.updatedAtMs)) {
        const row = element('li', 'ww-job');
        const info = element('div', 'ww-job-info');
        info.append(element('strong', 'ww-job-title',
          [job.kind, job.state, ...(priority(job) === 0 ? [job.phase] : [])].join(' · ')));
        if (job.phase === 'reviewed' && job.operatorOutcome && job.evidenceSha256) {
          info.append(element('span', 'ww-muted',
            'Operator review · ' + job.operatorOutcome + ' · Evidence SHA-256 ' + job.evidenceSha256));
        } else if (job.phase === 'not-started') {
          info.append(element('span', 'ww-muted', 'Command did not start. A new attempt requires fresh approval.'));
        } else if (job.state === 'uncertain') {
          info.append(element('span', 'ww-job-warning', 'Check the target and history before trying again.'));
          if (job.actionSha256) info.append(element('small', 'ww-muted', 'Action SHA-256 ' + job.actionSha256));
        } else if (job.state === 'interrupted') {
          info.append(element('span', 'ww-job-warning', 'Review the session before starting a new job.'));
        }
        info.append(element('small', 'ww-muted',
          [new Date(job.updatedAtMs).toLocaleString(), job.canonicalId, job.operationId].filter(Boolean).join(' · ')));
        row.appendChild(info);
        if (job.state === 'running' && job.cancellable && !unavailable) {
          const cancel = element('button', 'ww-btn', 'Cancel');
          cancel.setAttribute('aria-label', `Cancel ${job.kind} ${job.operationId}`);
          cancel.addEventListener('click', () => {
            cancel.disabled = true;
            callbacks.onCancelJob?.(job.operationId);
          });
          row.appendChild(cancel);
        }
        list.appendChild(row);
      }
    };

    // --- 3-Workspace WAI-ARIA Tablist ---
    const nav = element('nav', 'ww-tablist');
    nav.setAttribute('role', 'tablist');
    nav.setAttribute('aria-label', 'Wingwalk Studio Workspaces');
    for (const ws of STUDIO_WORKSPACES) {
      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.id = `ww-tab-${ws.id}`;
      btn.className = 'ww-tab';
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-controls', `ww-panel-${ws.id}`);
      btn.textContent = ws.label;
      btn.addEventListener('click', () => {
        this.setWorkspace(ws.id);
        callbacks.onWorkspaceChange?.(ws.id);
      });
      btn.addEventListener('keydown', (e) => {
        const next = nextWorkspaceTabForKey(ws.id, e.key);
        if (!next) return;
        e.preventDefault();
        this.setWorkspace(next);
        this.tabButtons.get(next)?.focus();
        callbacks.onWorkspaceChange?.(next);
      });
      this.tabButtons.set(ws.id, btn);
      nav.appendChild(btn);
    }

    // --- Workspace 1: Cockpit ---
    const cockpitPanel = doc.createElement('section');
    cockpitPanel.id = 'ww-panel-cockpit';
    cockpitPanel.className = 'ww-tabpanel';
    cockpitPanel.setAttribute('role', 'tabpanel');
    cockpitPanel.setAttribute('aria-labelledby', 'ww-tab-cockpit');

    const targetCard = element('div', 'ww-card');
    const targetHead = element('div', 'ww-card-head');
    const targetTitle = element('h2', 'ww-card-title', 'Live Target Status');
    targetHead.appendChild(targetTitle);
    this.targetKvGrid = element('div', 'ww-kv-grid');
    targetCard.append(targetHead, this.targetKvGrid);

    const cockpitGrid = element('div', 'ww-grid-2');

    const cockpitLeft = element('div', 'ww-col');

    // Quick Explain / Diagnose Form
    const explainCard = element('div', 'ww-card');
    const explainTitle = element('h2', 'ww-card-title', 'Explain / Diagnose with Council');

    const explainForm = element('form', 'ww-form');
    explainForm.dataset['testid'] = 'explain-form';

    const titleLbl = element('label', 'ww-label', 'Problem headline');
    this.explainTitleInput = element('input', 'ww-input');
    this.explainTitleInput.type = 'text';
    this.explainTitleInput.placeholder = 'e.g. Barometric altitude mismatch on dashboard';
    this.explainTitleInput.required = true;
    titleLbl.appendChild(this.explainTitleInput);

    const descLbl = element('label', 'ww-label', 'What happened? (symptoms, expected behavior)');
    this.explainDescInput = element('textarea', 'ww-textarea');
    this.explainDescInput.placeholder = 'Describe the bug, slow interaction, or layout anomaly…';
    this.explainDescInput.required = true;
    descLbl.appendChild(this.explainDescInput);

    const metaRow = element('div', 'ww-form-row');

    const urlLbl = element('label', 'ww-label', 'Target URL / Route (optional)');
    this.explainUrlInput = element('input', 'ww-input');
    this.explainUrlInput.type = 'text';
    this.explainUrlInput.placeholder = '/dashboard';
    urlLbl.appendChild(this.explainUrlInput);

    const selLbl = element('label', 'ww-label', 'CSS Selector / Element (optional)');
    this.explainSelectorInput = element('input', 'ww-input');
    this.explainSelectorInput.type = 'text';
    this.explainSelectorInput.placeholder = '#altitude-readout';
    selLbl.appendChild(this.explainSelectorInput);

    metaRow.append(urlLbl, selLbl);

    const submitRow = element('div', 'ww-actions-row');

    const modeLbl = element('label', 'ww-muted');
    modeLbl.htmlFor = 'ww-deliberation-mode';
    modeLbl.textContent = 'Deliberation';

    this.explainModeSelect = doc.createElement('select');
    this.explainModeSelect.id = 'ww-deliberation-mode';
    this.explainModeSelect.className = 'ww-select ww-select-inline';
    for (const [val, lbl] of [
      ['collaborate', 'Collaborate (Council)'],
      ['murderboard', 'Murderboard (Adversarial)'],
      ['parallel', 'Parallel (Fast)'],
    ] as const) {
      const opt = doc.createElement('option');
      opt.value = val;
      opt.textContent = lbl;
      this.explainModeSelect.appendChild(opt);
    }

    this.explainSubmitBtn = element('button', 'ww-btn primary');
    this.explainSubmitBtn.type = 'submit';
    this.explainSubmitBtn.dataset['testid'] = 'explain-submit-btn';
    this.explainSubmitBtn.textContent = 'Explain / Diagnose';

    this.cropBadgeEl = element('div', 'ww-crop-badge');
    this.cropBadgeEl.dataset['testid'] = 'explain-crop-badge';
    this.cropBadgeEl.hidden = true;
    this.cropBadgeText = element('span', 'ww-mono');
    const clearCropBtn = element('button', 'ww-btn ghost', 'Clear');
    clearCropBtn.type = 'button';
    clearCropBtn.addEventListener('click', () => {
      this.setCapturedRegionAttachment(null);
      callbacks.onClearAttachment?.();
    });
    this.cropBadgeEl.append(this.cropBadgeText, clearCropBtn);

    // On-device Voice STT upload row (POST /api/media/upload -> POST /api/voice/transcribe)
    const voiceRow = element('div', 'ww-voice-row');
    this.voiceFileInput = doc.createElement('input');
    this.voiceFileInput.type = 'file';
    this.voiceFileInput.accept = 'audio/wav,.wav';
    this.voiceFileInput.className = 'ww-file-input';
    this.voiceFileInput.dataset['testid'] = 'voice-file-input';
    this.voiceFileInput.setAttribute('aria-label', 'Upload WAV narration for on-device speech recognition');
    this.voiceTranscribeBtn = element('button', 'ww-btn ghost');
    this.voiceTranscribeBtn.type = 'button';
    this.voiceTranscribeBtn.dataset['testid'] = 'voice-transcribe-btn';
    this.voiceTranscribeBtn.textContent = 'Transcribe WAV (On-Device)';
    this.voiceTranscribeBtn.disabled = true;
    this.voiceFileInput.addEventListener('change', () => {
      const hasFile = Boolean(this.voiceFileInput.files && this.voiceFileInput.files.length > 0);
      this.voiceTranscribeBtn.disabled = !hasFile;
    });
    this.voiceTranscribeBtn.addEventListener('click', () => {
      const file = this.voiceFileInput.files?.[0];
      if (file) callbacks.onTranscribeVoiceFile?.(file);
    });
    voiceRow.append(this.voiceFileInput, this.voiceTranscribeBtn);

    submitRow.append(modeLbl, this.explainModeSelect, this.explainSubmitBtn);
    const watchLabel = element('label', 'ww-checkbox-row');
    this.watchAttachment = doc.createElement('input');
    this.watchAttachment.type = 'checkbox';
    this.watchAttachment.disabled = true;
    watchLabel.append(this.watchAttachment, ' Attach last reviewed Watch session');
    explainForm.append(titleLbl, descLbl, voiceRow, metaRow, this.cropBadgeEl, watchLabel, submitRow);
    explainForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const t = this.explainTitleInput.value.trim();
      const d = this.explainDescInput.value.trim();
      if (!t && !d) return;
      const targetUrl = this.explainUrlInput.value.trim();
      const selector = this.explainSelectorInput.value.trim();
      callbacks.onSubmitExplain?.({
        title: t || d.slice(0, 64),
        includeWatch: this.watchAttachment.checked,
        description: d || t,
        ...(targetUrl ? { targetUrl } : {}),
        ...(selector ? { selector } : {}),
        deliberation: this.explainModeSelect.value as DeliberationMode,
        ...(this.attachedCrop ? { attachment: this.attachedCrop } : {}),
      });
      this.watchAttachment.checked = false;
    });

    explainCard.append(explainTitle, explainForm);

    // Dissent-First Council Drawer (inline region right below Explain form in Cockpit)
    this.councilDrawer = new DissentFirstCouncilDrawer(doc, {
      role: 'region',
      ...(callbacks.onSubmitQuestionAnswer
        ? { onSubmitQuestionAnswer: callbacks.onSubmitQuestionAnswer }
        : {}),
      ...(callbacks.onStageRepair ? { onStageRepair: callbacks.onStageRepair } : {}),
      ...(callbacks.onCheckin ? { onCheckin: callbacks.onCheckin } : {}),
    });

    cockpitLeft.append(explainCard, this.councilDrawer.root);

    const cockpitRight = element('div', 'ww-col');

    // Live Surface Bar + Native GPU Viewport Slot & Select Area Marquee
    const selectCard = element('div', 'ww-card');
    const selectHead = element('div', 'ww-card-head');
    const selectTitle = element('h2', 'ww-card-title', 'Live Surface Viewport & Select Area');
    this.selectAreaBtn = element('button', 'ww-btn');
    this.selectAreaBtn.type = 'button';
    this.selectAreaBtn.dataset['testid'] = 'select-area-btn';
    this.selectAreaBtn.textContent = 'Select Area';
    this.selectAreaBtn.disabled = true;
    this.selectAreaBtn.title = 'Connect a live surface to select a region';
    this.selectAreaBtn.addEventListener('click', () => this.toggleSelectArea());
    selectHead.append(selectTitle, this.selectAreaBtn);

    const surfaceBar = element('form', 'ww-surface-bar');
    surfaceBar.dataset['testid'] = 'surface-bar';

    this.surfaceKindSelect = element('select', 'ww-select ww-select-inline');
    this.surfaceKindSelect.dataset['testid'] = 'surface-kind-select';
    this.surfaceKindSelect.setAttribute('aria-label', 'Target surface type');
    for (const [val, lbl] of [
      ['screen', 'Local Screen'],
      ['browser', 'Browser'],
      ['ssh_pty', 'SSH screen'],
      ['device', 'Device video'],
    ] as const) {
      const opt = doc.createElement('option');
      opt.value = val;
      opt.textContent = lbl;
      this.surfaceKindSelect.appendChild(opt);
    }

    this.surfaceTargetInput = element('input', 'ww-input ww-surface-target');
    this.surfaceTargetInput.type = 'text';
    this.surfaceTargetInput.dataset['testid'] = 'surface-target-input';
    this.surfaceTargetInput.placeholder = 'Optional screen label';
    this.surfaceKindSelect.addEventListener('change', () => {
      this.surfaceTargetInput.value = '';
      const kind = this.surfaceKindSelect.value;
      this.surfaceTargetInput.required = kind === 'ssh_pty' || kind === 'device';
      this.surfaceTargetInput.placeholder = kind === 'ssh_pty' ? 'Configured user@host:port'
        : kind === 'device' ? 'Configured fragmented MP4 URL'
        : kind === 'browser' ? 'Browser URL' : 'Optional screen label';
    });
    this.surfaceTargetInput.setAttribute('aria-label', 'Target surface address or label');

    this.surfaceConnectBtn = element('button', 'ww-btn primary');
    this.surfaceConnectBtn.type = 'submit';
    this.surfaceConnectBtn.dataset['testid'] = 'surface-connect-btn';
    this.surfaceConnectBtn.textContent = 'Connect';

    this.surfaceDisconnectBtn = element('button', 'ww-btn ghost');
    this.surfaceDisconnectBtn.type = 'button';
    this.surfaceDisconnectBtn.dataset['testid'] = 'surface-disconnect-btn';
    this.surfaceDisconnectBtn.textContent = 'Disconnect';
    this.surfaceDisconnectBtn.disabled = true;
    this.surfaceDisconnectBtn.addEventListener('click', () => callbacks.onDisconnectSurface?.());

    this.surfaceTelemetryEl = element('span', 'ww-slot ww-mono');
    this.surfaceTelemetryEl.dataset['testid'] = 'surface-telemetry';
    this.surfaceTelemetryEl.textContent = 'Disconnected';

    surfaceBar.addEventListener('submit', (e) => {
      e.preventDefault();
      callbacks.onConnectSurface?.({
        kind: this.surfaceKindSelect.value as StudioSurfaceKind,
        target: this.surfaceTargetInput.value.trim(),
      });
    });
    surfaceBar.append(
      this.surfaceKindSelect,
      this.surfaceTargetInput,
      this.surfaceConnectBtn,
      this.surfaceDisconnectBtn,
      this.surfaceTelemetryEl
    );

    this.gpuViewportSlot = element('div', 'ww-viewport-stage');
    this.gpuViewportSlot.dataset['wwNativeViewport'] = 'wingwalk-gpu';
    this.gpuViewportSlot.setAttribute('aria-label', 'Native hardware-accelerated viewport');
    this.gpuViewportSlot.tabIndex = 0;

    this.viewportImgEl = element('img', 'ww-viewport-img');
    this.viewportImgEl.alt = 'Live target surface frame';
    this.viewportImgEl.hidden = true;

    this.marqueeBoxEl = element('div', 'ww-marquee-box');
    this.marqueeBoxEl.hidden = true;

    const stageHint = element('div', 'ww-muted');
    stageHint.textContent =
      'Connect a surface to stream frames, or click "Select Area" and drag inside the viewport to capture a region into Explain.';

    this.selectAreaReadout = element('div', 'ww-mono', 'No region selected yet (Cmd/Ctrl+Shift+S)');

    this.gpuViewportSlot.append(
      surfaceBar,
      this.viewportImgEl,
      this.marqueeBoxEl,
      stageHint,
      this.selectAreaReadout
    );

    const releaseDragPointer = () => {
      if (
        this.activePointerId !== null &&
        typeof this.gpuViewportSlot.releasePointerCapture === 'function'
      ) {
        try {
          this.gpuViewportSlot.releasePointerCapture(this.activePointerId);
        } catch {
          // Pointer already released
        }
      }
      this.activePointerId = null;
    };

    const finalizeCaptureRegion = (x: number, y: number, w: number, h: number) => {
      if (!this.selectAreaActive) return;
      this.selectAreaActive = false;
      this.dragStart = null;
      releaseDragPointer();
      this.marqueeBoxEl.hidden = true;
      this.gpuViewportSlot.classList.remove('selecting');
      this.selectAreaBtn.textContent = 'Select Area';

      const stageRect = this.gpuViewportSlot.getBoundingClientRect();
      const hasLiveImg =
        !this.viewportImgEl.hidden &&
        typeof this.viewportImgEl.getBoundingClientRect === 'function';
      const imgRect = hasLiveImg ? this.viewportImgEl.getBoundingClientRect() : null;
      const natW = this.viewportImgEl.naturalWidth || this.frameNaturalW;
      const natH = this.viewportImgEl.naturalHeight || this.frameNaturalH;
      const mapped = mapViewportRectToFrame(
        { x, y, w, h },
        {
          left: stageRect.left ?? 0,
          top: stageRect.top ?? 0,
          width: stageRect.width ?? 0,
          height: stageRect.height ?? 0,
        },
        imgRect
          ? {
              left: imgRect.left ?? 0,
              top: imgRect.top ?? 0,
              width: imgRect.width ?? 0,
              height: imgRect.height ?? 0,
            }
          : null,
        natW,
        natH
      );

      const rectSummary = `region(${mapped.x}, ${mapped.y}, ${mapped.w}x${mapped.h})`;
      this.selectAreaReadout.textContent = `Captured ${rectSummary}`;
      if (!this.explainSelectorInput.value.trim()) {
        this.explainSelectorInput.value = `[data-ww-capture="${rectSummary}"]`;
      }
      if (!this.explainTitleInput.value.trim()) {
        this.explainTitleInput.value = `Inspect captured area ${rectSummary}`;
      }
      callbacks.onCaptureRegion?.(mapped);
    };

    this.gpuViewportSlot.addEventListener('pointerdown', (e) => {
      if (!this.selectAreaActive) return;
      const targetEl = e.target as HTMLElement | null;
      if (targetEl && typeof targetEl.closest === 'function' && targetEl.closest('form')) return;
      if (typeof this.gpuViewportSlot.setPointerCapture === 'function') {
        try {
          this.gpuViewportSlot.setPointerCapture(e.pointerId);
          this.activePointerId = e.pointerId;
        } catch {
          // Synthetic pointer events may not be capturable
        }
      }
      const rect = this.gpuViewportSlot.getBoundingClientRect();
      const sx = Math.max(0, e.clientX - rect.left);
      const sy = Math.max(0, e.clientY - rect.top);
      this.dragStart = { x: sx, y: sy };
      this.marqueeBoxEl.hidden = false;
      this.marqueeBoxEl.style.left = `${sx}px`;
      this.marqueeBoxEl.style.top = `${sy}px`;
      this.marqueeBoxEl.style.width = '0px';
      this.marqueeBoxEl.style.height = '0px';
    });
    this.gpuViewportSlot.addEventListener('pointermove', (e) => {
      if (!this.selectAreaActive || !this.dragStart) return;
      const rect = this.gpuViewportSlot.getBoundingClientRect();
      const cx = Math.max(0, e.clientX - rect.left);
      const cy = Math.max(0, e.clientY - rect.top);
      const lx = Math.min(this.dragStart.x, cx);
      const ly = Math.min(this.dragStart.y, cy);
      const lw = Math.abs(cx - this.dragStart.x);
      const lh = Math.abs(cy - this.dragStart.y);
      this.marqueeBoxEl.style.left = `${lx}px`;
      this.marqueeBoxEl.style.top = `${ly}px`;
      this.marqueeBoxEl.style.width = `${lw}px`;
      this.marqueeBoxEl.style.height = `${lh}px`;
    });
    this.gpuViewportSlot.addEventListener('pointerup', (e) => {
      if (!this.selectAreaActive || !this.dragStart) return;
      const rect = this.gpuViewportSlot.getBoundingClientRect();
      const cx = Math.max(0, e.clientX - rect.left);
      const cy = Math.max(0, e.clientY - rect.top);
      const lx = Math.min(this.dragStart.x, cx);
      const ly = Math.min(this.dragStart.y, cy);
      const lw = Math.abs(cx - this.dragStart.x);
      const lh = Math.abs(cy - this.dragStart.y);
      finalizeCaptureRegion(lx, ly, lw >= 8 ? lw : 320, lh >= 8 ? lh : 180);
    });
    this.gpuViewportSlot.addEventListener('pointercancel', () => {
      this.dragStart = null;
      this.marqueeBoxEl.hidden = true;
      releaseDragPointer();
    });
    this.gpuViewportSlot.addEventListener('click', (e) => {
      if (!this.selectAreaActive || this.dragStart) return;
      const targetEl = e.target as HTMLElement | null;
      if (targetEl && typeof targetEl.closest === 'function' && targetEl.closest('form')) return;
      const rect = this.gpuViewportSlot.getBoundingClientRect();
      finalizeCaptureRegion(
        Math.max(0, e.clientX - rect.left),
        Math.max(0, e.clientY - rect.top),
        320,
        180
      );
    });
    this.gpuViewportSlot.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        finalizeCaptureRegion(48, 36, 320, 180);
      } else if (e.key === 'Escape' && this.selectAreaActive) {
        this.toggleSelectArea(false);
      }
    });

    selectCard.append(selectHead, this.gpuViewportSlot);

    // Live Watch Me Timeline & Causal Anomalies
    const watchCard = element('div', 'ww-card');
    const watchHead = element('div', 'ww-card-head');
    const watchTitle = element('h2', 'ww-card-title', 'Watch Me Timeline & Causal Anomalies');
    this.watchStatusText = element('span', 'ww-slot', 'Idle');
    watchHead.append(watchTitle, this.watchStatusText);

    const watchActions = element('div', 'ww-actions-row');

    const watchMicLabel = element('label', 'ww-checkbox-row');
    this.watchMicCheckbox = doc.createElement('input');
    this.watchMicCheckbox.type = 'checkbox';
    this.watchMicCheckbox.checked = false; // Fail-closed default: mic off unless explicitly opted in
    this.watchMicCheckbox.dataset['testid'] = 'watch-mic-checkbox';
    const watchMicTxt = doc.createElement('span');
    watchMicTxt.textContent = 'Include Mic';
    watchMicLabel.append(this.watchMicCheckbox, watchMicTxt);

    this.watchStartBtn = element('button', 'ww-btn primary');
    this.watchStartBtn.type = 'button';
    this.watchStartBtn.dataset['testid'] = 'watch-start-btn';
    this.watchStartBtn.textContent = 'Start Watch Me';
    this.watchStartBtn.addEventListener('click', () =>
      callbacks.onStartWatch?.({ enableMic: this.watchMicCheckbox.checked })
    );

    this.watchStopBtn = element('button', 'ww-btn warn');
    this.watchStopBtn.type = 'button';
    this.watchStopBtn.dataset['testid'] = 'watch-stop-btn';
    this.watchStopBtn.textContent = 'Stop & Review';
    this.watchStopBtn.disabled = true;
    this.watchStopBtn.addEventListener('click', () => callbacks.onStopAndReview());

    this.watchDiscardBtn = element('button', 'ww-btn danger');
    this.watchDiscardBtn.type = 'button';
    this.watchDiscardBtn.dataset['testid'] = 'watch-discard-btn';
    this.watchDiscardBtn.textContent = 'Panic Discard';
    this.watchDiscardBtn.disabled = true;
    this.watchDiscardBtn.addEventListener('click', () => callbacks.onPanicDiscard());

    watchActions.append(
      this.watchStartBtn,
      watchMicLabel,
      this.watchStopBtn,
      this.watchDiscardBtn
    );

    const watchEventForm = element('form', 'ww-surface-bar');
    this.watchEventTypeSelect = element('select', 'ww-select ww-select-inline');
    this.watchEventTypeSelect.setAttribute('aria-label', 'Watch event type');
    for (const [val, lbl] of [
      ['pointer_click', 'Click'],
      ['app_log', 'App Log'],
      ['frame_spike', 'Frame Spike'],
      ['scroll', 'Scroll'],
      ['route_change', 'Route Change'],
    ] as const) {
      const opt = doc.createElement('option');
      opt.value = val;
      opt.textContent = lbl;
      this.watchEventTypeSelect.appendChild(opt);
    }
    this.watchEventNoteInput = element('input', 'ww-input ww-surface-target');
    this.watchEventNoteInput.type = 'text';
    this.watchEventNoteInput.dataset['testid'] = 'watch-event-note';
    this.watchEventNoteInput.placeholder = 'Optional event note (e.g. Save button stalled)…';
    this.watchEventNoteInput.setAttribute('aria-label', 'Watch event note');

    this.watchEventBtn = element('button', 'ww-btn');
    this.watchEventBtn.type = 'submit';
    this.watchEventBtn.dataset['testid'] = 'watch-event-btn';
    this.watchEventBtn.textContent = 'Record Event';
    this.watchEventBtn.disabled = true;
    watchEventForm.addEventListener('submit', (e) => {
      e.preventDefault();
      if (this.watchEventBtn.disabled) return;
      const note =
        this.watchEventNoteInput.value.trim() ||
        `Manual ${this.watchEventTypeSelect.value} marker`;
      this.watchEventNoteInput.value = '';
      callbacks.onRecordWatchEvent?.(this.watchEventTypeSelect.value, note);
    });
    watchEventForm.append(this.watchEventTypeSelect, this.watchEventNoteInput, this.watchEventBtn);

    const scrubberRow = element('div', 'ww-scrubber-row');
    this.scrubberInput = element('input', 'ww-scrubber');
    this.scrubberInput.type = 'range';
    this.scrubberInput.min = '0';
    this.scrubberInput.max = '0';
    this.scrubberInput.value = '0';
    this.scrubberInput.disabled = true;
    this.scrubberInput.setAttribute('aria-label', 'Watch Me timeline scrubber');
    this.scrubberReadoutEl = element('span', 'ww-mono ww-muted');
    this.scrubberReadoutEl.dataset['testid'] = 'scrubber-readout';
    this.scrubberReadoutEl.textContent = '0/0';
    this.scrubberInput.addEventListener('input', () => {
      const val = Number(this.scrubberInput.value);
      this.setScrubTimeMs(val);
      callbacks.onScrubTimeMs?.(val);
    });
    scrubberRow.append(this.scrubberInput, this.scrubberReadoutEl);

    this.watchListEl = element('ul', 'ww-list');
    this.watchListEl.setAttribute('aria-label', 'Watch Me causal timeline events');

    watchCard.append(watchHead, watchActions, watchEventForm, scrubberRow, this.watchListEl);
    cockpitRight.append(selectCard, watchCard);

    cockpitGrid.append(cockpitLeft, cockpitRight);
    cockpitPanel.append(targetCard, cockpitGrid);

    // --- Workspace 2: Threads & Diff ---
    const threadsPanel = doc.createElement('section');
    threadsPanel.id = 'ww-panel-threads_diff';
    threadsPanel.className = 'ww-tabpanel';
    threadsPanel.setAttribute('role', 'tabpanel');
    threadsPanel.setAttribute('aria-labelledby', 'ww-tab-threads_diff');

    const threadsGrid = element('div', 'ww-grid-2');

    const threadsLeft = element('div', 'ww-col');

    // Active Sessions Card
    const sessionsCard = element('div', 'ww-card');
    const sessionsHead = element('div', 'ww-card-head');
    const sessionsTitle = element('h2', 'ww-card-title', 'Active Sessions');
    const refreshSessionsBtn = element('button', 'ww-btn', 'Refresh');
    refreshSessionsBtn.type = 'button';
    refreshSessionsBtn.addEventListener('click', () => callbacks.onRefreshSessions?.());
    sessionsHead.append(sessionsTitle, refreshSessionsBtn);

    this.sessionsListEl = element('ul', 'ww-list');
    this.sessionsListEl.setAttribute('aria-label', 'Active diagnostic sessions');
    sessionsCard.append(sessionsHead, this.sessionsListEl);

    // Stage Repair Card
    const stageCard = element('div', 'ww-card');
    const stageHead = element('div', 'ww-card-head');
    const stageTitle = element('h2', 'ww-card-title', 'Stage Worktree Repair');
    this.stageSessionLabel = element('span', 'ww-slot ww-mono', 'No session selected');
    stageHead.append(stageTitle, this.stageSessionLabel);

    const stageForm = element('form', 'ww-form');
    const fpLbl = element('label', 'ww-label', 'Relative file path (required in simulation, leave blank for a live Council plan)');
    this.stageFilePathInput = element('input', 'ww-input');
    this.stageFilePathInput.type = 'text';
    this.stageFilePathInput.placeholder = 'e.g. src/example.rs';
    fpLbl.appendChild(this.stageFilePathInput);

    const fcLbl = element('label', 'ww-label', 'Full replacement contents for a manual edit');
    this.stageFileContentInput = element('textarea', 'ww-textarea ww-mono');
    this.stageFileContentInput.placeholder = 'Optional content staged inside isolated worktree…';
    fcLbl.appendChild(this.stageFileContentInput);

    this.stageSubmitBtn = element('button', 'ww-btn warn');
    this.stageSubmitBtn.type = 'submit';
    this.stageSubmitBtn.dataset['testid'] = 'stage-repair-btn';
    this.stageSubmitBtn.textContent = 'Stage Repair';
    this.stageSubmitBtn.disabled = true;
    this.stageSubmitBtn.setAttribute('aria-disabled', 'true');

    this.stageHelperEl = element('p', 'ww-muted ww-stage-helper');
    this.stageHelperEl.dataset['testid'] = 'stage-repair-helper';
    this.stageHelperEl.textContent = 'Select or run an Explain session first';

    stageForm.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!this.selectedSessionId) return;
      const filePath = this.stageFilePathInput.value.trim();
      const fileContent = this.stageFileContentInput.value;
      if (callbacks.onStageRepairForm) {
        callbacks.onStageRepairForm({
          canonicalId: this.selectedSessionId,
          ...(filePath ? { filePath, fileContent } : {}),
        });
      } else {
        callbacks.onStageRepair?.();
      }
    });
    stageForm.append(fpLbl, fcLbl, this.stageSubmitBtn, this.stageHelperEl);
    stageCard.append(stageHead, stageForm);
    threadsLeft.append(sessionsCard, stageCard);

    // Risk-Tiered T0–T3 Approval Cockpit
    const threadsRight = element('div', 'ww-col');

    this.approvalCockpit = new RiskTieredApprovalCockpit(doc, {
      onApprove: callbacks.onApproveDiff,
      onReject: callbacks.onRejectDiff,
      onMurderboardAckChange: (ack) => {
        this.councilDrawer.setMurderboardAcknowledged(ack);
      },
      ...(callbacks.onRevertDiff ? { onRevert: callbacks.onRevertDiff } : {}),
      ...(callbacks.onDeploy ? { onDeploy: callbacks.onDeploy } : {}),
    });
    this.approvalCockpit.root.hidden = true;

    this.approvalEmptyEl = element('div', 'ww-card');
    const emptyTitle = element('h2', 'ww-card-title', 'Risk-Tiered T0–T3 Approval Cockpit');
    const emptyHint = element('p', 'ww-muted');
    emptyHint.textContent =
      'Select a session and click "Stage Repair" to inspect the exact Myers unified diff, risk flags, and T0–T3 approval gates.';
    this.approvalEmptyEl.append(emptyTitle, emptyHint);

    threadsRight.append(this.approvalEmptyEl, this.approvalCockpit.root);
    threadsGrid.append(threadsLeft, threadsRight);
    threadsPanel.append(threadsGrid);

    // --- Workspace 3: Project & Guardrails ---
    const guardrailsPanel = doc.createElement('section');
    guardrailsPanel.id = 'ww-panel-project_guardrails';
    guardrailsPanel.className = 'ww-tabpanel';
    guardrailsPanel.setAttribute('role', 'tabpanel');
    guardrailsPanel.setAttribute('aria-labelledby', 'ww-tab-project_guardrails');

    const guardrailsGrid = element('div', 'ww-grid-2');

    const profileCard = element('div', 'ww-card');
    const profileTitle = element('h2', 'ww-card-title', 'Workspace Profile Switcher');
    const profileNote = element('p', 'ww-muted');
    profileNote.textContent =
      'Switching workspaces automatically stops all live Watch Me and microphone sensors before rebinding.';

    const profileForm = element('form', 'ww-form');
    profileForm.dataset['testid'] = 'profile-switch-form';

    const wsPathLbl = element('label', 'ww-label', 'Workspace directory path');
    this.profilePathInput = element('input', 'ww-input ww-mono');
    this.profilePathInput.type = 'text';
    this.profilePathInput.placeholder = '/path/to/workspace';
    this.profilePathInput.required = true;
    wsPathLbl.appendChild(this.profilePathInput);

    const wsNameLbl = element('label', 'ww-label', 'Profile label (optional)');
    this.profileNameInput = element('input', 'ww-input');
    this.profileNameInput.type = 'text';
    this.profileNameInput.placeholder = 'e.g. target-app';
    wsNameLbl.appendChild(this.profileNameInput);

    const switchBtn = element('button', 'ww-btn primary');
    switchBtn.type = 'submit';
    switchBtn.dataset['testid'] = 'profile-switch-btn';
    switchBtn.textContent = 'Switch Workspace';

    profileForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const wsPath = this.profilePathInput.value.trim();
      if (!wsPath) return;
      const name = this.profileNameInput.value.trim();
      callbacks.onSwitchProfile?.(wsPath, name || undefined);
    });

    profileForm.append(wsPathLbl, wsNameLbl, switchBtn);
    profileCard.append(profileTitle, profileNote, profileForm);

    const policyCard = element('div', 'ww-card');
    const policyTitle = element('h2', 'ww-card-title', 'Security Guardrails & Policy');
    this.guardrailsKvGrid = element('div', 'ww-kv-grid');
    policyCard.append(policyTitle, this.guardrailsKvGrid);

    const metricsCard = element('div', 'ww-card');
    const metricsHead = element('div', 'ww-card-head');
    const metricsTitle = element('h2', 'ww-card-title', 'Live Bridge Telemetry');
    const refreshMetricsBtn = element('button', 'ww-btn', 'Refresh Metrics');
    refreshMetricsBtn.type = 'button';
    refreshMetricsBtn.addEventListener('click', () => callbacks.onRefreshMetrics?.());
    metricsHead.append(metricsTitle, refreshMetricsBtn);
    this.metricsKvGrid = element('div', 'ww-kv-grid');
    metricsCard.append(metricsHead, this.metricsKvGrid);

    const cliCard = element('div', 'ww-card');
    const cliTitle = element('h2', 'ww-card-title', 'Detected AI CLIs');
    this.detectedClisEl = element('div', 'ww-cli-pills');
    this.detectedClisEl.dataset['testid'] = 'detected-clis';
    cliCard.append(cliTitle, this.detectedClisEl);

    const guardrailsLeft = element('div', 'ww-col');
    guardrailsLeft.append(profileCard, metricsCard);

    const guardrailsRight = element('div', 'ww-col');
    guardrailsRight.append(cliCard, policyCard);

    guardrailsGrid.append(guardrailsLeft, guardrailsRight);
    guardrailsPanel.append(guardrailsGrid);

    this.panels.set('cockpit', cockpitPanel);
    this.panels.set('threads_diff', threadsPanel);
    this.panels.set('project_guardrails', guardrailsPanel);

    this.mainEl = element('main', 'ww-col');
    this.mainEl.append(cockpitPanel, threadsPanel, guardrailsPanel);

    shell.append(header, nav, this.mainEl);
    this.root = shell;
    this.setWorkspace('cockpit');
    this.renderWatchEvents([]);
    this.renderSessions([], null, callbacks);
    this.updateDetectedClis([]);
  }

  get workspace(): StudioWorkspaceTab {
    return this.activeWorkspace;
  }

  get theme(): StudioThemeKind {
    return this.activeTheme;
  }

  setWorkspace(tab: StudioWorkspaceTab): void {
    this.activeWorkspace = tab;
    for (const [id, panel] of this.panels.entries()) {
      panel.hidden = id !== tab;
    }
    for (const [id, btn] of this.tabButtons.entries()) {
      const selected = id === tab;
      btn.setAttribute('aria-selected', selected ? 'true' : 'false');
      btn.tabIndex = selected ? 0 : -1;
    }
  }

  setTheme(theme: StudioThemeKind): void {
    this.activeTheme = theme;
    this.themeSelect.value = theme;
    if (this.doc.documentElement) {
      this.doc.documentElement.dataset['wwTheme'] = theme;
    }
    this.root.dataset['wwTheme'] = theme;
  }

  toggleSelectArea(force?: boolean): void {
    this.selectAreaActive = force ?? !this.selectAreaActive;
    this.gpuViewportSlot.classList.toggle('selecting', this.selectAreaActive);
    this.selectAreaBtn.textContent = this.selectAreaActive ? 'Cancel Select Area' : 'Select Area';
    if (this.selectAreaActive) {
      this.selectAreaReadout.textContent = 'Select Area armed — click anywhere inside the viewport…';
      this.gpuViewportSlot.focus();
    }
  }

  showStatus(message: string, tone: 'info' | 'success' | 'warn' | 'error' = 'info'): void {
    this.bannerTextEl.textContent = message;
    this.bannerEl.className = tone === 'info' ? 'ww-banner' : `ww-banner ${tone}`;
    this.bannerEl.hidden = !message;
  }

  prefillWidgetRequest(origin: string, description: string): void {
    this.explainUrlInput.value = origin;
    this.explainTitleInput.value = `Review ${origin}`;
    this.explainDescInput.value = description;
    this.showStatus('Check the page and description before submitting this widget request.', 'info');
  }

  setWatchAvailable(available: boolean): void {
    this.watchAttachment.disabled = !available;
    if (available) this.watchDiscardBtn.disabled = false;
    this.watchAttachment.checked = false;
  }

  clearPrivateInputs(): void {
    for (const input of this.root.querySelectorAll('input, textarea')) {
      if (input instanceof HTMLInputElement && input.type === 'checkbox') input.checked = false;
      else if (input instanceof HTMLInputElement || input instanceof HTMLTextAreaElement) input.value = '';
    }
    this.setCapturedRegionAttachment(null);
    this.setSurfaceFrameUrl(null);
    this.clearApproval();
  }

  setAuthRequired(required: boolean, hint?: string): void {
    this.authBannerEl.hidden = !required;
    this.authHintEl.textContent = hint ?? '';
    this.authHintEl.hidden = !required || !hint;
    this.lockButton.hidden = required;
    this.quickWatchBtn.disabled = required;
    if (required) {
      this.root.dataset['wwLocked'] = '1';
      this.mainEl.setAttribute('inert', '');
      this.mainEl.setAttribute('aria-disabled', 'true');
    } else {
      delete this.root.dataset['wwLocked'];
      this.mainEl.removeAttribute?.('inert');
      this.mainEl.removeAttribute?.('aria-disabled');
    }
  }

  setExplainBusy(busy: boolean): void {
    this.explainSubmitBtn.disabled = busy;
    this.explainSubmitBtn.textContent = busy ? 'Deliberating…' : 'Explain / Diagnose';
  }

  setVoiceBusy(busy: boolean): void {
    this.voiceTranscribeBtn.disabled =
      busy || !(this.voiceFileInput.files && this.voiceFileInput.files.length > 0);
    this.voiceTranscribeBtn.textContent = busy ? 'Transcribing…' : 'Transcribe WAV (On-Device)';
  }

  appendTranscriptToExplain(transcript: string): void {
    const clean = transcript.trim();
    if (!clean) return;
    const prev = this.explainDescInput.value.trim();
    this.explainDescInput.value = prev ? `${prev}\n\n[Voice transcript] ${clean}` : clean;
    if (!this.explainTitleInput.value.trim()) {
      this.explainTitleInput.value = clean.slice(0, 64);
    }
  }

  updateFreshness(label: string, stale: boolean, showRetry: boolean): void {
    this.freshnessEl.textContent = label;
    this.freshnessEl.className = stale ? 'ww-freshness stale' : 'ww-freshness';
    this.retryConnBtn.hidden = !showRetry;
  }

  setScrubTimeMs(tMs: number): void {
    const count = this.watchItemsCache.length;
    if (count === 0) {
      this.activeScrubIndex = -1;
      this.scrubberReadoutEl.textContent = '0/0';
      return;
    }
    const idx = Math.max(0, Math.min(count - 1, Math.floor(tMs / 1000)));
    this.activeScrubIndex = idx;
    const item = this.watchItemsCache[idx]!;
    this.scrubberReadoutEl.textContent = `#${item.seq} (${idx + 1}/${count})`;
    this.renderWatchEventsList();
  }

  updateChrome(state: SafetyChromeState): void {
    this.safetyChrome.update(state);
    this.quickWatchBtn.hidden = state.watchLive;
    this.watchStartBtn.disabled = state.watchLive;
    this.watchEventBtn.disabled = !state.watchLive;
    this.watchStopBtn.disabled = !state.watchLive;
    this.watchDiscardBtn.disabled = !state.watchLive && this.watchAttachment.disabled;
    this.watchStatusText.textContent = state.watchLive ? 'RECORDING LIVE' : 'Idle';
    this.watchStatusText.className = state.watchLive
      ? 'ww-slot ww-sensor-watch-live'
      : 'ww-slot';
  }

  updateTargetStatus(status: StudioTargetStatus): void {
    this.connectionPill.textContent = status.connectionLabel;
    this.connectionPill.className = status.sseConnected
      ? 'ww-slot ww-sensor-worktree'
      : 'ww-slot';
    this.targetKvGrid.replaceChildren();
    addKvItem(this.doc, this.targetKvGrid, 'Profile', status.profileName);
    addKvItem(
      this.doc,
      this.targetKvGrid,
      'Workspace',
      formatWorkspacePathDisplay(status.workspacePath),
      { title: status.workspacePath, isPath: true }
    );
    addKvItem(this.doc, this.targetKvGrid, 'Git Branch', `${status.branch} (${status.dirtyFiles} dirty)`);
    addKvItem(this.doc, this.targetKvGrid, 'Mode', status.modeLabel);
    addKvItem(
      this.doc,
      this.targetKvGrid,
      'Mutations',
      status.mutationsEnabled ? 'Enabled (Worktree Gated)' : 'Read-Only'
    );
    addKvItem(this.doc, this.targetKvGrid, 'Protocol', `v${status.protocolVersion}`);
    if ((!this.profilePathInput.value || this.profilePathInput.value === '.') && status.workspacePath && status.workspacePath !== '—' && status.workspacePath !== '.') {
      this.profilePathInput.value = status.workspacePath;
    }
  }

  renderWatchEvents(items: readonly StudioWatchItem[]): void {
    this.watchItemsCache = items;
    if (items.length === 0) {
      this.activeScrubIndex = -1;
      this.scrubberInput.max = '0';
      this.scrubberInput.value = '0';
      this.scrubberInput.disabled = true;
      this.scrubberReadoutEl.textContent = '0/0';
    } else {
      this.scrubberInput.disabled = false;
      this.scrubberInput.max = String((items.length - 1) * 1000);
      if (this.activeScrubIndex < 0 || this.activeScrubIndex >= items.length) {
        this.activeScrubIndex = items.length - 1;
        this.scrubberInput.value = String(this.activeScrubIndex * 1000);
      }
      const cur = items[this.activeScrubIndex]!;
      this.scrubberReadoutEl.textContent = `#${cur.seq} (${this.activeScrubIndex + 1}/${items.length})`;
    }
    this.renderWatchEventsList();
  }

  private renderWatchEventsList(): void {
    const items = this.watchItemsCache;
    this.watchListEl.replaceChildren();
    if (items.length === 0) {
      const li = this.doc.createElement('li');
      li.className = 'ww-list-item';
      const empty = this.doc.createElement('span');
      empty.className = 'ww-muted';
      empty.textContent = 'No Watch Me events recorded yet. Click "Start Watch Me" to capture interactions.';
      li.appendChild(empty);
      this.watchListEl.appendChild(li);
      return;
    }
    items.forEach((item, idx) => {
      const li = this.doc.createElement('li');
      li.className =
        idx === this.activeScrubIndex ? 'ww-list-item scrub-active' : 'ww-list-item';
      const left = docTextSpan(this.doc, `#${item.seq} [${item.kind}] ${item.summary}`);
      const badge = this.doc.createElement('span');
      badge.className = item.anomaly ? 'ww-slot ww-sensor-caution' : 'ww-slot';
      badge.textContent = item.anomaly ? 'ANOMALY' : 'EVENT';
      li.append(left, badge);
      this.watchListEl.appendChild(li);
    });
  }

  get isStageRepairDisabled(): boolean {
    return this.stageSubmitBtn.disabled;
  }

  get stageRepairHelperText(): string {
    return this.stageHelperEl.hidden ? '' : (this.stageHelperEl.textContent ?? '');
  }

  get surfaceTelemetryText(): string {
    return this.surfaceTelemetryEl.textContent ?? '';
  }

  get isSurfaceDisconnectDisabled(): boolean {
    return this.surfaceDisconnectBtn.disabled;
  }

  get capturedCropSummary(): string {
    return this.cropBadgeEl.hidden ? '' : (this.cropBadgeText.textContent ?? '');
  }

  get detectedClisSummary(): string {
    return this.detectedClisCache.length > 0
      ? this.detectedClisCache.join(', ')
      : 'None detected (Simulation fallback)';
  }

  setCapturedRegionAttachment(attachment: CapturedRegionAttachment | null): void {
    this.attachedCrop = attachment;
    if (!attachment) {
      this.cropBadgeEl.hidden = true;
      this.cropBadgeText.textContent = '';
      return;
    }
    const shaShort = attachment.sha256 ? ` · sha256:${attachment.sha256.slice(0, 10)}` : '';
    this.cropBadgeText.textContent = `Attached crop ${attachment.mediaId} (${attachment.width}x${attachment.height}${shaShort})`;
    this.cropBadgeEl.hidden = false;
  }

  updateSurfaceState(state: StudioSurfaceStateView): void {
    this.surfaceDisconnectBtn.disabled = !state.connected;
    this.selectAreaBtn.disabled = !state.connected;
    this.selectAreaBtn.title = state.connected
      ? 'Drag inside the viewport to capture a region'
      : 'Connect a live surface to select a region';
    if (!state.connected && this.selectAreaActive) this.toggleSelectArea(false);
    this.surfaceConnectBtn.textContent = state.connected ? 'Reconnect' : 'Connect';
    this.frameNaturalW = state.width;
    this.frameNaturalH = state.height;
    if (!state.connected) {
      this.surfaceTelemetryEl.textContent = state.pausedReason || 'Disconnected';
      this.surfaceTelemetryEl.className = state.pausedReason
        ? 'ww-slot ww-mono ww-sensor-caution'
        : 'ww-slot ww-mono';
      this.setSurfaceFrameUrl(null);
      return;
    }
    if (state.pausedReason) {
      this.surfaceTelemetryEl.textContent = `Stale (${state.pausedReason}) · seq #${state.seq}`;
      this.surfaceTelemetryEl.className = 'ww-slot ww-mono ww-sensor-caution';
      return;
    }
    const dims = state.width > 0 && state.height > 0 ? `${state.width}x${state.height}` : state.label || state.kind;
    this.surfaceTelemetryEl.textContent = `${dims} · seq #${state.seq} · ${state.fps.toFixed(1)} fps · ${state.dropped} drop`;
    this.surfaceTelemetryEl.className = 'ww-slot ww-mono ww-sensor-worktree';
  }

  setSurfaceFrameUrl(blobUrl: string | null): void {
    const prev = this.activeFrameBlobUrl;
    if (prev && prev !== blobUrl && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
      URL.revokeObjectURL(prev);
    }
    this.activeFrameBlobUrl = blobUrl;
    if (blobUrl) {
      this.viewportImgEl.src = blobUrl;
      this.viewportImgEl.hidden = false;
    } else {
      this.viewportImgEl.hidden = true;
      this.viewportImgEl.removeAttribute?.('src');
    }
  }

  updateDetectedClis(clis: readonly string[]): void {
    this.detectedClisCache = [...clis];
    this.detectedClisEl.replaceChildren();
    if (clis.length === 0) {
      const none = this.doc.createElement('span');
      none.className = 'ww-slot ww-sensor-sim';
      none.textContent = 'None detected (Simulation fallback)';
      this.detectedClisEl.appendChild(none);
      return;
    }
    for (const cli of clis) {
      const pill = this.doc.createElement('span');
      pill.className = 'ww-slot ww-sensor-worktree ww-mono';
      pill.textContent = cli;
      this.detectedClisEl.appendChild(pill);
    }
  }

  renderSessions(
    items: readonly StudioSessionListItem[],
    selectedId: string | null,
    callbacks: Pick<StudioShellCallbacks, 'onSelectSession' | 'onDeleteSession'>
  ): void {
    this.selectedSessionId = selectedId;
    const blocked = items.some(i => i.canonicalId === selectedId && i.murderboardBlocked);
    const hasSession = Boolean(selectedId) && !blocked;
    this.stageHelperEl.textContent = blocked ? 'Resolve blocking objections before staging' : 'Select or run an Explain session first';
    this.stageSessionLabel.textContent = selectedId ?? 'No session selected';
    this.stageSubmitBtn.disabled = !hasSession;
    this.stageSubmitBtn.setAttribute('aria-disabled', hasSession ? 'false' : 'true');
    this.stageHelperEl.hidden = hasSession;
    this.sessionsListEl.replaceChildren();
    if (items.length === 0) {
      const li = this.doc.createElement('li');
      li.className = 'ww-list-item';
      const empty = this.doc.createElement('span');
      empty.className = 'ww-muted';
      empty.textContent = 'No active sessions yet. Submit an Explain / Diagnose prompt in Cockpit.';
      li.appendChild(empty);
      this.sessionsListEl.appendChild(li);
      return;
    }

    for (const s of items) {
      const li = this.doc.createElement('li');
      li.className = s.canonicalId === selectedId ? 'ww-list-item selected' : 'ww-list-item';

      const selectBtn = this.doc.createElement('button');
      selectBtn.type = 'button';
      selectBtn.className = 'ww-session-btn';
      const titleEl = this.doc.createElement('strong');
      titleEl.textContent = s.headline || s.canonicalId;
      const metaEl = this.doc.createElement('span');
      metaEl.className = 'ww-mono ww-muted';
      metaEl.textContent = `${s.canonicalId} · ${s.phase}`;
      selectBtn.append(titleEl, metaEl);
      selectBtn.addEventListener('click', () => callbacks.onSelectSession?.(s.canonicalId));

      const right = this.doc.createElement('div');
      right.className = 'ww-actions-row';
      if (s.riskTier) {
        const tier = this.doc.createElement('span');
        tier.className = 'ww-slot';
        tier.dataset['riskTier'] = s.riskTier;
        tier.textContent = s.riskTier.slice(0, 2).toUpperCase();
        right.appendChild(tier);
      }
      if (callbacks.onDeleteSession) {
        const delBtn = this.doc.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'ww-btn ghost';
        delBtn.textContent = 'Delete';
        delBtn.setAttribute('aria-label', `Delete session ${s.canonicalId}`);
        delBtn.addEventListener('click', () => callbacks.onDeleteSession?.(s.canonicalId));
        right.appendChild(delBtn);
      }
      li.append(selectBtn, right);
      this.sessionsListEl.appendChild(li);
    }
  }

  updateCouncil(session: ExplainSessionDto | null, mutationsEnabled: boolean): void {
    this.councilDrawer.updateSession(session, mutationsEnabled);
  }

  updateApproval(vm: ApprovalViewModel, repair: RepairProgress): void {
    this.approvalEmptyEl.hidden = true;
    this.approvalCockpit.root.hidden = false;
    this.approvalCockpit.render(vm, repair, this.councilDrawer.isMurderboardAcknowledged);
  }

  clearApproval(): void {
    this.approvalCockpit.root.replaceChildren();
    this.approvalCockpit.root.hidden = true;
    this.approvalEmptyEl.hidden = false;
  }

  updateGuardrails(g: StudioGuardrailsView): void {
    this.guardrailsKvGrid.replaceChildren();
    addKvItem(this.doc, this.guardrailsKvGrid, STUDIO_GUARDRAIL_LABELS.activeProfile, g.profileName);
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.workspaceRoot,
      formatWorkspacePathDisplay(g.workspacePath),
      { title: g.workspacePath, isPath: true }
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.autoTestWorktree,
      g.autoTestInWorktree ? 'Enabled' : 'Disabled (fail-closed)'
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.isolatedWorktree,
      g.isolatedWorktree ? 'Enabled' : 'Disabled'
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.diffApproval,
      g.requireDiffApproval ? 'Required' : 'Optional'
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.signedHead,
      g.requireSignedHead ? 'Required' : 'Optional'
    );
    addKvItem(this.doc, this.guardrailsKvGrid, STUDIO_GUARDRAIL_LABELS.webauthnMode, g.webauthnMode);
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.mutations,
      g.allowMutations ? 'Enabled' : 'Read-Only'
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.allowedExts,
      g.allowedExtensions && g.allowedExtensions.length > 0
        ? g.allowedExtensions.join(', ')
        : 'Workspace policy'
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.enrolledKeys,
      String(g.enrolledKeys)
    );
    addKvItem(
      this.doc,
      this.guardrailsKvGrid,
      STUDIO_GUARDRAIL_LABELS.protocolVersion,
      `v${g.protocolVersion}`
    );
  }

  updateMetrics(m: StudioMetricsView): void {
    this.metricsKvGrid.replaceChildren();
    addKvItem(this.doc, this.metricsKvGrid, 'Uptime', `${m.uptimeSecs}s`);
    addKvItem(this.doc, this.metricsKvGrid, 'Active Sessions', String(m.activeSessions));
    addKvItem(this.doc, this.metricsKvGrid, 'SSE Clients', String(m.sseClients));
    addKvItem(this.doc, this.metricsKvGrid, 'API Requests', String(m.apiRequestsTotal));
    addKvItem(this.doc, this.metricsKvGrid, 'Errors Total', String(m.errorsTotal));
    addKvItem(this.doc, this.metricsKvGrid, 'Active Profile', m.activeProfile);
    addKvItem(this.doc, this.metricsKvGrid, 'Watch Live', m.watchLive ? 'Live' : 'Off');
    addKvItem(this.doc, this.metricsKvGrid, 'Mic Live', m.micLive ? 'Live' : 'Off');
    addKvItem(this.doc, this.metricsKvGrid, 'Frame Telemetry', m.frameTelemetry);
  }
}

function docTextSpan(doc: Document, text: string): HTMLSpanElement {
  const span = doc.createElement('span');
  span.textContent = text;
  return span;
}
