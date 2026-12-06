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
}

export interface CapturedRegionAttachment {
  readonly mediaId: string;
  readonly width: number;
  readonly height: number;
  readonly sha256: string;
  readonly region: { readonly x: number; readonly y: number; readonly w: number; readonly h: number };
}

export interface ExplainFormInput {
  readonly title: string;
  readonly description: string;
  readonly targetUrl?: string;
  readonly selector?: string;
  readonly deliberation: DeliberationMode;
  readonly attachment?: CapturedRegionAttachment;
}

export interface StageRepairFormInput {
  readonly canonicalId: string;
  readonly filePath?: string;
  readonly fileContent?: string;
  readonly headline?: string;
  readonly overrideMurderboard: boolean;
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
  readonly onStartWatch?: () => void;
  readonly onRecordWatchEvent?: (kind: string, note: string) => void;
  readonly onStopAndReview: () => void;
  readonly onPanicDiscard: () => void;
  readonly onToggleMuteMic?: () => void;
  readonly onScrubTimeMs?: (tMs: number) => void;
  readonly onSubmitExplain?: (input: ExplainFormInput) => void;
  readonly onSubmitQuestionAnswer?: (answer: string) => void;
  readonly onSelectSession?: (canonicalId: string) => void;
  readonly onDeleteSession?: (canonicalId: string) => void;
  readonly onRefreshSessions?: () => void;
  readonly onStageRepair?: (overrideMurderboard: boolean) => void;
  readonly onStageRepairForm?: (input: StageRepairFormInput) => void;
  readonly onCheckin?: (action: 'extend' | 'proceed' | 'cancel', extraSecs?: number) => void;
  readonly onApproveDiff: (patchSha256: string) => void;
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
  private readonly quickWatchBtn: HTMLButtonElement;
  private readonly themeSelect: HTMLSelectElement;
  private readonly bannerEl: HTMLDivElement;
  private readonly bannerTextEl: HTMLSpanElement;
  private readonly authBannerEl: HTMLDivElement;
  private readonly authTokenInput: HTMLInputElement;

  // Cockpit elements
  private readonly targetKvGrid: HTMLDivElement;
  private readonly explainTitleInput: HTMLInputElement;
  private readonly explainDescInput: HTMLTextAreaElement;
  private readonly explainUrlInput: HTMLInputElement;
  private readonly explainSelectorInput: HTMLInputElement;
  private readonly explainModeSelect: HTMLSelectElement;
  private readonly explainSubmitBtn: HTMLButtonElement;
  private readonly cropBadgeEl: HTMLDivElement;
  private readonly cropBadgeText: HTMLSpanElement;
  private attachedCrop: CapturedRegionAttachment | null = null;
  private readonly surfaceKindSelect: HTMLSelectElement;
  private readonly surfaceTargetInput: HTMLInputElement;
  private readonly surfaceConnectBtn: HTMLButtonElement;
  private readonly surfaceDisconnectBtn: HTMLButtonElement;
  private readonly surfaceTelemetryEl: HTMLSpanElement;
  private readonly viewportImgEl: HTMLImageElement;
  private readonly marqueeBoxEl: HTMLDivElement;
  private activeFrameBlobUrl: string | null = null;
  private dragStart: { x: number; y: number } | null = null;
  private readonly watchStatusText: HTMLSpanElement;
  private readonly watchStartBtn: HTMLButtonElement;
  private readonly watchEventBtn: HTMLButtonElement;
  private readonly watchStopBtn: HTMLButtonElement;
  private readonly watchDiscardBtn: HTMLButtonElement;
  private readonly watchListEl: HTMLUListElement;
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
    const shell = doc.createElement('div');
    shell.className = 'ww-studio-shell';
    shell.dataset['wingwalkStudio'] = '2';

    // --- Header + Global 4-Slot Safety Chrome ---
    const header = doc.createElement('header');
    header.className = 'ww-studio-header';

    const topbar = doc.createElement('div');
    topbar.className = 'ww-studio-topbar';

    const brand = doc.createElement('div');
    brand.className = 'ww-studio-brand';
    const title = doc.createElement('h1');
    title.className = 'ww-studio-title';
    title.textContent = 'Wingwalk Studio';
    this.connectionPill = doc.createElement('span');
    this.connectionPill.className = 'ww-slot';
    this.connectionPill.dataset['testid'] = 'connection-status';
    this.connectionPill.textContent = 'Connecting…';
    brand.append(title, this.connectionPill);

    const controls = doc.createElement('div');
    controls.className = 'ww-studio-controls';

    this.quickWatchBtn = doc.createElement('button');
    this.quickWatchBtn.type = 'button';
    this.quickWatchBtn.className = 'ww-btn primary';
    this.quickWatchBtn.dataset['testid'] = 'chrome-watch-btn';
    this.quickWatchBtn.textContent = 'Watch Me';
    this.quickWatchBtn.addEventListener('click', () => callbacks.onStartWatch?.());

    const themeLabel = doc.createElement('label');
    themeLabel.className = 'ww-muted';
    themeLabel.textContent = 'Theme';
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

    controls.append(this.quickWatchBtn, themeLabel, this.themeSelect);
    topbar.append(brand, controls);

    this.safetyChrome = new SafetyChromeBar(doc, {
      onStopAndReview: callbacks.onStopAndReview,
      onPanicDiscard: callbacks.onPanicDiscard,
      ...(callbacks.onToggleMuteMic ? { onToggleMuteMic: callbacks.onToggleMuteMic } : {}),
    });

    // Live feedback banner
    this.bannerEl = doc.createElement('div');
    this.bannerEl.className = 'ww-banner';
    this.bannerEl.setAttribute('role', 'status');
    this.bannerEl.setAttribute('aria-live', 'polite');
    this.bannerEl.hidden = true;
    this.bannerTextEl = doc.createElement('span');
    this.bannerEl.appendChild(this.bannerTextEl);

    // Optional Auth Unlock bar (shown cleanly on HTTP 401)
    this.authBannerEl = doc.createElement('div');
    this.authBannerEl.className = 'ww-banner warn';
    this.authBannerEl.hidden = true;
    const authRow = doc.createElement('form');
    authRow.className = 'ww-auth-row';
    const authMsg = doc.createElement('span');
    authMsg.textContent = 'Bridge authentication required:';
    this.authTokenInput = doc.createElement('input');
    this.authTokenInput.type = 'password';
    this.authTokenInput.className = 'ww-input';
    this.authTokenInput.placeholder = 'Paste session/bridge bearer token…';
    this.authTokenInput.setAttribute('aria-label', 'Bridge bearer token');
    const authSubmit = doc.createElement('button');
    authSubmit.type = 'submit';
    authSubmit.className = 'ww-btn primary';
    authSubmit.textContent = 'Connect Token';
    const authCeremonyBtn = doc.createElement('button');
    authCeremonyBtn.type = 'button';
    authCeremonyBtn.className = 'ww-btn';
    authCeremonyBtn.textContent = 'WebAuthn Unlock';
    authCeremonyBtn.addEventListener('click', () => callbacks.onOpenAuthCeremony?.());
    authRow.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = this.authTokenInput.value.trim();
      if (!val) return;
      this.authTokenInput.value = '';
      callbacks.onSubmitAuthToken?.(val);
    });
    authRow.append(authMsg, this.authTokenInput, authSubmit, authCeremonyBtn);
    this.authBannerEl.appendChild(authRow);

    header.append(topbar, this.safetyChrome.root, this.authBannerEl, this.bannerEl);

    // --- 3-Workspace WAI-ARIA Tablist ---
    const nav = doc.createElement('nav');
    nav.className = 'ww-tablist';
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

    const targetCard = doc.createElement('div');
    targetCard.className = 'ww-card';
    const targetHead = doc.createElement('div');
    targetHead.className = 'ww-card-head';
    const targetTitle = doc.createElement('h2');
    targetTitle.className = 'ww-card-title';
    targetTitle.textContent = 'Live Target Status';
    targetHead.appendChild(targetTitle);
    this.targetKvGrid = doc.createElement('div');
    this.targetKvGrid.className = 'ww-kv-grid';
    targetCard.append(targetHead, this.targetKvGrid);

    const cockpitGrid = doc.createElement('div');
    cockpitGrid.className = 'ww-grid-2';

    const cockpitLeft = doc.createElement('div');
    cockpitLeft.className = 'ww-col';

    // Quick Explain / Diagnose Form
    const explainCard = doc.createElement('div');
    explainCard.className = 'ww-card';
    const explainTitle = doc.createElement('h2');
    explainTitle.className = 'ww-card-title';
    explainTitle.textContent = 'Explain / Diagnose with Council';

    const explainForm = doc.createElement('form');
    explainForm.className = 'ww-form';
    explainForm.dataset['testid'] = 'explain-form';

    const titleLbl = doc.createElement('label');
    titleLbl.className = 'ww-label';
    titleLbl.textContent = 'Problem headline';
    this.explainTitleInput = doc.createElement('input');
    this.explainTitleInput.type = 'text';
    this.explainTitleInput.className = 'ww-input';
    this.explainTitleInput.placeholder = 'e.g. Barometric altitude mismatch on dashboard';
    this.explainTitleInput.required = true;
    titleLbl.appendChild(this.explainTitleInput);

    const descLbl = doc.createElement('label');
    descLbl.className = 'ww-label';
    descLbl.textContent = 'What happened? (symptoms, expected behavior)';
    this.explainDescInput = doc.createElement('textarea');
    this.explainDescInput.className = 'ww-textarea';
    this.explainDescInput.placeholder = 'Describe the bug, slow interaction, or layout anomaly…';
    this.explainDescInput.required = true;
    descLbl.appendChild(this.explainDescInput);

    const metaRow = doc.createElement('div');
    metaRow.className = 'ww-form-row';

    const urlLbl = doc.createElement('label');
    urlLbl.className = 'ww-label';
    urlLbl.textContent = 'Target URL / Route (optional)';
    this.explainUrlInput = doc.createElement('input');
    this.explainUrlInput.type = 'text';
    this.explainUrlInput.className = 'ww-input';
    this.explainUrlInput.placeholder = '/dashboard';
    urlLbl.appendChild(this.explainUrlInput);

    const selLbl = doc.createElement('label');
    selLbl.className = 'ww-label';
    selLbl.textContent = 'CSS Selector / Element (optional)';
    this.explainSelectorInput = doc.createElement('input');
    this.explainSelectorInput.type = 'text';
    this.explainSelectorInput.className = 'ww-input';
    this.explainSelectorInput.placeholder = '#altitude-readout';
    selLbl.appendChild(this.explainSelectorInput);

    metaRow.append(urlLbl, selLbl);

    const submitRow = doc.createElement('div');
    submitRow.className = 'ww-actions-row';

    const modeLbl = doc.createElement('label');
    modeLbl.className = 'ww-muted';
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

    this.explainSubmitBtn = doc.createElement('button');
    this.explainSubmitBtn.type = 'submit';
    this.explainSubmitBtn.className = 'ww-btn primary';
    this.explainSubmitBtn.dataset['testid'] = 'explain-submit-btn';
    this.explainSubmitBtn.textContent = 'Explain / Diagnose';

    this.cropBadgeEl = doc.createElement('div');
    this.cropBadgeEl.className = 'ww-crop-badge';
    this.cropBadgeEl.dataset['testid'] = 'explain-crop-badge';
    this.cropBadgeEl.hidden = true;
    this.cropBadgeText = doc.createElement('span');
    this.cropBadgeText.className = 'ww-mono';
    const clearCropBtn = doc.createElement('button');
    clearCropBtn.type = 'button';
    clearCropBtn.className = 'ww-btn ghost';
    clearCropBtn.textContent = 'Clear';
    clearCropBtn.addEventListener('click', () => {
      this.setCapturedRegionAttachment(null);
      callbacks.onClearAttachment?.();
    });
    this.cropBadgeEl.append(this.cropBadgeText, clearCropBtn);

    submitRow.append(modeLbl, this.explainModeSelect, this.explainSubmitBtn);
    explainForm.append(titleLbl, descLbl, metaRow, this.cropBadgeEl, submitRow);
    explainForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const t = this.explainTitleInput.value.trim();
      const d = this.explainDescInput.value.trim();
      if (!t && !d) return;
      const targetUrl = this.explainUrlInput.value.trim();
      const selector = this.explainSelectorInput.value.trim();
      callbacks.onSubmitExplain?.({
        title: t || d.slice(0, 64),
        description: d || t,
        ...(targetUrl ? { targetUrl } : {}),
        ...(selector ? { selector } : {}),
        deliberation: this.explainModeSelect.value as DeliberationMode,
        ...(this.attachedCrop ? { attachment: this.attachedCrop } : {}),
      });
    });

    explainCard.append(explainTitle, explainForm);

    // Dissent-First Council Drawer (lives right below Explain form in Cockpit!)
    this.councilDrawer = new DissentFirstCouncilDrawer(doc, {
      ...(callbacks.onSubmitQuestionAnswer
        ? { onSubmitQuestionAnswer: callbacks.onSubmitQuestionAnswer }
        : {}),
      ...(callbacks.onStageRepair ? { onStageRepair: callbacks.onStageRepair } : {}),
      ...(callbacks.onCheckin ? { onCheckin: callbacks.onCheckin } : {}),
    });

    cockpitLeft.append(explainCard, this.councilDrawer.root);

    const cockpitRight = doc.createElement('div');
    cockpitRight.className = 'ww-col';

    // Live Surface Bar + Native GPU Viewport Slot & Select Area Marquee
    const selectCard = doc.createElement('div');
    selectCard.className = 'ww-card';
    const selectHead = doc.createElement('div');
    selectHead.className = 'ww-card-head';
    const selectTitle = doc.createElement('h2');
    selectTitle.className = 'ww-card-title';
    selectTitle.textContent = 'Live Surface Viewport & Select Area';
    this.selectAreaBtn = doc.createElement('button');
    this.selectAreaBtn.type = 'button';
    this.selectAreaBtn.className = 'ww-btn';
    this.selectAreaBtn.dataset['testid'] = 'select-area-btn';
    this.selectAreaBtn.textContent = 'Select Area';
    this.selectAreaBtn.addEventListener('click', () => this.toggleSelectArea());
    selectHead.append(selectTitle, this.selectAreaBtn);

    const surfaceBar = doc.createElement('form');
    surfaceBar.className = 'ww-surface-bar';
    surfaceBar.dataset['testid'] = 'surface-bar';

    this.surfaceKindSelect = doc.createElement('select');
    this.surfaceKindSelect.className = 'ww-select ww-select-inline';
    this.surfaceKindSelect.dataset['testid'] = 'surface-kind-select';
    this.surfaceKindSelect.setAttribute('aria-label', 'Target surface type');
    for (const [val, lbl] of [
      ['screen', 'Local Screen'],
      ['browser', 'Browser'],
      ['ssh_pty', 'SSH Remote'],
      ['device', 'Device'],
    ] as const) {
      const opt = doc.createElement('option');
      opt.value = val;
      opt.textContent = lbl;
      this.surfaceKindSelect.appendChild(opt);
    }

    this.surfaceTargetInput = doc.createElement('input');
    this.surfaceTargetInput.type = 'text';
    this.surfaceTargetInput.className = 'ww-input ww-surface-target';
    this.surfaceTargetInput.dataset['testid'] = 'surface-target-input';
    this.surfaceTargetInput.placeholder = 'Optional URL, user@host:port, or label';
    this.surfaceTargetInput.setAttribute('aria-label', 'Target surface address or label');

    this.surfaceConnectBtn = doc.createElement('button');
    this.surfaceConnectBtn.type = 'submit';
    this.surfaceConnectBtn.className = 'ww-btn primary';
    this.surfaceConnectBtn.dataset['testid'] = 'surface-connect-btn';
    this.surfaceConnectBtn.textContent = 'Connect';

    this.surfaceDisconnectBtn = doc.createElement('button');
    this.surfaceDisconnectBtn.type = 'button';
    this.surfaceDisconnectBtn.className = 'ww-btn ghost';
    this.surfaceDisconnectBtn.dataset['testid'] = 'surface-disconnect-btn';
    this.surfaceDisconnectBtn.textContent = 'Disconnect';
    this.surfaceDisconnectBtn.disabled = true;
    this.surfaceDisconnectBtn.addEventListener('click', () => callbacks.onDisconnectSurface?.());

    this.surfaceTelemetryEl = doc.createElement('span');
    this.surfaceTelemetryEl.className = 'ww-slot ww-mono';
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

    this.gpuViewportSlot = doc.createElement('div');
    this.gpuViewportSlot.className = 'ww-viewport-stage';
    this.gpuViewportSlot.dataset['wwNativeViewport'] = 'wingwalk-gpu';
    this.gpuViewportSlot.setAttribute('aria-label', 'Native hardware-accelerated viewport');
    this.gpuViewportSlot.tabIndex = 0;

    this.viewportImgEl = doc.createElement('img');
    this.viewportImgEl.className = 'ww-viewport-img';
    this.viewportImgEl.alt = 'Live target surface frame';
    this.viewportImgEl.hidden = true;

    this.marqueeBoxEl = doc.createElement('div');
    this.marqueeBoxEl.className = 'ww-marquee-box';
    this.marqueeBoxEl.hidden = true;

    const stageHint = doc.createElement('div');
    stageHint.className = 'ww-muted';
    stageHint.textContent =
      'Connect a surface to stream frames, or click "Select Area" and drag inside the viewport to capture a region into Explain.';

    this.selectAreaReadout = doc.createElement('div');
    this.selectAreaReadout.className = 'ww-mono';
    this.selectAreaReadout.textContent = 'No region selected yet (Cmd/Ctrl+Shift+S)';

    this.gpuViewportSlot.append(
      surfaceBar,
      this.viewportImgEl,
      this.marqueeBoxEl,
      stageHint,
      this.selectAreaReadout
    );

    const finalizeCaptureRegion = (x: number, y: number, w: number, h: number) => {
      if (!this.selectAreaActive) return;
      this.selectAreaActive = false;
      this.dragStart = null;
      this.marqueeBoxEl.hidden = true;
      this.gpuViewportSlot.classList.remove('selecting');
      this.selectAreaBtn.textContent = 'Select Area';
      const rx = Math.max(0, Math.round(x));
      const ry = Math.max(0, Math.round(y));
      const rw = Math.max(24, Math.round(w));
      const rh = Math.max(24, Math.round(h));
      const rectSummary = `region(${rx}, ${ry}, ${rw}x${rh})`;
      this.selectAreaReadout.textContent = `Captured ${rectSummary}`;
      if (!this.explainSelectorInput.value.trim()) {
        this.explainSelectorInput.value = `[data-ww-capture="${rectSummary}"]`;
      }
      if (!this.explainTitleInput.value.trim()) {
        this.explainTitleInput.value = `Inspect captured area ${rectSummary}`;
      }
      callbacks.onCaptureRegion?.({ x: rx, y: ry, w: rw, h: rh });
    };

    this.gpuViewportSlot.addEventListener('pointerdown', (e) => {
      if (!this.selectAreaActive) return;
      const targetEl = e.target as HTMLElement | null;
      if (targetEl && typeof targetEl.closest === 'function' && targetEl.closest('form')) return;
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
    const watchCard = doc.createElement('div');
    watchCard.className = 'ww-card';
    const watchHead = doc.createElement('div');
    watchHead.className = 'ww-card-head';
    const watchTitle = doc.createElement('h2');
    watchTitle.className = 'ww-card-title';
    watchTitle.textContent = 'Watch Me Timeline & Causal Anomalies';
    this.watchStatusText = doc.createElement('span');
    this.watchStatusText.className = 'ww-slot';
    this.watchStatusText.textContent = 'Idle';
    watchHead.append(watchTitle, this.watchStatusText);

    const watchActions = doc.createElement('div');
    watchActions.className = 'ww-actions-row';

    this.watchStartBtn = doc.createElement('button');
    this.watchStartBtn.type = 'button';
    this.watchStartBtn.className = 'ww-btn primary';
    this.watchStartBtn.dataset['testid'] = 'watch-start-btn';
    this.watchStartBtn.textContent = 'Start Watch Me';
    this.watchStartBtn.addEventListener('click', () => callbacks.onStartWatch?.());

    this.watchEventBtn = doc.createElement('button');
    this.watchEventBtn.type = 'button';
    this.watchEventBtn.className = 'ww-btn';
    this.watchEventBtn.dataset['testid'] = 'watch-event-btn';
    this.watchEventBtn.textContent = 'Record Anomaly Event';
    this.watchEventBtn.disabled = true;
    this.watchEventBtn.addEventListener('click', () =>
      callbacks.onRecordWatchEvent?.('click', 'User interaction followed by slow response')
    );

    this.watchStopBtn = doc.createElement('button');
    this.watchStopBtn.type = 'button';
    this.watchStopBtn.className = 'ww-btn warn';
    this.watchStopBtn.dataset['testid'] = 'watch-stop-btn';
    this.watchStopBtn.textContent = 'Stop & Review';
    this.watchStopBtn.disabled = true;
    this.watchStopBtn.addEventListener('click', () => callbacks.onStopAndReview());

    this.watchDiscardBtn = doc.createElement('button');
    this.watchDiscardBtn.type = 'button';
    this.watchDiscardBtn.className = 'ww-btn danger';
    this.watchDiscardBtn.dataset['testid'] = 'watch-discard-btn';
    this.watchDiscardBtn.textContent = 'Panic Discard';
    this.watchDiscardBtn.disabled = true;
    this.watchDiscardBtn.addEventListener('click', () => callbacks.onPanicDiscard());

    watchActions.append(
      this.watchStartBtn,
      this.watchEventBtn,
      this.watchStopBtn,
      this.watchDiscardBtn
    );

    this.scrubberInput = doc.createElement('input');
    this.scrubberInput.type = 'range';
    this.scrubberInput.className = 'ww-scrubber';
    this.scrubberInput.min = '0';
    this.scrubberInput.max = '1000';
    this.scrubberInput.value = '0';
    this.scrubberInput.setAttribute('aria-label', 'Watch Me timeline scrubber');
    this.scrubberInput.addEventListener('input', () => {
      callbacks.onScrubTimeMs?.(Number(this.scrubberInput.value));
    });

    this.watchListEl = doc.createElement('ul');
    this.watchListEl.className = 'ww-list';
    this.watchListEl.setAttribute('aria-label', 'Watch Me causal timeline events');

    watchCard.append(watchHead, watchActions, this.scrubberInput, this.watchListEl);
    cockpitRight.append(selectCard, watchCard);

    cockpitGrid.append(cockpitLeft, cockpitRight);
    cockpitPanel.append(targetCard, cockpitGrid);

    // --- Workspace 2: Threads & Diff ---
    const threadsPanel = doc.createElement('section');
    threadsPanel.id = 'ww-panel-threads_diff';
    threadsPanel.className = 'ww-tabpanel';
    threadsPanel.setAttribute('role', 'tabpanel');
    threadsPanel.setAttribute('aria-labelledby', 'ww-tab-threads_diff');

    const threadsGrid = doc.createElement('div');
    threadsGrid.className = 'ww-grid-2';

    const threadsLeft = doc.createElement('div');
    threadsLeft.className = 'ww-col';

    // Active Sessions Card
    const sessionsCard = doc.createElement('div');
    sessionsCard.className = 'ww-card';
    const sessionsHead = doc.createElement('div');
    sessionsHead.className = 'ww-card-head';
    const sessionsTitle = doc.createElement('h2');
    sessionsTitle.className = 'ww-card-title';
    sessionsTitle.textContent = 'Active Sessions';
    const refreshSessionsBtn = doc.createElement('button');
    refreshSessionsBtn.type = 'button';
    refreshSessionsBtn.className = 'ww-btn';
    refreshSessionsBtn.textContent = 'Refresh';
    refreshSessionsBtn.addEventListener('click', () => callbacks.onRefreshSessions?.());
    sessionsHead.append(sessionsTitle, refreshSessionsBtn);

    this.sessionsListEl = doc.createElement('ul');
    this.sessionsListEl.className = 'ww-list';
    this.sessionsListEl.setAttribute('aria-label', 'Active diagnostic sessions');
    sessionsCard.append(sessionsHead, this.sessionsListEl);

    // Stage Repair Card
    const stageCard = doc.createElement('div');
    stageCard.className = 'ww-card';
    const stageHead = doc.createElement('div');
    stageHead.className = 'ww-card-head';
    const stageTitle = doc.createElement('h2');
    stageTitle.className = 'ww-card-title';
    stageTitle.textContent = 'Stage Worktree Repair';
    this.stageSessionLabel = doc.createElement('span');
    this.stageSessionLabel.className = 'ww-slot ww-mono';
    this.stageSessionLabel.textContent = 'No session selected';
    stageHead.append(stageTitle, this.stageSessionLabel);

    const stageForm = doc.createElement('form');
    stageForm.className = 'ww-form';
    const fpLbl = doc.createElement('label');
    fpLbl.className = 'ww-label';
    fpLbl.textContent = 'Optional relative file edit path (leave blank for Council plan)';
    this.stageFilePathInput = doc.createElement('input');
    this.stageFilePathInput.type = 'text';
    this.stageFilePathInput.className = 'ww-input';
    this.stageFilePathInput.placeholder = 'e.g. src/example.rs';
    fpLbl.appendChild(this.stageFilePathInput);

    const fcLbl = doc.createElement('label');
    fcLbl.className = 'ww-label';
    fcLbl.textContent = 'Optional replacement content';
    this.stageFileContentInput = doc.createElement('textarea');
    this.stageFileContentInput.className = 'ww-textarea ww-mono';
    this.stageFileContentInput.placeholder = 'Optional content staged inside isolated worktree…';
    fcLbl.appendChild(this.stageFileContentInput);

    this.stageSubmitBtn = doc.createElement('button');
    this.stageSubmitBtn.type = 'submit';
    this.stageSubmitBtn.className = 'ww-btn warn';
    this.stageSubmitBtn.dataset['testid'] = 'stage-repair-btn';
    this.stageSubmitBtn.textContent = 'Stage Repair';
    this.stageSubmitBtn.disabled = true;
    this.stageSubmitBtn.setAttribute('aria-disabled', 'true');

    this.stageHelperEl = doc.createElement('p');
    this.stageHelperEl.className = 'ww-muted ww-stage-helper';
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
          overrideMurderboard: this.councilDrawer.isMurderboardAcknowledged,
        });
      } else {
        callbacks.onStageRepair?.(this.councilDrawer.isMurderboardAcknowledged);
      }
    });
    stageForm.append(fpLbl, fcLbl, this.stageSubmitBtn, this.stageHelperEl);
    stageCard.append(stageHead, stageForm);
    threadsLeft.append(sessionsCard, stageCard);

    // Risk-Tiered T0–T3 Approval Cockpit
    const threadsRight = doc.createElement('div');
    threadsRight.className = 'ww-col';

    this.approvalCockpit = new RiskTieredApprovalCockpit(doc, {
      onApprove: callbacks.onApproveDiff,
      onReject: callbacks.onRejectDiff,
      ...(callbacks.onRevertDiff ? { onRevert: callbacks.onRevertDiff } : {}),
      ...(callbacks.onDeploy ? { onDeploy: callbacks.onDeploy } : {}),
    });
    this.approvalCockpit.root.hidden = true;

    this.approvalEmptyEl = doc.createElement('div');
    this.approvalEmptyEl.className = 'ww-card';
    const emptyTitle = doc.createElement('h2');
    emptyTitle.className = 'ww-card-title';
    emptyTitle.textContent = 'Risk-Tiered T0–T3 Approval Cockpit';
    const emptyHint = doc.createElement('p');
    emptyHint.className = 'ww-muted';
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

    const guardrailsGrid = doc.createElement('div');
    guardrailsGrid.className = 'ww-grid-2';

    const profileCard = doc.createElement('div');
    profileCard.className = 'ww-card';
    const profileTitle = doc.createElement('h2');
    profileTitle.className = 'ww-card-title';
    profileTitle.textContent = 'Workspace Profile Switcher';
    const profileNote = doc.createElement('p');
    profileNote.className = 'ww-muted';
    profileNote.textContent =
      'Switching workspaces automatically stops all live Watch Me and microphone sensors before rebinding.';

    const profileForm = doc.createElement('form');
    profileForm.className = 'ww-form';
    profileForm.dataset['testid'] = 'profile-switch-form';

    const wsPathLbl = doc.createElement('label');
    wsPathLbl.className = 'ww-label';
    wsPathLbl.textContent = 'Workspace directory path';
    this.profilePathInput = doc.createElement('input');
    this.profilePathInput.type = 'text';
    this.profilePathInput.className = 'ww-input ww-mono';
    this.profilePathInput.placeholder = '/path/to/workspace';
    this.profilePathInput.required = true;
    wsPathLbl.appendChild(this.profilePathInput);

    const wsNameLbl = doc.createElement('label');
    wsNameLbl.className = 'ww-label';
    wsNameLbl.textContent = 'Profile label (optional)';
    this.profileNameInput = doc.createElement('input');
    this.profileNameInput.type = 'text';
    this.profileNameInput.className = 'ww-input';
    this.profileNameInput.placeholder = 'e.g. target-app';
    wsNameLbl.appendChild(this.profileNameInput);

    const switchBtn = doc.createElement('button');
    switchBtn.type = 'submit';
    switchBtn.className = 'ww-btn primary';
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

    const policyCard = doc.createElement('div');
    policyCard.className = 'ww-card';
    const policyTitle = doc.createElement('h2');
    policyTitle.className = 'ww-card-title';
    policyTitle.textContent = 'Security Guardrails & Policy';
    this.guardrailsKvGrid = doc.createElement('div');
    this.guardrailsKvGrid.className = 'ww-kv-grid';
    policyCard.append(policyTitle, this.guardrailsKvGrid);

    const metricsCard = doc.createElement('div');
    metricsCard.className = 'ww-card';
    const metricsHead = doc.createElement('div');
    metricsHead.className = 'ww-card-head';
    const metricsTitle = doc.createElement('h2');
    metricsTitle.className = 'ww-card-title';
    metricsTitle.textContent = 'Live Bridge Telemetry (/api/metrics)';
    const refreshMetricsBtn = doc.createElement('button');
    refreshMetricsBtn.type = 'button';
    refreshMetricsBtn.className = 'ww-btn';
    refreshMetricsBtn.textContent = 'Refresh Metrics';
    refreshMetricsBtn.addEventListener('click', () => callbacks.onRefreshMetrics?.());
    metricsHead.append(metricsTitle, refreshMetricsBtn);
    this.metricsKvGrid = doc.createElement('div');
    this.metricsKvGrid.className = 'ww-kv-grid';
    metricsCard.append(metricsHead, this.metricsKvGrid);

    const cliCard = doc.createElement('div');
    cliCard.className = 'ww-card';
    const cliTitle = doc.createElement('h2');
    cliTitle.className = 'ww-card-title';
    cliTitle.textContent = 'Detected AI CLIs';
    this.detectedClisEl = doc.createElement('div');
    this.detectedClisEl.className = 'ww-cli-pills';
    this.detectedClisEl.dataset['testid'] = 'detected-clis';
    cliCard.append(cliTitle, this.detectedClisEl);

    const guardrailsLeft = doc.createElement('div');
    guardrailsLeft.className = 'ww-col';
    guardrailsLeft.append(profileCard, policyCard);

    const guardrailsRight = doc.createElement('div');
    guardrailsRight.className = 'ww-col';
    guardrailsRight.append(cliCard, metricsCard);

    guardrailsGrid.append(guardrailsLeft, guardrailsRight);
    guardrailsPanel.append(guardrailsGrid);

    this.panels.set('cockpit', cockpitPanel);
    this.panels.set('threads_diff', threadsPanel);
    this.panels.set('project_guardrails', guardrailsPanel);

    const main = doc.createElement('main');
    main.className = 'ww-col';
    main.append(cockpitPanel, threadsPanel, guardrailsPanel);

    shell.append(header, nav, main);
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

  setAuthRequired(required: boolean): void {
    this.authBannerEl.hidden = !required;
  }

  setExplainBusy(busy: boolean): void {
    this.explainSubmitBtn.disabled = busy;
    this.explainSubmitBtn.textContent = busy ? 'Deliberating…' : 'Explain / Diagnose';
  }

  updateChrome(state: SafetyChromeState): void {
    this.safetyChrome.update(state);
    this.quickWatchBtn.hidden = state.watchLive;
    this.watchStartBtn.disabled = state.watchLive;
    this.watchEventBtn.disabled = !state.watchLive;
    this.watchStopBtn.disabled = !state.watchLive;
    this.watchDiscardBtn.disabled = !state.watchLive;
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
    if (!this.profilePathInput.value && status.workspacePath && status.workspacePath !== '—') {
      this.profilePathInput.value = status.workspacePath;
    }
  }

  renderWatchEvents(items: readonly StudioWatchItem[]): void {
    this.watchListEl.replaceChildren();
    this.scrubberInput.max = String(Math.max(1000, items.length * 1000));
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
    for (const item of items) {
      const li = this.doc.createElement('li');
      li.className = 'ww-list-item';
      const left = docTextSpan(this.doc, `#${item.seq} [${item.kind}] ${item.summary}`);
      const badge = this.doc.createElement('span');
      badge.className = item.anomaly ? 'ww-slot ww-sensor-caution' : 'ww-slot';
      badge.textContent = item.anomaly ? 'ANOMALY' : 'EVENT';
      li.append(left, badge);
      this.watchListEl.appendChild(li);
    }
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
    this.surfaceConnectBtn.textContent = state.connected ? 'Reconnect' : 'Connect';
    if (!state.connected) {
      this.surfaceTelemetryEl.textContent = 'Disconnected';
      this.surfaceTelemetryEl.className = 'ww-slot ww-mono';
      this.setSurfaceFrameUrl(null);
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
    const hasSession = Boolean(selectedId);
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
    addKvItem(this.doc, this.metricsKvGrid, 'Watch Live', m.watchLive ? 'true' : 'false');
    addKvItem(this.doc, this.metricsKvGrid, 'Mic Live', m.micLive ? 'true' : 'false');
    addKvItem(this.doc, this.metricsKvGrid, 'Frame Telemetry', m.frameTelemetry);
  }
}

function docTextSpan(doc: Document, text: string): HTMLSpanElement {
  const span = doc.createElement('span');
  span.textContent = text;
  return span;
}
