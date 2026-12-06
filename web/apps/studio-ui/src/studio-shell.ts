import type { ApprovalViewModel, ExplainSessionDto, RepairProgress } from '@wingwalk/protocol';
import {
  DissentFirstCouncilDrawer,
  RiskTieredApprovalCockpit,
  SafetyChromeBar,
  type SafetyChromeState,
} from '@wingwalk/overlay-ui';

export type StudioWorkspaceTab = 'cockpit' | 'threads_diff' | 'project_guardrails';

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

export interface StudioShellCallbacks {
  readonly onWorkspaceChange?: (tab: StudioWorkspaceTab) => void;
  readonly onStopAndReview: () => void;
  readonly onPanicDiscard: () => void;
  readonly onToggleMuteMic?: () => void;
  readonly onScrubTimeMs?: (tMs: number) => void;
  readonly onStageRepair?: (overrideMurderboard: boolean) => void;
  readonly onCheckin?: (action: 'extend' | 'proceed' | 'cancel', extraSecs?: number) => void;
  readonly onApproveDiff: (patchSha256: string) => void;
  readonly onRejectDiff: () => void;
  readonly onDeploy?: () => void;
}

/**
 * Tauri v2 Privileged Studio Frontend Shell:
 * - 3-Workspace IA (`Cockpit` / `Threads & Diff` / `Project & Guardrails`) with WAI-ARIA tabs
 *   (`aria-controls`, `aria-labelledby`, `ArrowLeft`/`ArrowRight`/`Home`/`End` roving `tabIndex`).
 * - Global 4-slot Mode/Target/Sensor Safety Chrome (`Mute Mic` + `Stop & Review` + `Panic Discard`).
 * - Native `wingwalk-gpu` Metal/wgpu child-viewport mount slot (`data-ww-native-viewport="wingwalk-gpu"`).
 */
export class WingwalkStudioShell {
  readonly root: HTMLElement;
  readonly safetyChrome: SafetyChromeBar;
  readonly councilDrawer: DissentFirstCouncilDrawer;
  readonly approvalCockpit: RiskTieredApprovalCockpit;
  readonly gpuViewportSlot: HTMLDivElement;
  readonly scrubberInput: HTMLInputElement;
  private activeWorkspace: StudioWorkspaceTab = 'cockpit';
  private readonly panels = new Map<StudioWorkspaceTab, HTMLElement>();
  private readonly tabButtons = new Map<StudioWorkspaceTab, HTMLButtonElement>();

  constructor(doc: Document, callbacks: StudioShellCallbacks) {
    const shell = doc.createElement('div');
    shell.dataset['wingwalkStudio'] = '2';

    this.safetyChrome = new SafetyChromeBar(doc, {
      onStopAndReview: callbacks.onStopAndReview,
      onPanicDiscard: callbacks.onPanicDiscard,
      ...(callbacks.onToggleMuteMic ? { onToggleMuteMic: callbacks.onToggleMuteMic } : {}),
    });

    const nav = doc.createElement('nav');
    nav.setAttribute('role', 'tablist');
    nav.setAttribute('aria-label', 'Wingwalk Studio Workspaces');
    for (const ws of STUDIO_WORKSPACES) {
      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.id = `ww-tab-${ws.id}`;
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

    // Workspace 1: Cockpit (native GPU child viewport + Watch Me scrubber)
    const cockpitPanel = doc.createElement('section');
    cockpitPanel.id = 'ww-panel-cockpit';
    cockpitPanel.setAttribute('role', 'tabpanel');
    cockpitPanel.setAttribute('aria-labelledby', 'ww-tab-cockpit');
    this.gpuViewportSlot = doc.createElement('div');
    this.gpuViewportSlot.dataset['wwNativeViewport'] = 'wingwalk-gpu';
    this.gpuViewportSlot.setAttribute('aria-label', 'Native hardware-accelerated viewport');

    this.scrubberInput = doc.createElement('input');
    this.scrubberInput.type = 'range';
    this.scrubberInput.min = '0';
    this.scrubberInput.max = '1000';
    this.scrubberInput.value = '0';
    this.scrubberInput.setAttribute('aria-label', 'Watch Me timeline scrubber');
    this.scrubberInput.addEventListener('input', () => {
      callbacks.onScrubTimeMs?.(Number(this.scrubberInput.value));
    });
    cockpitPanel.append(this.gpuViewportSlot, this.scrubberInput);

    // Workspace 2: Threads & Diff (Dissent-First Council + Risk-Tiered T0-T3 Cockpit)
    const threadsPanel = doc.createElement('section');
    threadsPanel.id = 'ww-panel-threads_diff';
    threadsPanel.setAttribute('role', 'tabpanel');
    threadsPanel.setAttribute('aria-labelledby', 'ww-tab-threads_diff');
    this.councilDrawer = new DissentFirstCouncilDrawer(doc, {
      ...(callbacks.onStageRepair ? { onStageRepair: callbacks.onStageRepair } : {}),
      ...(callbacks.onCheckin ? { onCheckin: callbacks.onCheckin } : {}),
    });
    this.approvalCockpit = new RiskTieredApprovalCockpit(doc, {
      onApprove: callbacks.onApproveDiff,
      onReject: callbacks.onRejectDiff,
      ...(callbacks.onDeploy ? { onDeploy: callbacks.onDeploy } : {}),
    });
    threadsPanel.append(this.councilDrawer.root, this.approvalCockpit.root);

    // Workspace 3: Project & Guardrails
    const guardrailsPanel = doc.createElement('section');
    guardrailsPanel.id = 'ww-panel-project_guardrails';
    guardrailsPanel.setAttribute('role', 'tabpanel');
    guardrailsPanel.setAttribute('aria-labelledby', 'ww-tab-project_guardrails');
    guardrailsPanel.textContent =
      'Project bindings, WebAuthn keys, Risk Tiers (T0–T3), and Sandbox policy.';

    this.panels.set('cockpit', cockpitPanel);
    this.panels.set('threads_diff', threadsPanel);
    this.panels.set('project_guardrails', guardrailsPanel);

    shell.append(this.safetyChrome.root, nav, cockpitPanel, threadsPanel, guardrailsPanel);
    this.root = shell;
    this.setWorkspace('cockpit');
  }

  get workspace(): StudioWorkspaceTab {
    return this.activeWorkspace;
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

  updateChrome(state: SafetyChromeState): void {
    this.safetyChrome.update(state);
  }

  updateCouncil(session: ExplainSessionDto | null, mutationsEnabled: boolean): void {
    this.councilDrawer.updateSession(session, mutationsEnabled);
  }

  updateApproval(vm: ApprovalViewModel, repair: RepairProgress): void {
    this.approvalCockpit.render(vm, repair, this.councilDrawer.isMurderboardAcknowledged);
  }
}
