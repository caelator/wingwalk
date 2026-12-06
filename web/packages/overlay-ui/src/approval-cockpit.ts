import type { ApprovalViewModel, RepairProgress, RiskTier } from '@wingwalk/protocol';

export interface DiffLine {
  readonly kind: 'add' | 'del' | 'hunk' | 'ctx';
  readonly text: string;
}

export function parseUnifiedDiffLines(patchDiff: string): DiffLine[] {
  return patchDiff.split('\n').map((line) => {
    if (line.startsWith('@@')) return { kind: 'hunk', text: line };
    if (line.startsWith('+') && !line.startsWith('+++')) return { kind: 'add', text: line };
    if (line.startsWith('-') && !line.startsWith('---')) return { kind: 'del', text: line };
    return { kind: 'ctx', text: line };
  });
}

export function riskTierLabel(tier: RiskTier): string {
  switch (tier) {
    case 't0_read_only':
      return 'T0 · Read-Only';
    case 't1_local_source':
      return 'T1 · Local Source';
    case 't2_high_impact':
      return 'T2 · High Impact';
    case 't3_critical_blast_radius':
      return 'T3 · Critical Blast Radius';
  }
}

export function requiredTypedPhraseForTier(vm: ApprovalViewModel): string | null {
  if (vm.riskTier !== 't3_critical_blast_radius' && !vm.murderboardBlocked) return null;
  return vm.murderboardBlocked ? 'OVERRIDE' : 'CONFIRM';
}

export function isApprovalUnlocked(opts: {
  readonly vm: ApprovalViewModel;
  readonly murderboardAck: boolean;
  readonly warningAck: boolean;
  readonly typedPhrase: string;
}): boolean {
  const { vm, murderboardAck, warningAck, typedPhrase } = opts;
  if (vm.murderboardBlocked && !murderboardAck) return false;
  if ((vm.riskTier === 't2_high_impact' || vm.riskTier === 't3_critical_blast_radius') && !warningAck) {
    return false;
  }
  const phrase = requiredTypedPhraseForTier(vm);
  if (phrase && typedPhrase.trim().toUpperCase() !== phrase) {
    return false;
  }
  return true;
}

export interface ApprovalCockpitCallbacks {
  readonly onApprove: (patchSha256: string) => void;
  readonly onReject: () => void;
  readonly onRevert?: () => void;
  readonly onDeploy?: () => void;
}

/**
 * Risk-Tiered T0–T3 Approval Cockpit:
 * - Renders semantic file impact header (`vm.files`), `vm.commandsToRun`, and pinned `vm.riskFlags` + `repair.securityWarnings`.
 * - Enforces T2 warning-acknowledgement checkbox AND T3 typed confirmation phrase (`CONFIRM` / `OVERRIDE`).
 * - Enforces `>= 16px` spatial separation between `Approve` and `Reject` CTAs.
 */
export class RiskTieredApprovalCockpit {
  readonly root: HTMLElement;
  private readonly doc: Document;
  private readonly callbacks: ApprovalCockpitCallbacks;
  private warningAck = false;
  private typedPhrase = '';
  private lastPatchSha = '';

  constructor(doc: Document, callbacks: ApprovalCockpitCallbacks) {
    this.doc = doc;
    this.callbacks = callbacks;
    const container = doc.createElement('section');
    container.className = 'ww-card ww-interactive';
    container.setAttribute('aria-label', 'Repair Approval Cockpit');
    this.root = container;
  }

  render(vm: ApprovalViewModel, repair: RepairProgress, murderboardAck: boolean): void {
    if (vm.patchSha256 !== this.lastPatchSha) {
      this.lastPatchSha = vm.patchSha256;
      this.warningAck = false;
      this.typedPhrase = '';
    }

    this.root.replaceChildren();

    const header = this.doc.createElement('div');
    header.style.display = 'flex';
    header.style.justifyContent = 'space-between';
    header.style.alignItems = 'center';
    header.style.gap = '8px';

    const tierBadge = this.doc.createElement('span');
    tierBadge.className = 'ww-slot';
    tierBadge.dataset['riskTier'] = vm.riskTier;
    tierBadge.textContent = riskTierLabel(vm.riskTier);

    const status = this.doc.createElement('strong');
    status.textContent = `${repair.phase}: ${repair.statusLine}`;

    header.append(status, tierBadge);
    this.root.appendChild(header);

    // Semantic File Impact Header (`vm.files`)
    if (vm.files.length > 0) {
      const filesBox = this.doc.createElement('div');
      filesBox.className = 'ww-card';
      filesBox.dataset['section'] = 'files';
      const fTitle = this.doc.createElement('strong');
      fTitle.textContent = `Impacted Files (${vm.files.length}) · ${vm.workspacePath}`;
      filesBox.appendChild(fTitle);
      for (const f of vm.files) {
        const tags: string[] = [];
        if (f.isNewFile) tags.push('NEW');
        if (f.isDeleted) tags.push('DELETED');
        if (f.isTestFile) tags.push('TEST');
        if (f.touchesSensitiveSurface) tags.push('SENSITIVE');
        const row = this.doc.createElement('div');
        row.style.fontFamily = 'var(--ww-font-mono)';
        row.style.fontSize = '11px';
        row.textContent = `${f.path} (+${f.addedLines}/-${f.removedLines})${tags.length ? ` [${tags.join(', ')}]` : ''}`;
        filesBox.appendChild(row);
      }
      this.root.appendChild(filesBox);
    }

    // Commands to run (`vm.commandsToRun`)
    if (vm.commandsToRun && vm.commandsToRun.length > 0) {
      const cmdBox = this.doc.createElement('div');
      cmdBox.className = 'ww-card';
      cmdBox.dataset['section'] = 'commands';
      const cTitle = this.doc.createElement('strong');
      cTitle.textContent = 'Commands to Execute';
      cmdBox.appendChild(cTitle);
      for (const cmd of vm.commandsToRun) {
        const line = this.doc.createElement('div');
        line.style.fontFamily = 'var(--ww-font-mono)';
        line.style.fontSize = '11px';
        line.textContent = `$ ${cmd}`;
        cmdBox.appendChild(line);
      }
      this.root.appendChild(cmdBox);
    }

    // Pinned Risk Flags + Security Warnings (always visible above diff!)
    const pinnedNotices = [
      ...vm.riskFlags.map((f) => `[${f.severity.toUpperCase()}] ${f.summary}${f.path ? ` (${f.path})` : ''}`),
      ...repair.securityWarnings.map((w) => `Security Warning: ${w}`),
    ];
    if (pinnedNotices.length > 0) {
      const warnBox = this.doc.createElement('div');
      warnBox.className = 'ww-card';
      warnBox.setAttribute('role', 'alert');
      for (const notice of Array.from(new Set(pinnedNotices))) {
        const line = this.doc.createElement('div');
        line.textContent = notice;
        warnBox.appendChild(line);
      }
      this.root.appendChild(warnBox);
    }

    const worktreeOk = vm.worktreeVerifyPassed ?? repair.worktreeVerifyPassed;
    if (worktreeOk !== undefined && worktreeOk !== null) {
      const vt = this.doc.createElement('div');
      vt.textContent = `Worktree check: ${worktreeOk ? 'PASSED' : 'FAILED'}${
        repair.worktreeVerifySummary ? ` — ${repair.worktreeVerifySummary}` : ''
      }`;
      this.root.appendChild(vt);
    }

    const diffStr = vm.diffText ?? repair.patchDiff;
    if (diffStr) {
      const pre = this.doc.createElement('pre');
      pre.className = 'ww-diff';
      for (const dLine of parseUnifiedDiffLines(diffStr)) {
        const div = this.doc.createElement('div');
        div.className = dLine.kind === 'ctx' ? 'ww-diff-line' : `ww-diff-line ${dLine.kind}`;
        div.textContent = dLine.text;
        pre.appendChild(div);
      }
      this.root.appendChild(pre);
    }

    let approveBtnRef: HTMLButtonElement | null = null;
    const syncApproveState = () => {
      if (!approveBtnRef) return;
      approveBtnRef.disabled = !isApprovalUnlocked({
        vm,
        murderboardAck,
        warningAck: this.warningAck,
        typedPhrase: this.typedPhrase,
      });
    };

    // T2 / T3 Warning Acknowledgement Checkbox + T3 Typed Phrase Gate
    if (repair.phase === 'AWAITING_DIFF_APPROVAL') {
      if (vm.riskTier === 't2_high_impact' || vm.riskTier === 't3_critical_blast_radius') {
        const label = this.doc.createElement('label');
        label.style.display = 'flex';
        label.style.alignItems = 'center';
        label.style.gap = '6px';
        const cb = this.doc.createElement('input');
        cb.type = 'checkbox';
        cb.checked = this.warningAck;
        cb.addEventListener('change', () => {
          this.warningAck = cb.checked;
          syncApproveState();
        });
        const span = this.doc.createElement('span');
        span.textContent = 'I reviewed the impacted files, commands, and risk flags above.';
        label.append(cb, span);
        this.root.appendChild(label);
      }

      const requiredPhrase = requiredTypedPhraseForTier(vm);
      if (requiredPhrase) {
        const phraseWrap = this.doc.createElement('div');
        phraseWrap.style.display = 'grid';
        phraseWrap.style.gap = '4px';
        const pLabel = this.doc.createElement('label');
        pLabel.textContent = `Type "${requiredPhrase}" to unlock T3 approval:`;
        const pInput = this.doc.createElement('input');
        pInput.type = 'text';
        pInput.value = this.typedPhrase;
        pInput.placeholder = requiredPhrase;
        pInput.setAttribute('aria-label', `Type ${requiredPhrase} to confirm`);
        pInput.addEventListener('input', () => {
          this.typedPhrase = pInput.value;
          syncApproveState();
        });
        phraseWrap.append(pLabel, pInput);
        this.root.appendChild(phraseWrap);
      }
    }

    // Spatial separation >= 16px between destructive/high-stakes Approve and Reject CTAs
    const actions = this.doc.createElement('div');
    actions.style.display = 'flex';
    actions.style.gap = '16px';
    actions.style.alignItems = 'center';

    if (repair.phase === 'AWAITING_DIFF_APPROVAL' && (vm.patchSha256 || repair.patchSha256)) {
      const sha = vm.patchSha256 || repair.patchSha256 || '';
      const approveBtn = this.doc.createElement('button');
      approveBtn.type = 'button';
      approveBtn.className = 'ww-btn warn';
      approveBtn.textContent = 'Approve & Apply Patch';
      approveBtnRef = approveBtn;
      syncApproveState();
      approveBtn.addEventListener('click', () => {
        if (
          !isApprovalUnlocked({
            vm,
            murderboardAck,
            warningAck: this.warningAck,
            typedPhrase: this.typedPhrase,
          })
        ) {
          return;
        }
        this.callbacks.onApprove(sha);
      });

      const rejectBtn = this.doc.createElement('button');
      rejectBtn.type = 'button';
      rejectBtn.className = 'ww-btn danger';
      rejectBtn.textContent = 'Reject Patch';
      rejectBtn.addEventListener('click', () => this.callbacks.onReject());

      actions.append(approveBtn, rejectBtn);
    }

    if (repair.canRevert && !repair.reverted && this.callbacks.onRevert) {
      const undoBtn = this.doc.createElement('button');
      undoBtn.type = 'button';
      undoBtn.className = 'ww-btn';
      undoBtn.textContent = 'Undo Patch';
      undoBtn.addEventListener('click', () => this.callbacks.onRevert?.());
      actions.appendChild(undoBtn);
    }

    if (repair.phase === 'COMPLETED' && this.callbacks.onDeploy) {
      const deployBtn = this.doc.createElement('button');
      deployBtn.type = 'button';
      deployBtn.className = 'ww-btn primary';
      deployBtn.textContent = 'Publish Live (Gate 2)';
      deployBtn.addEventListener('click', () => this.callbacks.onDeploy?.());
      actions.appendChild(deployBtn);
    }

    if (actions.childElementCount > 0) {
      this.root.appendChild(actions);
    }
  }
}
