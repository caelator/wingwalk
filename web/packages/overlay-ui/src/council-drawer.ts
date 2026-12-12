import type { Diagnosis, ExplainSessionDto } from '@wingwalk/protocol';

export interface CouncilDrawerCallbacks {
  readonly role?: 'region' | 'dialog';
  readonly onSubmitQuestionAnswer?: (answer: string) => void;
  readonly onMurderboardAckChange?: (acknowledged: boolean) => void;
  readonly onStageRepair?: () => void;
  readonly onCheckin?: (action: 'extend' | 'proceed' | 'cancel', extraSecs?: number) => void;
}

/**
 * Dissent-First Council Drawer:
 * - Renders `session.idleWarning` + `Keep Waiting` / `Proceed` / `Cancel` controls during `loading`.
 * - Renders `diagnosis.murderboardObjections` (including `counterexample`).
 * - Renders `diagnosis.questionForUser` with Enter-to-submit reply input preserved across SSE ticks.
 * - Renders individual `diagnosis.seatNotes` for transparent deliberation.
 */
export class DissentFirstCouncilDrawer {
  readonly root: HTMLElement;
  private readonly doc: Document;
  private readonly callbacks: CouncilDrawerCallbacks;
  private readonly statusSection: HTMLDivElement;
  private readonly statusTextEl: HTMLDivElement;
  private readonly idleWarningEl: HTMLDivElement;
  private readonly checkinControlsEl: HTMLDivElement;
  private readonly headlineEl: HTMLHeadingElement;
  private readonly summaryEl: HTMLParagraphElement;
  private readonly questionSection: HTMLDivElement;
  private readonly questionPromptEl: HTMLDivElement;
  private readonly questionInput: HTMLInputElement;
  private readonly objectionsSection: HTMLDivElement;
  private readonly seatNotesSection: HTMLDivElement;
  private readonly actionSection: HTMLDivElement;
  private lastDiagnosisSig = '';
  private lastCanonicalId = '';
  private murderboardAck = false;
  private currentDiagnosis: Diagnosis | null = null;
  private lastMutationsEnabled = false;

  constructor(doc: Document, callbacks: CouncilDrawerCallbacks = {}) {
    this.doc = doc;
    this.callbacks = callbacks;

    const drawer = doc.createElement('section');
    drawer.className = 'ww-drawer ww-interactive';
    drawer.setAttribute('role', callbacks.role ?? 'region');
    drawer.setAttribute('aria-label', 'Wingwalk AI Council');

    this.statusSection = doc.createElement('div');
    this.statusSection.className = 'ww-card';
    this.statusSection.setAttribute('role', 'status');
    this.statusSection.setAttribute('aria-live', 'polite');

    this.statusTextEl = doc.createElement('div');
    this.idleWarningEl = doc.createElement('div');
    this.idleWarningEl.hidden = true;
    this.idleWarningEl.style.color = 'var(--ww-warning-soft-fg)';

    this.checkinControlsEl = doc.createElement('div');
    this.checkinControlsEl.hidden = true;
    this.checkinControlsEl.style.display = 'flex';
    this.checkinControlsEl.style.gap = '8px';
    this.checkinControlsEl.style.flexWrap = 'wrap';

    const keepWaitingBtn = doc.createElement('button');
    keepWaitingBtn.type = 'button';
    keepWaitingBtn.className = 'ww-btn';
    keepWaitingBtn.textContent = 'Keep Waiting (+3m)';
    keepWaitingBtn.addEventListener('click', () => this.callbacks.onCheckin?.('extend', 180));

    const proceedBtn = doc.createElement('button');
    proceedBtn.type = 'button';
    proceedBtn.className = 'ww-btn primary';
    proceedBtn.textContent = 'Proceed';
    proceedBtn.addEventListener('click', () => this.callbacks.onCheckin?.('proceed'));

    const cancelBtn = doc.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'ww-btn danger';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', () => this.callbacks.onCheckin?.('cancel'));

    this.checkinControlsEl.append(keepWaitingBtn, proceedBtn, cancelBtn);
    this.statusSection.append(this.statusTextEl, this.idleWarningEl, this.checkinControlsEl);

    this.headlineEl = doc.createElement('h2');
    this.headlineEl.style.margin = '0';
    this.headlineEl.style.fontSize = '15px';

    this.summaryEl = doc.createElement('p');
    this.summaryEl.style.margin = '0';
    this.summaryEl.style.fontSize = '13px';

    // Persistent clarifying-question input (Enter-to-submit; preserved across SSE re-renders!)
    this.questionSection = doc.createElement('div');
    this.questionSection.className = 'ww-card';
    this.questionSection.hidden = true;
    this.questionPromptEl = doc.createElement('div');
    this.questionPromptEl.style.fontWeight = '600';
    this.questionInput = doc.createElement('input');
    this.questionInput.type = 'text';
    this.questionInput.placeholder = 'Answer clarifying question…';
    this.questionInput.setAttribute('aria-label', 'Clarifying question response');

    const submitQuestion = () => {
      const val = this.questionInput.value.trim();
      if (!val) return;
      this.questionInput.value = '';
      this.callbacks.onSubmitQuestionAnswer?.(val);
    };
    this.questionInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        submitQuestion();
      }
    });

    const replyBtn = doc.createElement('button');
    replyBtn.type = 'button';
    replyBtn.className = 'ww-btn primary';
    replyBtn.textContent = 'Reply';
    replyBtn.addEventListener('click', submitQuestion);
    this.questionSection.append(this.questionPromptEl, this.questionInput, replyBtn);

    this.objectionsSection = doc.createElement('div');
    this.objectionsSection.className = 'ww-card';
    this.objectionsSection.hidden = true;

    this.seatNotesSection = doc.createElement('div');
    this.seatNotesSection.className = 'ww-card';
    this.seatNotesSection.hidden = true;

    this.actionSection = doc.createElement('div');
    this.actionSection.style.display = 'flex';
    this.actionSection.style.gap = '12px';

    drawer.append(
      this.statusSection,
      this.headlineEl,
      this.summaryEl,
      this.objectionsSection,
      this.questionSection,
      this.seatNotesSection,
      this.actionSection
    );
    this.root = drawer;
  }

  get isMurderboardAcknowledged(): boolean {
    return this.murderboardAck;
  }

  setMurderboardAcknowledged(acknowledged: boolean): void {
    if (this.murderboardAck === acknowledged) return;
    this.murderboardAck = acknowledged;
    this.lastDiagnosisSig = '';
    if (this.currentDiagnosis) {
      this.renderActions(this.currentDiagnosis, this.lastMutationsEnabled);
    }
  }

  /**
   * Incremental update safe to call on every 250ms SSE tick without touching `questionInput` focus.
   */
  updateSession(session: ExplainSessionDto | null, mutationsEnabled: boolean): void {
    this.lastMutationsEnabled = mutationsEnabled;
    if (!session) {
      this.statusTextEl.textContent = 'Ready for inspection.';
      this.idleWarningEl.hidden = true;
      this.checkinControlsEl.hidden = true;
      this.headlineEl.textContent = '';
      this.summaryEl.textContent = '';
      this.questionSection.hidden = true;
      this.questionPromptEl.textContent = '';
      this.objectionsSection.hidden = true;
      this.objectionsSection.replaceChildren();
      this.seatNotesSection.hidden = true;
      this.seatNotesSection.replaceChildren();
      this.actionSection.replaceChildren();
      this.lastDiagnosisSig = '';
      this.lastCanonicalId = '';
      this.currentDiagnosis = null;
      this.murderboardAck = false;
      return;
    }

    if (session.canonicalId !== this.lastCanonicalId) {
      this.lastCanonicalId = session.canonicalId;
      this.murderboardAck = false;
      this.lastDiagnosisSig = '';
    }

    if (session.loading) {
      const seatSummary = session.liveSeats
        .map((s) => `${s.office} (${s.seatId}): ${s.state}`)
        .join(' · ');
      this.statusTextEl.textContent =
        `Deliberating (${session.deliberation}, round ${session.currentRound}/${session.totalRounds})` +
        (seatSummary ? ` — ${seatSummary}` : '');
      if (session.idleWarning) {
        this.idleWarningEl.hidden = false;
        this.idleWarningEl.textContent = session.idleWarning;
      } else {
        this.idleWarningEl.hidden = true;
      }
      this.checkinControlsEl.hidden = false;
    } else if (session.error) {
      this.statusTextEl.textContent = `Error: ${session.error}`;
      this.idleWarningEl.hidden = true;
      this.checkinControlsEl.hidden = true;
    } else {
      this.statusTextEl.textContent = session.diagnosis?.seatSummary ?? 'Analysis complete.';
      this.idleWarningEl.hidden = true;
      this.checkinControlsEl.hidden = true;
    }

    const diag = session.diagnosis ?? null;
    this.currentDiagnosis = diag;
    const sig = diag
      ? JSON.stringify({
          id: session.canonicalId,
          h: diag.headline,
          w: diag.whatHappened,
          q: diag.questionForUser,
          b: diag.murderboardBlocked,
          o: diag.murderboardObjections,
          n: diag.seatNotes.map((sn) => `${sn.seatId}:${sn.summary}`),
          c: diag.canFix,
          m: mutationsEnabled,
          a: this.murderboardAck,
        })
      : `none:${session.canonicalId}`;

    if (sig === this.lastDiagnosisSig) {
      return;
    }
    const prevHeadline = this.headlineEl.textContent;
    this.lastDiagnosisSig = sig;
    if (diag && prevHeadline !== diag.headline) {
      this.murderboardAck = false;
    }

    this.headlineEl.textContent = diag?.headline ?? '';
    this.summaryEl.textContent = diag?.whatHappened ?? '';

    const q = diag?.questionForUser?.trim() ?? '';
    if (q) {
      this.questionSection.hidden = false;
      this.questionPromptEl.textContent = `Question for you: ${q}`;
    } else {
      this.questionSection.hidden = true;
    }

    // Dissent-First Murderboard Objections (including `counterexample`!)
    if (diag && (diag.murderboardBlocked || diag.murderboardObjections.length > 0)) {
      this.objectionsSection.hidden = false;
      this.objectionsSection.replaceChildren();
      const title = this.doc.createElement('strong');
      title.textContent = diag.murderboardBlocked
        ? 'Murderboard Blocked (T3 Critical) — resolve objections before staging'
        : 'Murderboard Panelist Objections';
      this.objectionsSection.appendChild(title);

      for (const obj of diag.murderboardObjections) {
        const row = this.doc.createElement('div');
        row.textContent = `[${obj.severity.toUpperCase()} · ${obj.verdict.toUpperCase()}] ${obj.office} (${obj.seatId}): ${obj.summary}`;
        this.objectionsSection.appendChild(row);
        if (obj.counterexample && obj.counterexample.trim()) {
          const ce = this.doc.createElement('div');
          ce.style.fontFamily = 'var(--ww-font-mono)';
          ce.style.fontSize = '11px';
          ce.textContent = `Counterexample: ${obj.counterexample}`;
          this.objectionsSection.appendChild(ce);
        }
      }

    } else {
      this.objectionsSection.hidden = true;
    }

    if (diag && diag.seatNotes.length > 0) {
      this.seatNotesSection.hidden = false;
      this.seatNotesSection.replaceChildren();
      const hdr = this.doc.createElement('strong');
      hdr.textContent = `Council Seat Notes (${diag.seatNotes.length})`;
      this.seatNotesSection.appendChild(hdr);
      for (const note of diag.seatNotes) {
        const item = this.doc.createElement('div');
        item.textContent = `${note.office} (${note.seatId}${note.model ? ` · ${note.model}` : ''}): ${note.summary}`;
        this.seatNotesSection.appendChild(item);
      }
    } else {
      this.seatNotesSection.hidden = true;
    }

    this.renderActions(diag, mutationsEnabled);
  }

  private renderActions(diag: Diagnosis | null, mutationsEnabled: boolean): void {
    this.actionSection.replaceChildren();
    if (!diag || !diag.canFix) return;
    if (!mutationsEnabled) {
      const ro = this.doc.createElement('span');
      ro.textContent = 'Read-only bridge (mutations disabled).';
      this.actionSection.appendChild(ro);
      return;
    }
    const blocked = diag.murderboardBlocked;
    const stageBtn = this.doc.createElement('button');
    stageBtn.type = 'button';
    stageBtn.className = 'ww-btn warn';
    stageBtn.disabled = blocked;
    stageBtn.textContent = diag.murderboardBlocked
      ? 'Resolve blocking objections first'
      : 'Preview Fix Safely';
    stageBtn.addEventListener('click', () => {
      if (this.currentDiagnosis?.murderboardBlocked) return;
      this.callbacks.onStageRepair?.();
    });
    this.actionSection.appendChild(stageBtn);
  }
}
