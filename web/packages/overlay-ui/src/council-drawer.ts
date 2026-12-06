import type { Diagnosis, ExplainSessionDto } from '@wingwalk/protocol';

export interface CouncilDrawerCallbacks {
  readonly onSubmitQuestionAnswer?: (answer: string) => void;
  readonly onMurderboardAckChange?: (acknowledged: boolean) => void;
  readonly onStageRepair?: (overrideMurderboard: boolean) => void;
  readonly onCheckin?: (action: 'extend' | 'proceed' | 'cancel', extraSecs?: number) => void;
}

/**
 * Dissent-First Council Drawer:
 * - Renders `session.idleWarning` + `Keep Waiting` / `Proceed` / `Cancel` controls during `loading`.
 * - Renders `diagnosis.murderboardObjections` (including `counterexample`) + explicit ack gate.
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
  private murderboardAck = false;
  private currentDiagnosis: Diagnosis | null = null;

  constructor(doc: Document, callbacks: CouncilDrawerCallbacks = {}) {
    this.doc = doc;
    this.callbacks = callbacks;

    const drawer = doc.createElement('section');
    drawer.className = 'ww-drawer ww-interactive';
    drawer.setAttribute('role', 'dialog');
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

  /**
   * Incremental update safe to call on every 250ms SSE tick without touching `questionInput` focus.
   */
  updateSession(session: ExplainSessionDto | null, mutationsEnabled: boolean): void {
    if (!session) {
      this.statusTextEl.textContent = 'Ready for inspection.';
      this.idleWarningEl.hidden = true;
      this.checkinControlsEl.hidden = true;
      return;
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
          h: diag.headline,
          w: diag.whatHappened,
          q: diag.questionForUser,
          b: diag.murderboardBlocked,
          o: diag.murderboardObjections,
          n: diag.seatNotes.length,
          c: diag.canFix,
          m: mutationsEnabled,
        })
      : 'none';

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

    // Dissent-First Murderboard Objections (including `counterexample`!) + explicit ack checkbox
    if (diag && (diag.murderboardBlocked || diag.murderboardObjections.length > 0)) {
      this.objectionsSection.hidden = false;
      this.objectionsSection.replaceChildren();
      const title = this.doc.createElement('strong');
      title.textContent = diag.murderboardBlocked
        ? 'Murderboard Blocked (T3 Critical) — Explicit Override Required'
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

      if (diag.murderboardBlocked) {
        const label = this.doc.createElement('label');
        label.style.display = 'flex';
        label.style.alignItems = 'center';
        label.style.gap = '6px';
        const cb = this.doc.createElement('input');
        cb.type = 'checkbox';
        cb.checked = this.murderboardAck;
        cb.addEventListener('change', () => {
          this.murderboardAck = cb.checked;
          this.callbacks.onMurderboardAckChange?.(cb.checked);
          this.renderActions(diag, mutationsEnabled);
        });
        const txt = this.doc.createElement('span');
        txt.textContent = 'I reviewed the Murderboard objections and accept responsibility to override.';
        label.append(cb, txt);
        this.objectionsSection.appendChild(label);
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
    const blocked = diag.murderboardBlocked && !this.murderboardAck;
    const stageBtn = this.doc.createElement('button');
    stageBtn.type = 'button';
    stageBtn.className = 'ww-btn warn';
    stageBtn.disabled = blocked;
    stageBtn.textContent = diag.murderboardBlocked
      ? 'Override Murderboard & Preview Fix'
      : 'Preview Fix Safely';
    stageBtn.addEventListener('click', () => {
      if (this.currentDiagnosis?.murderboardBlocked && !this.murderboardAck) return;
      this.callbacks.onStageRepair?.(Boolean(this.currentDiagnosis?.murderboardBlocked && this.murderboardAck));
    });
    this.actionSection.appendChild(stageBtn);
  }
}
