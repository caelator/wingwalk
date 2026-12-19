export type SafetyChromeMode = 'idle' | 'select' | 'watch' | 'speak' | 'watch_speak';
export type ExecutionMode = 'read_only' | 'worktree' | 'direct_live';

export interface SafetyChromeState {
  readonly mode: SafetyChromeMode;
  readonly executionMode?: ExecutionMode;
  readonly targetLabel: string;
  readonly workspaceLabel?: string;
  readonly micLive: boolean;
  readonly micAvailable?: boolean;
  readonly watchLabel?: string;
  readonly watchLive: boolean;
  readonly remoteInputActive?: boolean;
  readonly simulated: boolean;
  readonly elapsedMs: number;
  readonly caption?: string;
}

export interface SafetyChromeCallbacks {
  readonly onStopAndReview: () => void;
  readonly onPanicDiscard: () => void;
  readonly onToggleMuteMic?: () => void;
}

function formatClock(ms: number): string {
  const sec = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}

/**
 * 4-Slot Global Safety Chrome (`Mode`, `Target`, `Sensor`, `Action`):
 * - Displays execution posture (`read_only` / `worktree` / `direct_live`) and `remoteInputActive` caution.
 * - Binds `--ww-sensor-*` token classes (`ww-sensor-mic-live`, `ww-sensor-watch-live`, `ww-sensor-sim`,
 *   `ww-sensor-remote`, `ww-sensor-worktree`, `ww-sensor-caution`).
 * - Provides `Mute Mic`, `Stop & Review`, and `Panic Discard` without destroying button focus on ticks.
 */
export class SafetyChromeBar {
  readonly root: HTMLElement;
  private readonly modeSlot: HTMLSpanElement;
  private readonly targetSlot: HTMLSpanElement;
  private readonly sensorSlot: HTMLSpanElement;
  private readonly timerEl: HTMLSpanElement;
  private readonly muteMicBtn: HTMLButtonElement;
  private readonly stopBtn: HTMLButtonElement;
  private readonly discardBtn: HTMLButtonElement;

  constructor(doc: Document, callbacks: SafetyChromeCallbacks) {
    const bar = doc.createElement('div');
    bar.className = 'ww-safety-bar ww-interactive';
    bar.setAttribute('role', 'region');
    bar.setAttribute('aria-label', 'Wingwalk live capture status');

    this.modeSlot = doc.createElement('span');
    this.modeSlot.className = 'ww-slot';
    this.modeSlot.dataset['slot'] = 'mode';

    this.targetSlot = doc.createElement('span');
    this.targetSlot.className = 'ww-slot';
    this.targetSlot.dataset['slot'] = 'target';

    this.sensorSlot = doc.createElement('span');
    this.sensorSlot.className = 'ww-slot';
    this.sensorSlot.dataset['slot'] = 'sensor';
    this.sensorSlot.setAttribute('role', 'status');
    this.sensorSlot.setAttribute('aria-live', 'polite');

    this.timerEl = doc.createElement('span');
    this.timerEl.dataset['slot'] = 'timer';

    this.muteMicBtn = doc.createElement('button');
    this.muteMicBtn.type = 'button';
    this.muteMicBtn.className = 'ww-btn';
    this.muteMicBtn.textContent = 'Mute Mic';
    this.muteMicBtn.addEventListener('click', () => callbacks.onToggleMuteMic?.());

    this.stopBtn = doc.createElement('button');
    this.stopBtn.type = 'button';
    this.stopBtn.className = 'ww-btn primary';
    this.stopBtn.textContent = 'Stop & Review';
    this.stopBtn.addEventListener('click', () => callbacks.onStopAndReview());

    this.discardBtn = doc.createElement('button');
    this.discardBtn.type = 'button';
    this.discardBtn.className = 'ww-btn danger';
    this.discardBtn.textContent = 'Panic Discard';
    this.discardBtn.setAttribute('aria-label', 'Panic Discard recording immediately without sending');
    this.discardBtn.addEventListener('click', () => callbacks.onPanicDiscard());

    bar.append(
      this.modeSlot,
      this.targetSlot,
      this.sensorSlot,
      this.timerEl,
      this.muteMicBtn,
      this.stopBtn,
      this.discardBtn
    );
    this.root = bar;
  }

  update(state: SafetyChromeState): void {
    const modeLabel =
      state.mode === 'watch_speak'
        ? 'WATCH + SPEAK'
        : state.mode === 'watch'
          ? 'WATCH'
          : state.mode === 'speak'
            ? 'SPEAK'
            : state.mode === 'select'
              ? 'SELECT'
              : 'IDLE';
    const execLabel =
      state.executionMode === 'direct_live'
        ? 'DIRECT LIVE'
        : state.executionMode === 'worktree'
          ? 'WORKTREE'
          : state.executionMode === 'read_only'
            ? 'READ-ONLY'
            : '';
    this.modeSlot.textContent = [modeLabel, execLabel, state.simulated ? 'SIM' : '']
      .filter(Boolean)
      .join(' · ');
    this.modeSlot.className = state.simulated
      ? 'ww-slot ww-sensor-sim'
      : state.executionMode === 'direct_live'
        ? 'ww-slot ww-sensor-caution'
        : state.executionMode === 'worktree'
          ? 'ww-slot ww-sensor-worktree'
          : 'ww-slot';

    const ws = state.workspaceLabel?.trim() ?? '';
    const base = ws && ws !== '.' && ws !== '—' ? ws.split('/').filter(Boolean).pop() || ws : '';
    const showBase = base && base !== state.targetLabel.trim();
    this.targetSlot.textContent = showBase ? `${state.targetLabel} (${base})` : state.targetLabel;
    this.targetSlot.title = ws && ws !== '.' && ws !== '—' ? `${state.targetLabel} — ${ws}` : state.targetLabel;
    this.targetSlot.className = state.remoteInputActive
      ? 'ww-slot ww-sensor-caution'
      : state.targetLabel.toLowerCase().includes('remote')
        ? 'ww-slot ww-sensor-remote'
        : 'ww-slot';

    const sensors: string[] = [];
    if (state.watchLive) sensors.push(state.watchLabel ?? 'WATCH LIVE');
    if (state.micLive) sensors.push('MIC LIVE');
    if (state.remoteInputActive) sensors.push('REMOTE INPUT ARMED');
    this.sensorSlot.textContent =
      sensors.length > 0 ? sensors.join(' · ') : 'SENSORS OFF';
    this.sensorSlot.className = state.remoteInputActive
      ? 'ww-slot ww-sensor-caution'
      : state.watchLive
        ? 'ww-slot ww-sensor-watch-live'
        : state.micLive
          ? 'ww-slot ww-sensor-mic-live'
          : 'ww-slot';

    this.timerEl.textContent = formatClock(state.elapsedMs);

    const active = state.watchLive || state.micLive;
    this.muteMicBtn.hidden = !active || state.micAvailable === false;
    this.muteMicBtn.textContent = state.micLive ? 'Mute Mic' : 'Unmute Mic';
    this.muteMicBtn.setAttribute('aria-pressed', state.micLive ? 'false' : 'true');
    this.stopBtn.hidden = !active;
    this.discardBtn.hidden = !active;
  }
}
