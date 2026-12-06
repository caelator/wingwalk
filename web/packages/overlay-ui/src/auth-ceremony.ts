import type { AuthChallengeInfo } from '@wingwalk/protocol';

export interface AuthCeremonyViewState {
  readonly summary: AuthChallengeInfo;
  readonly arming: boolean;
  readonly armingDwellMs: number;
  readonly readyForUserClick: boolean;
  readonly inFlight: boolean;
  readonly completed: boolean;
  readonly statusMessage: string;
}

export interface AuthCeremonyCallbacks {
  readonly loadChallengeInfo: (cid: string) => Promise<AuthChallengeInfo>;
  readonly executeWebAuthnAssertion: (summary: AuthChallengeInfo) => Promise<{ keyLabel: string }>;
  readonly onStateChange?: (state: AuthCeremonyViewState) => void;
  /** Arming dwell for T2/T3 actions (default 1200ms; injectable for fast tests). */
  readonly elevatedArmingDwellMs?: number;
}

/**
 * WYSIWYS `/auth` WebAuthn Ceremony Controller.
 *
 * Security & Human-Factors invariants:
 * 1. `init()` NEVER auto-fires `navigator.credentials.get()` on page load.
 * 2. For T2/T3 (`t2_high_impact`, `t3_critical_blast_radius`) or `gate2:deploy`/`gate1:revert`,
 *    enforces a brief arming dwell (~1.2s) before enabling the confirm button so users cannot
 *    reflex-click before reading the WYSIWYS summary.
 * 3. Only `confirmByUserGesture()` (after arming completes) invokes `executeWebAuthnAssertion`.
 */
export class WysiwysAuthCeremonyController {
  private readonly callbacks: AuthCeremonyCallbacks;
  private state: AuthCeremonyViewState | null = null;
  private armingTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(callbacks: AuthCeremonyCallbacks) {
    this.callbacks = callbacks;
  }

  get current(): AuthCeremonyViewState | null {
    return this.state;
  }

  private isElevated(summary: AuthChallengeInfo): boolean {
    return (
      summary.riskTier === 't2_high_impact' ||
      summary.riskTier === 't3_critical_blast_radius' ||
      summary.intent === 'gate2:deploy' ||
      summary.intent === 'gate1:revert'
    );
  }

  async init(challengeId: string): Promise<AuthCeremonyViewState> {
    if (this.armingTimer) {
      clearTimeout(this.armingTimer);
      this.armingTimer = null;
    }
    const cid = challengeId.trim();
    if (!cid) {
      throw new Error('Missing challenge ID (?cid=...).');
    }
    const summary = await this.callbacks.loadChallengeInfo(cid);
    const dwellMs = this.isElevated(summary) ? (this.callbacks.elevatedArmingDwellMs ?? 1200) : 0;

    this.state = {
      summary,
      arming: dwellMs > 0,
      armingDwellMs: dwellMs,
      readyForUserClick: dwellMs === 0,
      inFlight: false,
      completed: false,
      statusMessage:
        dwellMs > 0
          ? 'Review the high-impact action summary above… arming verification button.'
          : 'Review the action summary above, then click "Verify with Security Key".',
    };
    this.callbacks.onStateChange?.(this.state);

    if (dwellMs > 0) {
      this.armingTimer = setTimeout(() => {
        this.armingTimer = null;
        if (!this.state || this.state.completed) return;
        this.state = {
          ...this.state,
          arming: false,
          readyForUserClick: true,
          statusMessage: 'Review complete — click "Verify with Security Key" to touch your YubiKey.',
        };
        this.callbacks.onStateChange?.(this.state);
      }, dwellMs);
    }

    return this.state;
  }

  async confirmByUserGesture(): Promise<AuthCeremonyViewState> {
    if (!this.state || this.state.arming || !this.state.readyForUserClick || this.state.inFlight) {
      throw new Error('Ceremony is not ready for user confirmation.');
    }
    const summary = this.state.summary;
    this.state = {
      ...this.state,
      inFlight: true,
      statusMessage: 'Waiting for your Security Key touch…',
    };
    this.callbacks.onStateChange?.(this.state);
    try {
      const out = await this.callbacks.executeWebAuthnAssertion(summary);
      this.state = {
        ...this.state,
        inFlight: false,
        completed: true,
        readyForUserClick: false,
        statusMessage: `Verified with ${out.keyLabel}.`,
      };
      this.callbacks.onStateChange?.(this.state);
      return this.state;
    } catch (err) {
      this.state = {
        ...this.state,
        inFlight: false,
        completed: false,
        readyForUserClick: true,
        statusMessage: `Verification failed: ${err instanceof Error ? err.message : String(err)}`,
      };
      this.callbacks.onStateChange?.(this.state);
      throw err;
    }
  }

  dispose(): void {
    if (this.armingTimer) {
      clearTimeout(this.armingTimer);
      this.armingTimer = null;
    }
  }
}
