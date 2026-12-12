import { validateWatchEvent, type WatchEvent } from '@wingwalk/protocol';
import { isSensitiveInputElement, redactTextForTarget, sanitizeTelemetryEvent } from './redaction.ts';

export const MAIN_TAP_EVENT_PREFIX = 'wingwalk-main-tap:';
const MAX_MAIN_EVENTS_PER_SEC = 50;
const FILTERED_MUTATION_ATTRS = [
  'class',
  'style',
  'hidden',
  'disabled',
  'aria-expanded',
  'aria-invalid',
  'data-state',
];

export interface DomCollectorOptions {
  readonly startEpochMs: number;
  readonly isOwnNode: (node: Node | EventTarget | null) => boolean;
  readonly onEvent: (ev: WatchEvent) => void;
  readonly onFrameDt?: (dtMs: number) => void;
  readonly mainTapNonce?: string;
}

/**
 * Resolves the deepest un-retargeted event target across open Shadow DOM boundaries.
 */
export function resolveDeepEventTarget(e: {
  readonly target: EventTarget | null;
  composedPath?: () => EventTarget[];
}): EventTarget | null {
  if (typeof e.composedPath === 'function') {
    const path = e.composedPath();
    if (path.length > 0) return path[0] ?? e.target;
  }
  return e.target;
}

/**
 * Checks whether an event originated inside a sensitive input or `[data-wingwalk-redact]` subtree,
 * traversing `composedPath()` so open Shadow DOM password/OTP/CC inputs cannot bypass redaction.
 */
export function isSensitiveEventPath(
  e: { readonly target: EventTarget | null; composedPath?: () => EventTarget[] },
  activeElement?: unknown
): boolean {
  if (typeof e.composedPath === 'function') {
    for (const node of e.composedPath()) {
      if (isSensitiveInputElement(node)) return true;
    }
  }
  if (isSensitiveInputElement(e.target)) return true;
  if (activeElement && isSensitiveInputElement(activeElement)) return true;
  return false;
}

export function selectorForElement(target: Element | null): string | null {
  if (!target || target.nodeType !== 1) return null;
  if (target.id) return `#${target.id}`;
  const tag = (target.tagName || 'el').toLowerCase();
  const cls =
    typeof target.className === 'string'
      ? target.className.trim().split(/\s+/).filter(Boolean).slice(0, 2).join('.')
      : '';
  return cls ? `${tag}.${cls}` : tag;
}

function modifierList(e: KeyboardEvent | MouseEvent): string[] {
  const out: string[] = [];
  if (e.metaKey) out.push('cmd');
  if (e.ctrlKey && !e.metaKey) out.push('ctrl');
  if (e.altKey) out.push('alt');
  if (e.shiftKey) out.push('shift');
  return out;
}

/**
 * Tier 1 (`ISOLATED` world) DOM telemetry collector:
 * - Captures clicks, drags, scrolls, bounded filtered MutationObserver, rAF jank, and safe input.
 * - Suppresses keylogging & redacts values on password/credential/CC/OTP/sensitive inputs.
 * - Receives & strictly schema-validates rate-limited MAIN-world telemetry events.
 */
export class IsolatedDomCollector {
  private readonly opts: DomCollectorOptions;
  private readonly cleanups: (() => void)[] = [];
  private rafId: number | null = null;
  private running = false;
  private mainEventsWindowStart = 0;
  private mainEventsInWindow = 0;

  constructor(opts: DomCollectorOptions) {
    this.opts = opts;
  }

  private tNow(): number {
    return Math.max(0, Math.round(Date.now() - this.opts.startEpochMs));
  }

  private isOwnEvent(e: Event): boolean {
    if (typeof e.composedPath === 'function') {
      return e.composedPath().some((n) => this.opts.isOwnNode(n));
    }
    return this.opts.isOwnNode(e.target);
  }

  private emit(ev: WatchEvent): void {
    this.opts.onEvent(sanitizeTelemetryEvent(ev));
  }

  /**
   * Validates and ingests an untrusted payload arriving from the MAIN-world tap.
   * Enforces nonce match, per-second rate cap, and strict `@wingwalk/protocol` schema validation.
   */
  ingestMainWorldPayload(raw: unknown): boolean {
    const now = Date.now();
    if (now - this.mainEventsWindowStart >= 1000) {
      this.mainEventsWindowStart = now;
      this.mainEventsInWindow = 0;
    }
    if (this.mainEventsInWindow >= MAX_MAIN_EVENTS_PER_SEC) {
      return false;
    }
    const validated = validateWatchEvent(raw);
    if (!validated) return false;
    this.mainEventsInWindow += 1;
    this.emit(validated);
    return true;
  }

  start(): void {
    if (this.running) return;
    this.running = true;

    const addL = <K extends keyof DocumentEventMap>(
      target: Document | Window,
      name: K | string,
      fn: EventListener,
      capture = true
    ) => {
      target.addEventListener(name, fn, capture);
      this.cleanups.push(() => target.removeEventListener(name, fn, capture));
    };

    let dragStart: { t: number; x: number; y: number; target: Element | null } | null = null;

    addL(document, 'mousedown', (ev) => {
      const e = ev as MouseEvent;
      if (this.isOwnEvent(e)) return;
      const deepTarget = resolveDeepEventTarget(e);
      dragStart = {
        t: this.tNow(),
        x: e.clientX,
        y: e.clientY,
        target: deepTarget instanceof Element ? deepTarget : null,
      };
    });

    addL(document, 'mouseup', (ev) => {
      const e = ev as MouseEvent;
      if (this.isOwnEvent(e) || !dragStart) return;
      const d = dragStart;
      dragStart = null;
      const dist = Math.hypot(e.clientX - d.x, e.clientY - d.y);
      if (dist >= 10) {
        this.emit({
          tMs: this.tNow(),
          type: 'pointer_drag',
          x0: d.x,
          y0: d.y,
          x1: e.clientX,
          y1: e.clientY,
          distancePx: dist,
          durationMs: Math.max(1, this.tNow() - d.t),
          targetText: redactTextForTarget(d.target, d.target?.textContent),
        });
      }
    });

    addL(document, 'click', (ev) => {
      const e = ev as MouseEvent;
      if (this.isOwnEvent(e)) return;
      const deepTarget = resolveDeepEventTarget(e);
      const el = deepTarget instanceof Element ? deepTarget : null;
      this.emit({
        tMs: this.tNow(),
        type: 'pointer_click',
        x: e.clientX,
        y: e.clientY,
        button: e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left',
        modifiers: modifierList(e),
        targetText: isSensitiveEventPath(e)
          ? '[REDACTED]'
          : redactTextForTarget(el, el?.getAttribute('aria-label') ?? el?.textContent),
        targetSelector: selectorForElement(el),
        doubleClick: e.detail >= 2,
      });
    });

    addL(document, 'keydown', (ev) => {
      const e = ev as KeyboardEvent;
      if (this.isOwnEvent(e)) return;
      // Never capture keystrokes in password, OTP, credit-card, or redacted fields (incl. open Shadow DOM).
      if (isSensitiveEventPath(e, document.activeElement)) {
        return;
      }
      this.emit({
        tMs: this.tNow(),
        type: 'key_press',
        key: e.key,
        modifiers: modifierList(e),
        repeat: Boolean(e.repeat),
      });
    });

    addL(document, 'input', (ev) => {
      if (this.isOwnEvent(ev)) return;
      const deepTarget = resolveDeepEventTarget(ev);
      const el = deepTarget instanceof Element ? deepTarget : null;
      const rawVal =
        el && 'value' in el && typeof (el as HTMLInputElement).value === 'string'
          ? (el as HTMLInputElement).value
          : '';
      const safeText = isSensitiveEventPath(ev, document.activeElement)
        ? '[REDACTED]'
        : rawVal.slice(-80);
      this.emit({
        tMs: this.tNow(),
        type: 'text_input',
        text: safeText,
        targetHint: selectorForElement(el),
      });
    });

    let lastScrollT = 0;
    addL(window, 'scroll', () => {
      const t = this.tNow();
      if (t - lastScrollT < 140) return;
      lastScrollT = t;
      this.emit({ tMs: t, type: 'scroll', dx: window.scrollX, dy: window.scrollY, x: 0, y: 0 });
    });

    if (typeof MutationObserver === 'function' && document.body) {
      let acc = { added: 0, removed: 0, attr: 0, text: 0 };
      let scheduled = false;
      const mo = new MutationObserver((records) => {
        for (const m of records) {
          if (this.opts.isOwnNode(m.target)) continue;
          acc.added += m.addedNodes.length;
          acc.removed += m.removedNodes.length;
          if (m.type === 'attributes') acc.attr += 1;
          if (m.type === 'characterData') acc.text += 1;
        }
        if (!scheduled) {
          scheduled = true;
          requestAnimationFrame(() => {
            scheduled = false;
            if (acc.added + acc.removed + acc.attr + acc.text > 0) {
              this.emit({
                tMs: this.tNow(),
                type: 'dom_mutation',
                addedNodes: acc.added,
                removedNodes: acc.removed,
                attrChanges: acc.attr,
                textChanges: acc.text,
                summary: `+${acc.added}/-${acc.removed} nodes`,
              });
              acc = { added: 0, removed: 0, attr: 0, text: 0 };
            }
          });
        }
      });
      mo.observe(document.body, {
        childList: true,
        subtree: true,
        attributes: true,
        attributeFilter: FILTERED_MUTATION_ATTRS,
        characterData: true,
      });
      this.cleanups.push(() => mo.disconnect());
    }

    if (this.opts.mainTapNonce) {
      const evName = `${MAIN_TAP_EVENT_PREFIX}${this.opts.mainTapNonce}`;
      const onMainTap = (ev: Event) => {
        const ce = ev as CustomEvent;
        this.ingestMainWorldPayload(ce.detail);
      };
      window.addEventListener(evName, onMainTap);
      this.cleanups.push(() => window.removeEventListener(evName, onMainTap));
    }

    if (typeof requestAnimationFrame === 'function') {
      let lastFrame = performance.now();
      const tick = (now: number) => {
        if (!this.running) return;
        const dt = now - lastFrame;
        lastFrame = now;
        if (dt > 0 && dt < 2000) {
          this.opts.onFrameDt?.(dt);
          if (dt >= 33.3) {
            this.emit({
              tMs: this.tNow(),
              type: 'frame_spike',
              dtMs: dt,
              fps: Math.min(240, 1000 / dt),
              severity: dt >= 100 ? 'freeze' : 'jank',
            });
          }
        }
        this.rafId = requestAnimationFrame(tick);
      };
      this.rafId = requestAnimationFrame(tick);
    }
  }

  stop(): void {
    this.running = false;
    if (this.rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this.rafId);
      this.rafId = null;
    }
    for (const fn of this.cleanups.splice(0)) {
      try {
        fn();
      } catch {
        // Ignore cleanup errors on detached frames
      }
    }
  }
}
