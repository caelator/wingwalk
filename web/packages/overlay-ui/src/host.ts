import { DESIGN_TOKENS_CSS } from '@wingwalk/design-tokens';

export const OVERLAY_BASE_CSS = `${DESIGN_TOKENS_CSS}
:host {
  all: initial;
  font-family: var(--ww-font-sans);
  color: var(--ww-text-primary);
  box-sizing: border-box;
}
:host([popover]) {
  border: none;
  padding: 0;
  margin: 0;
  background: transparent;
  overflow: visible;
  inset: 0;
  width: 100vw;
  height: 100vh;
  pointer-events: none;
}
*, *::before, *::after { box-sizing: border-box; }
.ww-interactive { pointer-events: auto; }
.ww-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  min-width: var(--ww-min-hit);
  min-height: var(--ww-min-hit);
  padding: 4px 10px;
  border-radius: var(--ww-radius-md);
  border: 1px solid var(--ww-border-strong);
  background: var(--ww-bg-elevated);
  color: var(--ww-text-primary);
  font-family: inherit;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.ww-btn:focus-visible {
  outline: var(--ww-focus-ring-width) solid var(--ww-focus-ring);
  outline-offset: var(--ww-focus-ring-offset);
}
.ww-btn:disabled { opacity: 0.5; cursor: not-allowed; }
.ww-btn.primary { background: var(--ww-accent); color: var(--ww-accent-fg); border-color: var(--ww-accent); }
.ww-btn.danger { background: var(--ww-danger); color: var(--ww-danger-fg); border-color: var(--ww-danger); }
.ww-btn.warn { background: var(--ww-warning); color: var(--ww-warning-fg); border-color: var(--ww-warning); }
.ww-safety-bar {
  position: fixed;
  top: 12px;
  left: 50%;
  transform: translateX(-50%);
  min-height: var(--ww-safety-bar-height);
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 4px 10px;
  border-radius: var(--ww-radius-pill);
  background: var(--ww-bg-panel);
  border: 1px solid var(--ww-border-strong);
  box-shadow: var(--ww-shadow-md);
  font-size: 12px;
}
.ww-slot {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  border-radius: var(--ww-radius-pill);
  border: 1px solid var(--ww-border-subtle);
  font-weight: 600;
  font-size: 11px;
}
.ww-sensor-mic-live { background: var(--ww-sensor-mic-live-bg); color: var(--ww-sensor-mic-live-fg); border-color: var(--ww-sensor-mic-live-border); }
.ww-sensor-watch-live { background: var(--ww-sensor-watch-live-bg); color: var(--ww-sensor-watch-live-fg); border-color: var(--ww-sensor-watch-live-border); }
.ww-sensor-sim { background: var(--ww-sensor-sim-badge-bg); color: var(--ww-sensor-sim-badge-fg); border-color: var(--ww-sensor-sim-badge-border); }
.ww-sensor-remote { background: var(--ww-sensor-remote-target-bg); color: var(--ww-sensor-remote-target-fg); border-color: var(--ww-sensor-remote-target-border); }
.ww-sensor-worktree { background: var(--ww-sensor-worktree-badge-bg); color: var(--ww-sensor-worktree-badge-fg); border-color: var(--ww-sensor-worktree-badge-border); }
.ww-sensor-caution { background: var(--ww-warning-soft); color: var(--ww-warning-soft-fg); border-color: var(--ww-warning); }
.ww-drawer {
  position: fixed;
  right: 16px;
  bottom: 16px;
  width: min(460px, calc(100vw - 32px));
  max-height: calc(100vh - 80px);
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px;
  border-radius: var(--ww-radius-lg);
  background: var(--ww-bg-panel);
  border: 1px solid var(--ww-border-strong);
  box-shadow: var(--ww-shadow-lg);
  overflow-y: auto;
}
.ww-card {
  background: var(--ww-bg-elevated);
  border: 1px solid var(--ww-border-subtle);
  border-radius: var(--ww-radius-md);
  padding: 10px 12px;
  display: grid;
  gap: 6px;
}
.ww-diff {
  margin: 0;
  padding: 8px;
  border-radius: var(--ww-radius-sm);
  background: var(--ww-bg-input);
  border: 1px solid var(--ww-border-subtle);
  font-family: var(--ww-font-mono);
  font-size: 11px;
  overflow: auto;
  max-height: 240px;
}
.ww-diff-line { white-space: pre; padding: 0 4px; }
.ww-diff-line.add { background: var(--ww-success-soft); color: var(--ww-success-soft-fg); }
.ww-diff-line.del { background: var(--ww-danger-soft); color: var(--ww-danger-soft-fg); }
.ww-diff-line.hunk { color: var(--ww-accent-soft-fg); font-weight: 600; }
`;

export interface OverlayHostOptions {
  readonly extraCss?: string;
  readonly onEscape?: () => void;
}

/**
 * Top-Layer Shadow DOM host using `[popover="manual"]` and `adoptedStyleSheets`:
 * - Zero inline `<style>` tags (strict `style-src 'self'` CSP compliant).
 * - Paints above host `<dialog>.showModal()` and `[popover]` modals.
 * - Stops keyboard event propagation out of interactive Shadow DOM controls so host hotkeys never fire.
 * - Handles `Escape` ONCE per keypress (capture phase only — never double-fires!).
 */
export class TopLayerShadowHost {
  readonly element: HTMLDivElement;
  readonly shadow: ShadowRoot;
  readonly container: HTMLDivElement;
  private readonly onKeyCapture: (e: KeyboardEvent) => void;
  private previouslyFocused: Element | null = null;
  private isOpen = false;
  private readonly usesPopover: boolean;

  constructor(doc: Document, opts: OverlayHostOptions = {}) {
    const host = doc.createElement('div');
    host.setAttribute('data-wingwalk-overlay', '2');
    this.usesPopover = 'popover' in (host as HTMLElement);
    if (this.usesPopover) {
      host.setAttribute('popover', 'manual');
    } else {
      const elStyle = (host as HTMLElement).style;
      elStyle.position = 'fixed';
      elStyle.inset = '0';
      elStyle.zIndex = '2147483647';
      elStyle.pointerEvents = 'none';
      host.hidden = true;
    }

    const shadow = host.attachShadow({ mode: 'closed' });
    const cssText = opts.extraCss ? `${OVERLAY_BASE_CSS}\n${opts.extraCss}` : OVERLAY_BASE_CSS;
    if (typeof CSSStyleSheet === 'function' && 'adoptedStyleSheets' in shadow) {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(cssText);
      shadow.adoptedStyleSheets = [sheet];
    }

    const container = doc.createElement('div');
    container.className = 'ww-root';
    // Contain keyboard propagation out of Shadow DOM (Escape handled strictly once in capture below).
    const containKeys = (e: Event) => {
      e.stopPropagation();
    };
    container.addEventListener('keydown', containKeys);
    container.addEventListener('keyup', containKeys);
    container.addEventListener('keypress', containKeys);

    shadow.appendChild(container);
    doc.documentElement.appendChild(host);

    this.onKeyCapture = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && this.isOpen) {
        e.stopPropagation();
        opts.onEscape?.();
      }
    };
    doc.addEventListener('keydown', this.onKeyCapture, true);

    this.element = host;
    this.shadow = shadow;
    this.container = container;
  }

  get open(): boolean {
    return this.isOpen;
  }

  show(): void {
    this.previouslyFocused = this.element.ownerDocument.activeElement;
    this.isOpen = true;
    const popEl = this.element as HTMLDivElement & { showPopover?: () => void };
    if (this.usesPopover && typeof popEl.showPopover === 'function') {
      try {
        popEl.showPopover();
      } catch {
        // Already open in top layer
      }
    } else {
      this.element.hidden = false;
    }
  }

  hide(): void {
    this.isOpen = false;
    const popEl = this.element as HTMLDivElement & { hidePopover?: () => void };
    if (this.usesPopover && typeof popEl.hidePopover === 'function') {
      try {
        popEl.hidePopover();
      } catch {
        // Already closed
      }
    } else {
      this.element.hidden = true;
    }
    if (
      typeof HTMLElement !== 'undefined' &&
      this.previouslyFocused instanceof HTMLElement &&
      this.previouslyFocused.isConnected
    ) {
      this.previouslyFocused.focus();
    }
    this.previouslyFocused = null;
  }

  destroy(): void {
    this.hide();
    this.element.ownerDocument.removeEventListener('keydown', this.onKeyCapture, true);
    this.element.remove();
  }
}
