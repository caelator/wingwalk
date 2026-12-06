import { validateLoopbackOrigin, validateWatchEvent, type WatchEvent } from '@wingwalk/protocol';

export const WIDGET_IFRAME_SANDBOX = 'allow-scripts allow-same-origin allow-forms allow-popups' as const;

export type HostToFrameMessage =
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'TOGGLE_DRAWER'; readonly open: boolean }
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'TELEMETRY_EVENT'; readonly event: WatchEvent }
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'PAGE_CONTEXT'; readonly url: string; readonly title: string };

export type FrameToHostMessage =
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'RESIZE_FRAME'; readonly width: number; readonly height: number }
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'SET_WATCH_ACTIVE'; readonly active: boolean };

/**
 * Verifies exact-origin postMessage isolation between the host page and the cross-origin
 * sandboxed Wingwalk widget iframe. Rejects any message whose `origin` does not exactly match
 * the validated loopback bridge origin.
 */
export function parseFrameMessage(
  expectedBridgeOrigin: string,
  ev: { readonly origin: string; readonly data: unknown }
): FrameToHostMessage | null {
  const normExpected = validateLoopbackOrigin(expectedBridgeOrigin);
  if (ev.origin !== normExpected) return null;
  if (!ev.data || typeof ev.data !== 'object') return null;
  const d = ev.data as Record<string, unknown>;
  if (d['channel'] !== 'wingwalk-widget-v2') return null;
  if (d['type'] === 'RESIZE_FRAME') {
    const w = Number(d['width']);
    const h = Number(d['height']);
    if (!Number.isFinite(w) || !Number.isFinite(h)) return null;
    return {
      channel: 'wingwalk-widget-v2',
      type: 'RESIZE_FRAME',
      width: Math.max(56, Math.min(640, Math.round(w))),
      height: Math.max(56, Math.min(900, Math.round(h))),
    };
  }
  if (d['type'] === 'SET_WATCH_ACTIVE') {
    return {
      channel: 'wingwalk-widget-v2',
      type: 'SET_WATCH_ACTIVE',
      active: Boolean(d['active']),
    };
  }
  return null;
}

export function buildHostToFrameTelemetry(raw: unknown): HostToFrameMessage | null {
  const valid = validateWatchEvent(raw);
  if (!valid) return null;
  return { channel: 'wingwalk-widget-v2', type: 'TELEMETRY_EVENT', event: valid };
}

/**
 * Sandboxed cross-origin `<iframe>` host Custom Element (`<wingwalk-bubble>`).
 *
 * Security invariants:
 * - ZERO bearer token ever stored in host-page JS memory!
 * - ZERO `.api()` / privileged fetch helper exposed on `<wingwalk-bubble>`!
 * - Mounts inside a closed Shadow DOM hosting a cross-origin sandboxed `<iframe>` pointed at
 *   `<bridgeOrigin>/widget-frame.html`, communicating strictly via origin-checked `postMessage`.
 */
export function defineSandboxedWidgetElement(bridgeOriginRaw: string): void {
  if (typeof window === 'undefined' || window !== window.top) return;
  if (customElements.get('wingwalk-bubble')) return;
  const bridgeOrigin = validateLoopbackOrigin(bridgeOriginRaw);

  class WingwalkBubbleHost extends HTMLElement {
    private readonly iframe: HTMLIFrameElement;
    private readonly onMessage: (ev: MessageEvent) => void;

    constructor() {
      super();
      const shadow = this.attachShadow({ mode: 'closed' });
      const iframe = document.createElement('iframe');
      iframe.src = `${bridgeOrigin}/widget-frame.html`;
      iframe.setAttribute('sandbox', WIDGET_IFRAME_SANDBOX);
      iframe.setAttribute('title', 'Wingwalk Assistant');
      iframe.style.position = 'fixed';
      iframe.style.right = '18px';
      iframe.style.bottom = '18px';
      iframe.style.width = '64px';
      iframe.style.height = '64px';
      iframe.style.border = 'none';
      iframe.style.zIndex = '2147483647';
      iframe.style.background = 'transparent';
      shadow.appendChild(iframe);
      this.iframe = iframe;

      this.onMessage = (ev: MessageEvent) => {
        const parsed = parseFrameMessage(bridgeOrigin, ev);
        if (!parsed) return;
        if (parsed.type === 'RESIZE_FRAME') {
          this.iframe.style.width = `${parsed.width}px`;
          this.iframe.style.height = `${parsed.height}px`;
        }
      };
    }

    connectedCallback(): void {
      window.addEventListener('message', this.onMessage);
    }

    disconnectedCallback(): void {
      window.removeEventListener('message', this.onMessage);
    }
  }

  customElements.define('wingwalk-bubble', WingwalkBubbleHost);
}
