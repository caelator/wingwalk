import { validateLoopbackOrigin, validateWatchEvent, type WatchEvent } from '@wingwalk/protocol';

export const WIDGET_IFRAME_SANDBOX = 'allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox' as const;

export type HostToFrameMessage =
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'TOGGLE_DRAWER'; readonly open: boolean }
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'TELEMETRY_EVENT'; readonly event: WatchEvent }
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'PAGE_CONTEXT'; readonly url: string; readonly title: string };

export type FrameToHostMessage =
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'RESIZE_FRAME'; readonly width: number; readonly height: number }
  | { readonly channel: 'wingwalk-widget-v2'; readonly type: 'SET_WATCH_ACTIVE'; readonly active: boolean };

/**
 * Verifies exact-origin (and optional exact `MessageEvent.source`) postMessage isolation
 * between the host page and the cross-origin sandboxed Wingwalk widget iframe.
 */
export function parseFrameMessage(
  expectedBridgeOrigin: string,
  ev: { readonly origin: string; readonly data: unknown; readonly source?: unknown },
  expectedSource?: unknown
): FrameToHostMessage | null {
  const normExpected = validateLoopbackOrigin(expectedBridgeOrigin);
  if (ev.origin !== normExpected) return null;
  if (expectedSource !== undefined && ev.source !== expectedSource) return null;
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
 *   `<bridgeOrigin>/widget-frame.html`, communicating strictly via origin + `ev.source` checked `postMessage`.
 * - Requires an explicit loopback origin (either passed to `defineSandboxedWidgetElement(origin)`
 *   or via `data-bridge-origin="http://localhost:<port>"` — never defaults to any hardcoded port).
 */
export function defineSandboxedWidgetElement(defaultBridgeOriginRaw?: string): void {
  if (typeof window === 'undefined' || window !== window.top) return;
  if (typeof customElements === 'undefined' || customElements.get('wingwalk-bubble')) return;
  const defaultBridgeOrigin = defaultBridgeOriginRaw
    ? validateLoopbackOrigin(defaultBridgeOriginRaw)
    : '';

  class WingwalkBubbleHost extends HTMLElement {
    private readonly shadow: ShadowRoot;
    private iframe: HTMLIFrameElement | null = null;
    private activeBridgeOrigin = '';
    private readonly onMessage: (ev: MessageEvent) => void;

    constructor() {
      super();
      this.shadow = this.attachShadow({ mode: 'closed' });
      this.onMessage = (ev: MessageEvent) => {
        if (!this.iframe || !this.activeBridgeOrigin) return;
        const parsed = parseFrameMessage(
          this.activeBridgeOrigin,
          ev,
          this.iframe.contentWindow
        );
        if (!parsed) return;
        if (parsed.type === 'RESIZE_FRAME') {
          this.iframe.style.width = `${parsed.width}px`;
          this.iframe.style.height = `${parsed.height}px`;
          this.iframe.style.opacity = '1';
          this.iframe.style.visibility = 'visible';
          this.iframe.style.pointerEvents = 'auto';
          this.iframe.removeAttribute?.('aria-hidden');
        } else if (parsed.type === 'SET_WATCH_ACTIVE') {
          this.dataset['wwWatchActive'] = parsed.active ? '1' : '0';
          if (typeof CustomEvent === 'function') {
            this.dispatchEvent(
              new CustomEvent('wingwalk:watch-state', {
                detail: { active: parsed.active },
                bubbles: false,
                composed: false,
              })
            );
          }
        }
      };
    }

    connectedCallback(): void {
      const attrOrigin = this.getAttribute('data-bridge-origin')?.trim() ?? '';
      const rawOrigin = attrOrigin || defaultBridgeOrigin;
      if (!rawOrigin) return;
      let resolvedOrigin: string;
      try {
        resolvedOrigin = validateLoopbackOrigin(rawOrigin);
      } catch {
        return;
      }
      if (resolvedOrigin === location.origin) return;
      this.activeBridgeOrigin = resolvedOrigin;
      if (!this.iframe) {
        const iframe = document.createElement('iframe');
        iframe.referrerPolicy = 'origin';
        iframe.src = `${resolvedOrigin}/widget-frame.html#${encodeURIComponent(location.origin)}`;
        iframe.addEventListener('load', () => iframe.contentWindow?.postMessage({
          channel: 'wingwalk-widget-v2', type: 'PAGE_CONTEXT', url: location.origin,
        }, resolvedOrigin));
        iframe.setAttribute('sandbox', WIDGET_IFRAME_SANDBOX);
        iframe.setAttribute('title', 'Wingwalk Assistant');
        iframe.setAttribute('aria-hidden', 'true');
        iframe.style.position = 'fixed';
        iframe.style.right = '18px';
        iframe.style.bottom = '18px';
        iframe.style.width = '0px';
        iframe.style.height = '0px';
        iframe.style.opacity = '0';
        iframe.style.visibility = 'hidden';
        iframe.style.pointerEvents = 'none';
        iframe.style.border = 'none';
        iframe.style.zIndex = '2147483647';
        iframe.style.background = 'transparent';
        this.shadow.appendChild(iframe);
        this.iframe = iframe;
      }
      window.addEventListener('message', this.onMessage);
    }

    disconnectedCallback(): void {
      window.removeEventListener('message', this.onMessage);
    }
  }

  customElements.define('wingwalk-bubble', WingwalkBubbleHost);
}

function autoDefineWidget(): void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const scriptEl = document.currentScript as HTMLElement | null;
  const scriptOrigin = scriptEl?.getAttribute?.('data-bridge-origin')?.trim() ?? '';
  const metaOrigin =
    document
      .querySelector?.('meta[name="wingwalk-bridge-origin"]')
      ?.getAttribute('content')
      ?.trim() ?? '';
  const raw = scriptOrigin || metaOrigin;
  try {
    defineSandboxedWidgetElement(raw || undefined);
  } catch {
    // Fail closed if explicit meta/script origin is non-loopback; still register element for valid attribute use
    defineSandboxedWidgetElement();
  }
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  autoDefineWidget();
}
