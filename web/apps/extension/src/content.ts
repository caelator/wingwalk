import { IsolatedDomCollector } from '@wingwalk/dom-telemetry';
import {
  DissentFirstCouncilDrawer,
  SafetyChromeBar,
  TopLayerShadowHost,
} from '@wingwalk/overlay-ui';
import type { ExplainSessionDto, WatchEvent } from '@wingwalk/protocol';

declare const chrome: {
  runtime: {
    sendMessage: (msg: Record<string, unknown>, cb: (resp?: { ok: boolean; result?: unknown; error?: string }) => void) => void;
    onMessage: { addListener: (cb: (msg: Record<string, unknown>) => void) => void };
  };
};

const MOUNT_KEY = Symbol.for('wingwalk.v2.mounted');

function sendBg<T>(msg: Record<string, unknown>): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (!resp || !resp.ok) {
        reject(new Error(resp?.error ?? 'Wingwalk background unavailable'));
        return;
      }
      resolve(resp.result as T);
    });
  });
}

export function mountExtensionContent(): void {
  const win = window as unknown as Record<symbol, boolean>;
  if (win[MOUNT_KEY]) return;
  win[MOUNT_KEY] = true;

  let collector: IsolatedDomCollector | null = null;
  const bufferedEvents: WatchEvent[] = [];

  const host = new TopLayerShadowHost(document, {
    onEscape: () => {
      host.hide();
    },
  });

  const chromeBar = new SafetyChromeBar(document, {
    onStopAndReview: () => {
      collector?.stop();
      collector = null;
      void sendBg({ type: 'STOP_LIVE_RECORDING', discard: false }).catch(() => {});
      drawer.root.hidden = false;
    },
    onPanicDiscard: () => {
      collector?.stop();
      collector = null;
      bufferedEvents.length = 0;
      void sendBg({ type: 'PANIC_DISCARD_RECORDING' }).catch(() => {});
      host.hide();
    },
  });

  const drawer = new DissentFirstCouncilDrawer(document, {
    onStageRepair: (overrideMurderboard) => {
      void sendBg({
        type: 'STAGE_REPAIR',
        payload: { canonicalId: 'active', overrideMurderboard },
      }).catch(() => {});
    },
  });
  drawer.root.hidden = true;

  host.container.append(chromeBar.root, drawer.root);

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg['type'] === 'ACTIVATE_MODE') {
      const mode = String(msg['mode'] ?? 'orb');
      host.show();
      if (mode === 'watch_speak' || mode === 'watch') {
        collector?.stop();
        collector = new IsolatedDomCollector({
          startEpochMs: Date.now(),
          isOwnNode: (n) => n === host.element,
          onEvent: (ev) => {
            if (bufferedEvents.length < 2500) bufferedEvents.push(ev);
          },
        });
        collector.start();
        chromeBar.update({
          mode: mode === 'watch_speak' ? 'watch_speak' : 'watch',
          targetLabel: window.location.host,
          micLive: mode === 'watch_speak',
          watchLive: true,
          simulated: false,
          elapsedMs: 0,
        });
      } else {
        drawer.root.hidden = false;
        drawer.updateSession((msg['session'] as ExplainSessionDto | null) ?? null, true);
      }
    }
  });
}

if (typeof document !== 'undefined' && typeof chrome !== 'undefined') {
  mountExtensionContent();
}
