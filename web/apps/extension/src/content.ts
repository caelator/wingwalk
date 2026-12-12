import { IsolatedDomCollector, isSensitiveInputElement } from '@wingwalk/dom-telemetry';
import { SafetyChromeBar, TopLayerShadowHost } from '@wingwalk/overlay-ui';
import type { WatchEvent } from '@wingwalk/protocol';

declare const chrome: {
  runtime: {
    sendMessage: (
      msg: Record<string, unknown>,
      cb: (resp?: { ok: boolean; result?: unknown; error?: string }) => void
    ) => void;
    onMessage: { addListener: (cb: (msg: Record<string, unknown>) => void) => void };
  };
};

const MOUNT_KEY = Symbol.for('wingwalk.v2.mounted');

function sendBg<T>(msg: Record<string, unknown>): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (!resp?.ok) reject(new Error(resp?.error ?? 'Wingwalk background unavailable'));
      else resolve(resp.result as T);
    });
  });
}

export function mountExtensionContent(): void {
  const win = window as unknown as Record<symbol, boolean>;
  if (win[MOUNT_KEY]) return;
  win[MOUNT_KEY] = true;

  let epoch = 0;
  let watchId = '';
  let pendingDiscard = '';
  let firstSeq = 1;
  let collector: IsolatedDomCollector | null = null;
  let timer: ReturnType<typeof setInterval> | undefined;
  let flushing: Promise<void> | null = null;
  let stopping = false;
  const queue: WatchEvent[] = [];
  const host = new TopLayerShadowHost(document, {
    onEscape: () => discard(),
    extraCss: `
      [hidden] { display: none !important; }
      .select-layer { position: fixed; inset: 0; cursor: crosshair; touch-action: none; }
      .selection { position: fixed; border: 2px solid var(--ww-accent); pointer-events: none; }
      .ww-drawer textarea { font: inherit; background: inherit; color: inherit; padding: 8px; }
    `,
  });
  const panel = document.createElement('section');
  panel.className = 'ww-drawer ww-interactive';
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-label', 'Wingwalk');
  const layer = document.createElement('div');
  layer.className = 'select-layer ww-interactive';
  const selection = document.createElement('div');
  selection.className = 'selection';
  const bar = new SafetyChromeBar(document, {
    onStopAndReview: () => void stop(),
    onPanicDiscard: () => discard(),
  });
  host.container.append(layer, selection, bar.root, panel);

  function button(text: string, action: () => void): HTMLButtonElement {
    const btn = document.createElement('button');
    btn.className = 'ww-btn';
    btn.textContent = text;
    btn.addEventListener('click', action);
    return btn;
  }
  function notice(text: string): void {
    panel.hidden = false;
    const caption = document.createElement('span');
    caption.textContent = text;
    caption.setAttribute('role', 'status');
    panel.replaceChildren(caption, button('Close', () => discard()));
  }
  function stopCollector(): void {
    collector?.stop();
    collector = null;
    clearInterval(timer);
    bar.root.hidden = true;
  }
  function requestDiscard(id: string): void {
    pendingDiscard = id;
    void sendBg({ type: 'PANIC_DISCARD_RECORDING', watchId: id })
      .then(() => { if (pendingDiscard === id) pendingDiscard = ''; })
      .catch(() => {
        // No event data survives discard. A closing tab can miss this retry,
        // so the bridge independently expires the abandoned lease.
        setTimeout(() => { if (pendingDiscard === id) requestDiscard(id); }, 4_000);
      });
  }
  function discard(signal = true): void {
    epoch++;
    stopCollector();
    if (watchId && signal) requestDiscard(watchId);
    watchId = '';
    queue.length = 0;
    flushing = null;
    stopping = false;
    panel.replaceChildren();
    layer.hidden = selection.hidden = panel.hidden = true;
    host.hide();
  }
  function explain(label: string, context: Record<string, unknown>, crop?: Record<string, number>, reviewId?: string): void {
    layer.hidden = true;
    panel.hidden = false;
    const description = document.createElement('textarea');
    description.placeholder = 'Describe the issue. Leave out secrets.';
    description.rows = 4;
    description.maxLength = 2000;
    const capturedEpoch = epoch;
    const submit = button(crop ? 'Capture this area and explain' : 'Explain in Wingwalk', () => {
      if (capturedEpoch !== epoch || submit.disabled) return;
      submit.disabled = true;
      const userPrompt = description.value.trim() || label;
      panel.hidden = selection.hidden = true;
      // Wait until the overlay disappears from the compositor before capturing pixels.
      requestAnimationFrame(() => requestAnimationFrame(() => {
        if (epoch !== capturedEpoch) return;
        void sendBg<Record<string, unknown>>({
          type: 'EXPLAIN',
          ...(crop ? { crop } : {}),
          payload: {
            userPrompt, title: label, appContext: context, deliberation: 'collaborate',
            ...(reviewId ? { watchId: reviewId } : {}),
          },
        }).then(result => {
          if (epoch !== capturedEpoch) return;
          const diagnosis = (result['diagnosis'] ?? result) as Record<string, unknown>;
          notice(String(diagnosis['summary'] ?? diagnosis['whatHappened'] ?? diagnosis['headline'] ??
            `Review session ${result['canonicalId']} in Wingwalk Studio.`));
        }).catch(err => { if (epoch === capturedEpoch) notice(String(err)); });
      }));
    });
    panel.replaceChildren(label, description, submit, button('Cancel', () => discard()));
  }

  function flush(): Promise<void> {
    if (flushing) return flushing;
    const id = watchId;
    flushing = (async () => {
      let retried = false;
      while (queue.length && id && watchId === id) {
        const events = queue.slice(0, 100);
        const ack = await sendBg<{ forwarded: number }>({
          type: 'SUBMIT_WATCH', watchId: id, payload: { firstSeq, events },
        }).catch(() => ({ forwarded: 0 }));
        if (watchId !== id) return;
        if (!Number.isInteger(ack.forwarded) || ack.forwarded < 0 || ack.forwarded > events.length) {
          throw new Error('Unexpected Watch acknowledgement.');
        }
        firstSeq += ack.forwarded;
        queue.splice(0, ack.forwarded);
        // One automatic retry of the unconfirmed suffix also restarts an
        // interrupted MV3 worker. Keep the same sequence for that suffix.
        if (ack.forwarded !== events.length && retried) throw new Error('Upload incomplete.');
        retried = ack.forwarded !== events.length;
      }
    })().finally(() => { if (watchId === id) flushing = null; });
    return flushing;
  }
  function uploadError(err: unknown): void {
    if (!watchId) return;
    stopCollector();
    notice(`Collection stopped. ${queue.length} events are pending. ${String(err)}`);
    panel.append(button('Retry pending events and stop', () => void stop()));
  }
  async function stop(): Promise<void> {
    if (!watchId || stopping) return;
    const id = watchId;
    stopping = true;
    stopCollector();
    notice('Collection stopped. Waiting for acknowledgement…');
    try {
      await flush();
      if (id !== watchId) return;
      const request = { type: 'STOP_LIVE_RECORDING', watchId: id };
      await sendBg(request).catch(err => {
        if (id !== watchId) throw err;
        return sendBg(request);
      });
      if (id !== watchId) return;
      watchId = '';
      explain('Explain this Watch session', {}, undefined, id);
    } catch (err) {
      if (id === watchId) uploadError(err);
    } finally {
      stopping = false;
    }
  }
  async function watch(): Promise<void> {
    const started = epoch;
    notice('Starting Watch. DOM interactions only, no audio or video.');
    const res = await sendBg<{ watchId: string }>({ type: 'START_WATCH' });
    if (started !== epoch || document.hidden || !host.open) {
      requestDiscard(res.watchId);
      return;
    }
    watchId = res.watchId;
    pendingDiscard = '';
    firstSeq = 1;
    panel.hidden = true;
    const startEpochMs = Date.now();
    let lastAck = Date.now();
    let lastHeartbeat = lastAck;
    const tick = () => {
      if (started !== epoch || !host.open || !host.element.isConnected || document.hidden) {
        discard();
        return;
      }
      const now = Date.now();
      if (now - lastAck >= 10_000) return discard();
      if (now - lastHeartbeat >= 4_000) {
        lastHeartbeat = now;
        const id = watchId;
        void sendBg({ type: 'WATCH_HEARTBEAT', watchId: id }).then(() => { lastAck = Date.now(); })
          .catch(() => { if (id === watchId && collector) discard(); });
      }
      bar.root.hidden = false;
      bar.update({
        mode: 'watch', targetLabel: location.host, executionMode: 'read_only',
        watchLive: true, watchLabel: 'DOM EVENTS', micLive: false, micAvailable: false, simulated: false, elapsedMs: Date.now() - startEpochMs,
      });
      if (queue.length) void flush().catch(uploadError);
    };
    tick();
    if (!watchId) return;
    timer = setInterval(tick, 1000);
    collector = new IsolatedDomCollector({
      startEpochMs, isOwnNode: n => n === host.element,
      onEvent: ev => {
        if (!collector || !watchId || started !== epoch || document.hidden) return;
        if (!host.open || !host.element.isConnected || (bar.root.checkVisibility && !bar.root.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }))) {
          discard();
          return;
        }
        queue.push(ev);
        if (queue.length >= 2500) void stop();
      },
    });
    collector.start();
  }

  function select(area: boolean): void {
    notice(area ? 'Drag a rectangle around the issue. Avoid private content.' : 'Click an element to inspect its role and position.');
    layer.hidden = false;
    layer.onpointerdown = event => {
      if (!event.isTrusted) return;
      layer.setPointerCapture(event.pointerId);
      const x0 = event.clientX, y0 = event.clientY;
      let x = x0, y = y0, w = 0, h = 0;
      layer.onpointermove = move => {
        if (!area) return;
        const x1 = Math.min(innerWidth, Math.max(0, move.clientX));
        const y1 = Math.min(innerHeight, Math.max(0, move.clientY));
        x = Math.min(x0, x1); y = Math.min(y0, y1);
        w = Math.abs(x0 - x1); h = Math.abs(y0 - y1);
        selection.hidden = false;
        Object.assign(selection.style, { left: x+'px', top: y+'px', width: w+'px', height: h+'px' });
      };
      layer.onpointerup = () => {
        layer.onpointermove = null;
        if (area) {
          if (w < 8 || h < 8) return;
          explain('Review selected area before capture', { region: { x, y, w, h } },
            { x: x / innerWidth, y: y / innerHeight, w: w / innerWidth, h: h / innerHeight });
          return;
        }
        layer.hidden = true;
        const target = document.elementFromPoint(x, y);
        if (!target || isSensitiveInputElement(target)) {
          notice('This target cannot be inspected.');
          return;
        }
        const tag = target.tagName.toLowerCase();
        const role = target.getAttribute('role')?.slice(0, 60);
        explain(`Inspect ${tag} at (${Math.round(x)}, ${Math.round(y)})`, { tag, role, x, y });
      };
    };
  }
  document.addEventListener('visibilitychange', () => { if (document.hidden && host.open) discard(); });
  window.addEventListener('pagehide', () => discard());
  chrome.runtime.onMessage.addListener(msg => {
    if (msg['type'] === 'LOCK_CONTENT') { pendingDiscard = ''; discard(false); }
    if (msg['type'] !== 'ACTIVATE_MODE') return;
    if (watchId) return;
    discard(false);
    host.show();
    if (msg['mode'] === 'watch') void watch().catch(err => { if (host.open) notice(String(err)); });
    else select(msg['mode'] === 'select');
  });
}

if (typeof document !== 'undefined' && typeof chrome !== 'undefined') mountExtensionContent();
