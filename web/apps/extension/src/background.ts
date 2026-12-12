import { PROTOCOL_VERSION, validateLoopbackOrigin } from '@wingwalk/protocol';
import {
  AuthGateMachine,
  randomHex,
  DurableSwSessionStore,
  LoopbackHttpTransport,
  NativeMessagingTransport,
  type BridgeTransport,
  type NativePortLike,
  type StorageAreaLike,
} from '@wingwalk/bridge-client';
import { dispatchExtensionMessage, type MessageSenderLike } from './background-core.ts';

declare const chrome: {
  runtime: {
    id: string;
    connectNative: (hostName: string) => NativePortLike;
    sendMessage?: (msg: Record<string, unknown>) => Promise<unknown>;
    getURL: (p: string) => string;
    onInstalled: { addListener: (cb: () => void) => void };
    onStartup: { addListener: (cb: () => void) => void };
    onMessage: {
      addListener: (
        cb: (msg: Record<string, unknown>, sender: MessageSenderLike, sendResponse: (r: unknown) => void) => boolean
      ) => void;
    };
  };
  storage: {
    local: StorageAreaLike;
    session: StorageAreaLike;
  };
  alarms: {
    create: (name: string, info: { periodInMinutes: number }) => void;
    onAlarm: { addListener: (cb: (alarm: { name: string }) => void) => void };
  };
  windows: {
    create: (opts: Record<string, unknown>) => Promise<{ id?: number }>;
    onRemoved: { addListener: (cb: (id: number) => void) => void; removeListener: (cb: (id: number) => void) => void };
  };
  tabs: {
    sendMessage: (tabId: number, msg: object) => Promise<unknown>;
    captureVisibleTab: (windowId: number, opts: { format: string }) => Promise<string>;
    query: (q: Record<string, unknown>) => Promise<{ id?: number; url?: string }[]>;
    onRemoved: { addListener: (cb: (tabId: number) => void) => void };
  };
  offscreen?: {
    closeDocument: () => Promise<void>;
  };
};

const NATIVE_HOST = 'com.walkthewing.wingwalk';
const store = new DurableSwSessionStore(chrome.storage.session);
let authGeneration = 0;
let sharedNativeTransport: NativeMessagingTransport | null = null;
let sharedHttpTransport: { url: string; transport: LoopbackHttpTransport } | null = null;

async function getBridgeUrl(): Promise<string> {
  const res = await chrome.storage.local.get({ bridgeUrl: '' });
  const raw = String(res['bridgeUrl'] ?? '').trim();
  return raw ? validateLoopbackOrigin(raw) : '';
}

function getSharedNativeTransport(): NativeMessagingTransport {
  if (!sharedNativeTransport) {
    sharedNativeTransport = new NativeMessagingTransport(() =>
      chrome.runtime.connectNative(NATIVE_HOST)
    );
  }
  return sharedNativeTransport;
}

async function getSharedTransport(): Promise<BridgeTransport> {
  const url = await getBridgeUrl();
  if (url) {
    if (sharedNativeTransport) {
      sharedNativeTransport.disconnect();
      sharedNativeTransport = null;
    }
    if (!sharedHttpTransport || sharedHttpTransport.url !== url) {
      sharedHttpTransport = { url, transport: new LoopbackHttpTransport(url) };
    }
    return sharedHttpTransport.transport;
  }
  sharedHttpTransport = null;
  return getSharedNativeTransport();
}

async function stopOffscreenRecording(recordingId: string, discard: boolean): Promise<void> {
  if (typeof chrome.runtime.sendMessage !== 'function') return;
  await chrome.runtime
    .sendMessage({
      target: 'offscreen',
      type: discard ? 'OFFSCREEN_DISCARD_CAPTURE' : 'OFFSCREEN_STOP_CAPTURE',
      recordingId,
      discard,
    })
    .catch(() => {});
}

async function closeOffscreenIfIdle(): Promise<void> {
  const snap = await store.load();
  if (Object.keys(snap.activeRecordings).length === 0 && chrome.offscreen) {
    await chrome.offscreen.closeDocument().catch(() => {});
  }
}

async function reapOrphans(): Promise<void> {
  const tabs = await chrome.tabs.query({}).catch(() => []);
  const liveIds = new Set(tabs.map((t) => t.id).filter((id): id is number => typeof id === 'number'));
  const orphaned = await store.reapOrphanedRecordings(liveIds);
  if (orphaned.length > 0) {
    for (const rec of orphaned) {
      await stopOffscreenRecording(rec.recordingId, true);
    }
    await closeOffscreenIfIdle();
  }
}

chrome.runtime.onInstalled.addListener(() => {
  void store.hardenAccessLevel();
  chrome.alarms.create('wingwalk-gc', { periodInMinutes: 1 });
  void reapOrphans();
});

chrome.runtime.onStartup.addListener(() => {
  void store.hardenAccessLevel();
  void reapOrphans();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'wingwalk-gc') {
    void reapOrphans();
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void store.deleteRecording(tabId).then(async (removed) => {
    if (removed) {
      await stopOffscreenRecording(removed.recordingId, true);
    }
    await closeOffscreenIfIdle();
  });
});

async function cropTab(tabId: number, windowId: number, rect: Record<string, unknown>, page: string): Promise<Uint8Array> {
  const checkActive = async () => {
    const [active] = await chrome.tabs.query({ active: true, windowId });
    if (active?.id !== tabId || active.url !== page) throw new Error('The selected tab changed.');
  };
  await checkActive();
  const raw = await chrome.tabs.captureVisibleTab(windowId, { format: 'png' });
  await checkActive();
  const bitmap = await createImageBitmap(await (await fetch(raw)).blob());
  try {
    const x = Number(rect['x']), y = Number(rect['y']), w = Number(rect['w']), h = Number(rect['h']);
    if (!(x >= 0 && y >= 0 && w > 0 && h > 0 && x + w <= 1.000001 && y + h <= 1.000001)) {
      throw new Error('Invalid selection.');
    }
    const canvas = new OffscreenCanvas(Math.round(bitmap.width * w), Math.round(bitmap.height * h));
    canvas.getContext('2d')!.drawImage(bitmap, x * bitmap.width, y * bitmap.height,
      w * bitmap.width, h * bitmap.height, 0, 0, canvas.width, canvas.height);
    return new Uint8Array(await (await canvas.convertToBlob({ type: 'image/png' })).arrayBuffer());
  } finally {
    bitmap.close();
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg['target'] === 'offscreen') return false;
  (async () => {
    if (sender.id !== chrome.runtime.id) throw new Error('Unauthorized sender.');
    if (!sender.tab && ['LOCK', 'SET_BRIDGE_URL'].includes(String(msg['type']))) authGeneration++;
    const generation = authGeneration;
    const transport = await getSharedTransport();
    const state = await store.load();
    let verified = false;
    let site = state.site, bridgeId = state.bridgeId, token = state.sessionToken;
    const verify = async () => {
      if (generation !== authGeneration) throw new Error('Session changed.');
      if (verified) return;
      if (!bridgeId || !token || !site) throw new Error('Unlock the bridge first.');
      transport.setSessionScope?.(token, site, bridgeId);
      if (transport instanceof LoopbackHttpTransport) {
        const proof = await transport.verifyBridgeHandshake(token, `chrome-extension://${chrome.runtime.id}`);
        if (proof.bridgeId !== bridgeId) throw new Error('Bridge identity changed.');
      }
      if (generation !== authGeneration) throw new Error('Session changed.');
      verified = true;
    };
    const authMachine = new AuthGateMachine(transport, {
      getSessionToken: async () => token,
      setSessionToken: async (fresh, scope, id) => {
        if (!scope || !id || generation !== authGeneration) throw new Error('Invalid unlock scope.');
        token = fresh;
        site = scope;
        bridgeId = id;
        await verify();
      },
      openWebAuthnWindow: async (authUrl, cid) => {
        const dest = new URL(authUrl);
        if (dest.hostname !== 'localhost' || dest.pathname !== '/auth' || dest.searchParams.get('cid') !== cid) {
          throw new Error('Invalid ceremony URL.');
        }
        const win = await chrome.windows.create({
          url: authUrl,
          type: 'popup',
          width: 460,
          height: 580,
          focused: true,
        });
        let closed = false;
        const onRem = (id: number) => {
          if (win.id !== undefined && id === win.id) {
            closed = true;
            chrome.windows.onRemoved.removeListener(onRem);
          }
        };
        chrome.windows.onRemoved.addListener(onRem);
        return { isClosed: () => closed };
      },
      requestOobApprovalCode: async () => null,
    });

    return await dispatchExtensionMessage(msg, sender, {
      extensionId: chrome.runtime.id,
      store,
      getBridgeUrl,
      setBridgeUrl: async (url) => {
        sharedHttpTransport = null;
        await chrome.storage.local.set({ bridgeUrl: url });
      },
      callBridge: async (path, payload, bearer) => {
        if (bearer !== token) throw new Error('Session changed.');
        await verify();
        if (sender.tab || path === '/api/health' || path === '/api/auth/logout' || path.startsWith('/api/watch/')) {
          return transport.requestJson(path, payload, {
            token, ...(path === '/api/watch/heartbeat' ? { timeoutMs: 4_000 } : {}),
          });
        }
        return authMachine.callWithGateRetry(path, payload);
      },
      captureRegion: async (tabId, windowId, rect) => {
        await verify();
        const data = await cropTab(tabId, windowId, rect, sender.tab?.url ?? '');
        if (generation !== authGeneration) throw new Error('Session changed.');
        return (await transport.uploadBinary(data, 'image/png', { token })).mediaRefId;
      },
      stopContent: async tabId => {
        await chrome.tabs.sendMessage(tabId, { type: 'LOCK_CONTENT' }).catch(() => {});
      },
      probeBridge: async () => {
        const res = await transport.requestJson(`/api/handshake?nonce=${randomHex(16)}`, undefined, {
          method: 'GET', timeoutMs: 3_000,
        });
        const data = res.data as Record<string, unknown>;
        return res.ok && data?.['protocolVersion'] === PROTOCOL_VERSION &&
          data['protocol'] === 'wingwalk-bridge-v2' && Boolean(data['bridgeId']);
      },
      runUnlock: async (pageOrigin) => {
        await authMachine.unlockSession(pageOrigin);
        if (generation !== authGeneration) throw new Error('Session changed.');
        return { token, keyLabel: 'Security Key', site, bridgeId };
      },
      stopOffscreenRecording,
      closeOffscreenIfIdle,
    });
  })()
    .then((result) => sendResponse({ ok: true, result }))
    .catch((err) =>
      sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) })
    );
  return true;
});
