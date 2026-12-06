import { validateLoopbackOrigin } from '@wingwalk/protocol';
import {
  AuthGateMachine,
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
    query: (q: Record<string, unknown>) => Promise<{ id?: number; url?: string }[]>;
    onRemoved: { addListener: (cb: (tabId: number) => void) => void };
  };
  offscreen?: {
    closeDocument: () => Promise<void>;
  };
};

const NATIVE_HOST = 'com.walkthewing.wingwalk';
const store = new DurableSwSessionStore(chrome.storage.session);

async function getBridgeUrl(): Promise<string> {
  const res = await chrome.storage.local.get({ bridgeUrl: '' });
  const raw = String(res['bridgeUrl'] ?? '').trim();
  return raw ? validateLoopbackOrigin(raw) : '';
}

async function createTransport(): Promise<BridgeTransport> {
  const url = await getBridgeUrl();
  if (url) {
    return new LoopbackHttpTransport(url);
  }
  return new NativeMessagingTransport(() => chrome.runtime.connectNative(NATIVE_HOST));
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
  void store.deleteRecording(tabId).then(() => closeOffscreenIfIdle());
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg['target'] === 'offscreen') return false;
  (async () => {
    const transport = await createTransport();
    const authMachine = new AuthGateMachine(transport, {
      getSessionToken: async () => (await store.load()).sessionToken,
      setSessionToken: async (tok) => store.setSessionToken(tok),
      openWebAuthnWindow: async (authUrl) => {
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
      setBridgeUrl: async (url) => chrome.storage.local.set({ bridgeUrl: url }),
      callBridge: async (path, payload, token) => {
        if (path === '/api/health' || path === '/api/auth/logout' || path === '/api/session/delete') {
          return await transport.requestJson(path, payload, { token });
        }
        return await authMachine.callWithGateRetry(path, payload);
      },
      runUnlock: async (pageOrigin) => {
        const token = await authMachine.unlockSession(pageOrigin);
        return { token, keyLabel: 'Security Key' };
      },
      closeOffscreenIfIdle,
    });
  })()
    .then((result) => sendResponse({ ok: true, result }))
    .catch((err) =>
      sendResponse({ ok: false, error: err instanceof Error ? err.message : String(err) })
    );
  return true;
});
