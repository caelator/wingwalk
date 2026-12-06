import { validateLoopbackOrigin } from '@wingwalk/protocol';

declare const chrome: {
  runtime: {
    sendMessage: (msg: Record<string, unknown>, cb: (r?: { ok: boolean; result?: unknown; error?: string }) => void) => void;
  };
  tabs: {
    query: (q: Record<string, unknown>) => Promise<{ id?: number; url?: string }[]>;
    sendMessage: (tabId: number, msg: Record<string, unknown>) => Promise<void>;
  };
  scripting: {
    executeScript: (opts: { target: { tabId: number }; files: string[] }) => Promise<void>;
  };
  permissions: {
    request: (opts: { origins: string[] }) => Promise<boolean>;
  };
};

function callBg<T>(msg: Record<string, unknown>): Promise<T> {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (!resp || !resp.ok) reject(new Error(resp?.error ?? 'Bridge unreachable'));
      else resolve(resp.result as T);
    });
  });
}

/**
 * Popup NEVER silently injects `content.js` on open; injection occurs strictly on explicit CTA click.
 */
export async function launchOnActiveTab(mode: 'orb' | 'select' | 'watch_speak'): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url || !/^https?:\/\//i.test(tab.url)) {
    throw new Error('Open an http/https tab first.');
  }
  if (mode === 'watch_speak') {
    const origin = new URL(tab.url).origin;
    await chrome.permissions.request({ origins: [`${origin}/*`] });
  }
  await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
  await chrome.tabs.sendMessage(tab.id, { type: 'ACTIVATE_MODE', mode });
}

export async function saveConfiguredBridgeUrl(raw: string): Promise<string> {
  const clean = validateLoopbackOrigin(raw);
  const res = await callBg<{ bridgeUrl: string }>({ type: 'SET_BRIDGE_URL', bridgeUrl: clean });
  return res.bridgeUrl;
}
