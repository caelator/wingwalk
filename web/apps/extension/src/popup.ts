import { validateLoopbackOrigin } from '@wingwalk/protocol';

declare const chrome: {
  runtime: {
    sendMessage: (
      msg: Record<string, unknown>,
      cb: (r?: { ok: boolean; result?: unknown; error?: string }) => void
    ) => void;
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

interface PopupStatusResult {
  readonly configured?: boolean;
  readonly reachable?: boolean;
  readonly unlocked?: boolean;
  readonly siteAllowed?: boolean;
  readonly bridgeUrl?: string;
  readonly error?: string;
}

export function hasExtensionRuntime(api: unknown): boolean {
  if (!api || typeof api !== 'object') return false;
  const rec = api as { runtime?: { sendMessage?: unknown }; tabs?: { query?: unknown } };
  return typeof rec.runtime?.sendMessage === 'function' && typeof rec.tabs?.query === 'function';
}

function callBg<T>(msg: Record<string, unknown>): Promise<T> {
  return new Promise((resolve, reject) => {
    if (!hasExtensionRuntime(typeof chrome !== 'undefined' ? chrome : undefined)) {
      reject(new Error('Open Wingwalk from the browser extension toolbar popup.'));
      return;
    }
    chrome.runtime.sendMessage(msg, (resp) => {
      if (!resp || !resp.ok) reject(new Error(resp?.error ?? 'Bridge unreachable'));
      else resolve(resp.result as T);
    });
  });
}

async function getActiveTabOrigin(): Promise<string> {
  if (!hasExtensionRuntime(typeof chrome !== 'undefined' ? chrome : undefined)) return '';
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true }).catch(() => []);
  if (!tab?.url || !/^https?:\/\//i.test(tab.url)) return '';
  try {
    return new URL(tab.url).origin;
  } catch {
    return '';
  }
}

/**
 * Popup NEVER silently injects `content.js` on open; injection occurs strictly on explicit CTA click.
 */
export async function launchOnActiveTab(mode: 'orb' | 'select' | 'watch'): Promise<void> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url || !/^https?:\/\//i.test(tab.url)) {
    throw new Error('Open an http/https tab first.');
  }
  await callBg({ type: 'PIN_ORIGIN', pageOrigin: new URL(tab.url).origin });
  await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ['content.js'] });
  await chrome.tabs.sendMessage(tab.id, { type: 'ACTIVATE_MODE', mode });
}

export async function saveConfiguredBridgeUrl(raw: string): Promise<string> {
  const clean = raw.trim() ? validateLoopbackOrigin(raw) : '';
  const res = await callBg<{ bridgeUrl: string }>({ type: 'SET_BRIDGE_URL', bridgeUrl: clean });
  return res.bridgeUrl;
}

export function mountPopupUi(doc: Document, root: HTMLElement): void {
  const wrap = doc.createElement('div');
  wrap.className = 'ww-pop';

  const head = doc.createElement('div');
  head.className = 'ww-pop-head';
  const title = doc.createElement('h1');
  title.className = 'ww-pop-title';
  title.textContent = 'Wingwalk';
  const pill = doc.createElement('span');
  pill.className = 'ww-pill';
  pill.textContent = 'Checking…';
  head.append(title, pill);

  const status = doc.createElement('p');
  status.className = 'ww-pop-status';
  status.setAttribute('role', 'status');
  status.setAttribute('aria-live', 'polite');
  status.hidden = true;

  const setNotice = (msg: string, tone: 'info' | 'success' | 'error' = 'info') => {
    status.textContent = msg;
    status.dataset['tone'] = tone;
    status.hidden = !msg;
  };

  // Bridge URL configuration form
  const cfgForm = doc.createElement('form');
  cfgForm.className = 'ww-pop-card';
  const urlLbl = doc.createElement('label');
  urlLbl.className = 'ww-pop-label';
  urlLbl.htmlFor = 'ww-bridge-url';
  urlLbl.textContent = 'Connection address (blank for native messaging)';
  const urlInput = doc.createElement('input');
  urlInput.id = 'ww-bridge-url';
  urlInput.type = 'text';
  urlInput.className = 'ww-pop-input';
  urlInput.placeholder = 'http://localhost:54321';
  const cfgRow = doc.createElement('div');
  cfgRow.className = 'ww-pop-row';
  const saveBtn = doc.createElement('button');
  saveBtn.type = 'submit';
  saveBtn.className = 'ww-pop-btn';
  saveBtn.textContent = 'Save URL';
  const unlockBtn = doc.createElement('button');
  unlockBtn.type = 'button';
  unlockBtn.className = 'ww-pop-btn primary';
  unlockBtn.textContent = 'Unlock';
  const lockBtn = doc.createElement('button');
  lockBtn.type = 'button';
  lockBtn.className = 'ww-pop-btn';
  lockBtn.textContent = 'Lock';
  lockBtn.hidden = true;
  cfgRow.append(saveBtn, unlockBtn, lockBtn);
  cfgForm.append(urlLbl, urlInput, cfgRow);

  // Explicit active-tab capture actions (NEVER injected on popup open!)
  const actionsCard = doc.createElement('div');
  actionsCard.className = 'ww-pop-card';
  actionsCard.hidden = true;
  const actLbl = doc.createElement('span');
  actLbl.className = 'ww-pop-label';
  actLbl.textContent = 'Active Tab Actions';
  const actRow = doc.createElement('div');
  actRow.className = 'ww-pop-row';
  const makeAction = (label: string, mode: 'orb' | 'select' | 'watch', primary = false) => {
    const b = doc.createElement('button');
    b.type = 'button';
    b.className = primary ? 'ww-pop-btn primary' : 'ww-pop-btn';
    b.textContent = label;
    b.addEventListener('click', () => {
      void launchOnActiveTab(mode)
        .then(() => setNotice(`Activated ${label} on active tab.`, 'success'))
        .catch((err) => setNotice(err instanceof Error ? err.message : String(err), 'error'));
    });
    return b;
  };
  actRow.append(
    makeAction('Inspect', 'orb'),
    makeAction('Select Area', 'select', true),
    makeAction('Watch DOM', 'watch')
  );
  actionsCard.append(actLbl, actRow);

  const refreshStatus = async () => {
    try {
      const pageOrigin = await getActiveTabOrigin();
      const st = await callBg<PopupStatusResult>({
        type: 'GET_STATUS',
        ...(pageOrigin ? { pageOrigin } : {}),
      });
      actionsCard.hidden = !st.unlocked;
      if (st.bridgeUrl && !urlInput.value) urlInput.value = st.bridgeUrl;
      if (!st.configured) {
        pill.textContent = 'Not Configured';
        pill.className = 'ww-pill warn';
        unlockBtn.hidden = false;
        lockBtn.hidden = true;
      } else if (!st.reachable) {
        pill.textContent = 'Offline';
        pill.className = 'ww-pill warn';
        unlockBtn.hidden = false;
        lockBtn.hidden = true;
      } else if (st.unlocked) {
        pill.textContent = st.siteAllowed ? 'Unlocked' : 'Grant on action';
        pill.className = 'ww-pill ok';
        unlockBtn.hidden = true;
        lockBtn.hidden = false;
      } else {
        pill.textContent = 'Locked';
        pill.className = 'ww-pill';
        unlockBtn.hidden = false;
        lockBtn.hidden = true;
      }
      if (st.error) setNotice(st.error, 'info');
    } catch (err) {
      pill.textContent = 'Error';
      pill.className = 'ww-pill err';
      setNotice(err instanceof Error ? err.message : String(err), 'error');
    }
  };

  cfgForm.addEventListener('submit', (e) => {
    e.preventDefault();
    void saveConfiguredBridgeUrl(urlInput.value)
      .then((saved) => {
        urlInput.value = saved;
        setNotice(saved ? `Saved ${saved}.` : 'Using local native messaging.', 'success');
        return refreshStatus();
      })
      .catch((err) => setNotice(err instanceof Error ? err.message : String(err), 'error'));
  });

  unlockBtn.addEventListener('click', () => {
    setNotice('Waiting for Security Key verification…', 'info');
    void getActiveTabOrigin()
      .then((pageOrigin) =>
        callBg<{ keyLabel?: string }>({
          type: 'UNLOCK',
          ...(pageOrigin ? { pageOrigin } : {}),
        })
      )
      .then((res) => {
        setNotice(`Unlocked with ${res.keyLabel ?? 'Security Key'}.`, 'success');
        return refreshStatus();
      })
      .catch((err) => setNotice(err instanceof Error ? err.message : String(err), 'error'));
  });

  lockBtn.addEventListener('click', () => {
    void callBg({ type: 'LOCK' })
      .then(() => {
        setNotice('Session locked.', 'info');
        return refreshStatus();
      })
      .catch((err) => setNotice(err instanceof Error ? err.message : String(err), 'error'));
  });

  wrap.append(head, cfgForm, actionsCard, status);
  root.replaceChildren(wrap);
  void refreshStatus();
}

function mountUnavailableNotice(doc: Document, root: HTMLElement): void {
  const wrap = doc.createElement('div');
  wrap.className = 'ww-pop';
  const head = doc.createElement('div');
  head.className = 'ww-pop-head';
  const title = doc.createElement('h1');
  title.className = 'ww-pop-title';
  title.textContent = 'Wingwalk';
  const pill = doc.createElement('span');
  pill.className = 'ww-pill';
  pill.textContent = 'Preview';
  head.append(title, pill);
  const msg = doc.createElement('p');
  msg.className = 'ww-pop-status';
  msg.setAttribute('role', 'status');
  msg.textContent = 'Open Wingwalk from the Chrome extension toolbar popup to inspect tabs and unlock your local session.';
  wrap.append(head, msg);
  root.replaceChildren(wrap);
}

function autoMountPopup(): void {
  if (typeof document === 'undefined') return;
  const root = document.getElementById('popup-root');
  if (!root || root.dataset['wwPopupMounted'] === '1') return;
  root.dataset['wwPopupMounted'] = '1';
  if (!hasExtensionRuntime(typeof chrome !== 'undefined' ? chrome : undefined)) {
    mountUnavailableNotice(document, root);
    return;
  }
  mountPopupUi(document, root);
}

if (typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoMountPopup, { once: true });
  } else {
    autoMountPopup();
  }
}
