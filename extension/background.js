const DEFAULT_BRIDGE_URL = '';

function normalizeLoopbackUrl(raw) {
  const trimmed = String(raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch (_) {
    throw new Error('Enter a valid localhost URL copied from the Wingwalk app.');
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== 'http:' || (host !== 'localhost' && host !== '127.0.0.1') || !parsed.port) {
    throw new Error('Bridge Address must look like http://localhost:<port> from the Wingwalk app.');
  }
  return `${parsed.protocol}//${parsed.host}`;
}

async function getBridgeUrl() {
  const res = await chrome.storage.local.get({ bridgeUrl: DEFAULT_BRIDGE_URL });
  const clean = normalizeLoopbackUrl(res.bridgeUrl);
  if (!clean) {
    throw new Error('First-time setup: open the Wingwalk app, copy its Connection Address, and paste it here.');
  }
  return clean;
}

async function getSessionToken() {
  const res = await chrome.storage.session.get({ sessionToken: '' });
  return res.sessionToken || '';
}

async function setSessionToken(tok) {
  await chrome.storage.session.set({ sessionToken: tok || '' });
}

async function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function apiFetch(path, opts = {}) {
  const bridgeUrl = await getBridgeUrl();
  const token = await getSessionToken();
  const headers = Object.assign(
    { 'Content-Type': 'application/json' },
    token ? { Authorization: `Bearer ${token}` } : {},
    opts.headers || {}
  );
  const res = await fetch(`${bridgeUrl}${path}`, Object.assign({}, opts, { headers }));
  const data = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, data };
}

async function completeWebAuthnCeremony(authUrl, challengeId) {
  const bridgeUrl = await getBridgeUrl();
  const win = await chrome.windows.create({
    url: authUrl,
    type: 'popup',
    width: 460,
    height: 560,
    focused: true,
  });
  const winId = win ? win.id : null;
  let closedByUser = false;

  const onRemoved = (removedId) => {
    if (winId != null && removedId === winId) {
      closedByUser = true;
    }
  };
  chrome.windows.onRemoved.addListener(onRemoved);

  try {
    const deadline = Date.now() + 90_000;
    while (Date.now() < deadline) {
      await sleep(350);
      const res = await fetch(
        `${bridgeUrl}/api/auth/result?cid=${encodeURIComponent(challengeId)}`
      );
      if (res.status === 200) {
        const out = await res.json();
        if (out && out.done) {
          return out;
        }
      }
      if (closedByUser) {
        const last = await fetch(
          `${bridgeUrl}/api/auth/result?cid=${encodeURIComponent(challengeId)}`
        );
        if (last.status === 200) {
          const out = await last.json();
          if (out && out.done) return out;
        }
        throw new Error('Security Key window closed before completion.');
      }
    }
    throw new Error('Security Key confirmation timed out.');
  } finally {
    chrome.windows.onRemoved.removeListener(onRemoved);
  }
}

async function unlockWithYubiKey(pageOrigin) {
  const res = await apiFetch('/api/auth/challenge', {
    method: 'POST',
    body: JSON.stringify({
      intent: 'session:unlock',
      pageOrigin: pageOrigin || undefined,
    }),
  });
  if (!res.ok) {
    throw new Error(res.data.error || `Unlock failed (HTTP ${res.status})`);
  }
  const result = await completeWebAuthnCeremony(res.data.authUrl, res.data.challengeId);
  await setSessionToken(result.token);
  return result;
}

async function callWithWebAuthnRetry(path, payload) {
  const first = await apiFetch(path, {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (first.status === 401 && first.data && first.data.webauthnRequired) {
    await unlockWithYubiKey(payload.pageOrigin);
    const afterUnlock = await apiFetch(path, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    if (afterUnlock.status === 202 && afterUnlock.data && afterUnlock.data.webauthnRequired) {
      const gateRes = await completeWebAuthnCeremony(
        afterUnlock.data.authUrl,
        afterUnlock.data.challengeId
      );
      return apiFetch(path, {
        method: 'POST',
        body: JSON.stringify(
          Object.assign({}, payload, { webauthnApprovalToken: gateRes.token })
        ),
      });
    }
    return afterUnlock;
  }
  if (first.status === 202 && first.data && first.data.webauthnRequired) {
    const gateRes = await completeWebAuthnCeremony(
      first.data.authUrl,
      first.data.challengeId
    );
    return apiFetch(path, {
      method: 'POST',
      body: JSON.stringify(
        Object.assign({}, payload, { webauthnApprovalToken: gateRes.token })
      ),
    });
  }
  return first;
}

function originFromTab(tab) {
  try {
    if (tab && tab.url) return new URL(tab.url).origin;
  } catch (_) {}
  return '';
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    const tab = sender && sender.tab ? sender.tab : null;
    const pageOrigin = (msg && msg.pageOrigin) || originFromTab(tab);

    switch (msg && msg.type) {
      case 'PING':
        return { ok: true };

      case 'SET_BRIDGE_URL': {
        const clean = normalizeLoopbackUrl(msg.bridgeUrl);
        await chrome.storage.local.set({ bridgeUrl: clean });
        return { bridgeUrl: clean };
      }

      case 'PING_BRIDGE': {
        const bridgeUrl = await getBridgeUrl();
        const res = await fetch(`${bridgeUrl}/auth`, { method: 'GET' });
        return { reachable: res.ok, bridgeUrl };
      }

      case 'GET_STATUS': {
        const saved = await chrome.storage.local.get({ bridgeUrl: DEFAULT_BRIDGE_URL });
        if (!saved.bridgeUrl) {
          return {
            configured: false,
            unlocked: false,
            bridgeUrl: '',
            seats: [],
            error: 'Paste your Connection Address from the Wingwalk app below.',
          };
        }
        const bridgeUrl = normalizeLoopbackUrl(saved.bridgeUrl);
        const sessionToken = await getSessionToken();
        if (!sessionToken) {
          return {
            configured: true,
            unlocked: false,
            bridgeUrl,
            seats: [],
            error: 'Tap your Security Key to unlock.',
          };
        }
        const h = await apiFetch(`/api/health?pageOrigin=${encodeURIComponent(pageOrigin)}`);
        if (!h.ok) {
          if (h.status === 401) await setSessionToken('');
          return {
            configured: true,
            unlocked: h.status !== 401,
            bridgeUrl,
            seats: [],
            error: h.data.error || `HTTP ${h.status}`,
          };
        }
        return Object.assign({ configured: true, unlocked: true, bridgeUrl }, h.data);
      }

      case 'UNLOCK': {
        const res = await unlockWithYubiKey(pageOrigin);
        return { ok: true, keyLabel: res.keyLabel };
      }

      case 'LOCK': {
        await apiFetch('/api/auth/logout', { method: 'POST', body: '{}' }).catch(() => {});
        await setSessionToken('');
        return { ok: true };
      }

      case 'CAPTURE_AND_EXPLAIN': {
        if (!tab) throw new Error('Active tab required for screenshot capture');
        const dataUrl = await chrome.tabs.captureVisibleTab(tab.windowId, { format: 'png' });
        const b64 = dataUrl.replace(/^data:image\/png;base64,/, '');
        const payload = Object.assign({}, msg.payload || {}, {
          pageOrigin,
          screenshotPngBase64: b64,
        });
        const out = await callWithWebAuthnRetry('/api/explain', payload);
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'EXPLAIN': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await callWithWebAuthnRetry('/api/explain', payload);
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'CHECKIN': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await apiFetch('/api/checkin', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'STAGE_REPAIR': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await callWithWebAuthnRetry('/api/repair', payload);
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'APPROVE_DIFF': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await callWithWebAuthnRetry('/api/repair/approve', payload);
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'REJECT_DIFF': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await apiFetch('/api/repair/reject', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'REVERT': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await callWithWebAuthnRetry('/api/revert', payload);
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      case 'DEPLOY': {
        const payload = Object.assign({}, msg.payload || {}, { pageOrigin });
        const out = await callWithWebAuthnRetry('/api/deploy', payload);
        if (!out.ok) throw new Error(out.data.error || `HTTP ${out.status}`);
        return out.data;
      }

      default:
        throw new Error(`Unknown message type: ${msg && msg.type}`);
    }
  })()
    .then((result) => sendResponse({ ok: true, result }))
    .catch((err) =>
      sendResponse({ ok: false, error: err && err.message ? err.message : String(err) })
    );
  return true;
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== 'wingwalk-sse') return;
  let aborted = false;
  let controller = null;

  port.onDisconnect.addListener(() => {
    aborted = true;
    if (controller) controller.abort();
  });

  port.onMessage.addListener(async (msg) => {
    if (!msg || msg.action !== 'SUBSCRIBE' || !msg.canonicalId) return;
    if (controller) controller.abort();
    controller = new AbortController();
    const signal = controller.signal;

    try {
      const bridgeUrl = await getBridgeUrl();
      const token = await getSessionToken();
      const pageOrigin = originFromTab(port.sender && port.sender.tab);
      const url =
        `${bridgeUrl}/api/events?id=${encodeURIComponent(msg.canonicalId)}` +
        `&pageOrigin=${encodeURIComponent(pageOrigin)}`;
      const res = await fetch(url, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal,
      });
      if (!res.ok || !res.body) {
        port.postMessage({ type: 'SSE_ERROR', error: `HTTP ${res.status}` });
        return;
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      while (!aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf('\n\n')) !== -1) {
          const chunk = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          for (const line of chunk.split('\n')) {
            if (line.startsWith('data: ')) {
              try {
                const parsed = JSON.parse(line.slice(6));
                port.postMessage({ type: 'SSE_UPDATE', data: parsed });
              } catch (_) {}
            }
          }
        }
      }
    } catch (err) {
      if (!aborted && (!err || err.name !== 'AbortError')) {
        port.postMessage({
          type: 'SSE_ERROR',
          error: err && err.message ? err.message : String(err),
        });
      }
    }
  });
});
