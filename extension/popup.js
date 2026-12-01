(() => {
  const urlInput = document.getElementById('bridgeUrl');
  const saveUrlBtn = document.getElementById('saveUrlBtn');
  const unlockBtn = document.getElementById('unlockBtn');
  const lockBtn = document.getElementById('lockBtn');
  const toggleBtn = document.getElementById('toggleBtn');
  const extIdEl = document.getElementById('extId');
  const copyIdBtn = document.getElementById('copyIdBtn');
  const statusEl = document.getElementById('status');
  const pillEl = document.getElementById('statusPill');
  const setupDetails = document.getElementById('setupDetails');

  extIdEl.textContent = chrome.runtime.id;

  function callBg(type, extra = {}) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage(Object.assign({ type }, extra), (resp) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
          return;
        }
        if (!resp || !resp.ok) {
          reject(new Error((resp && resp.error) || 'Could not reach Wingwalk desktop app.'));
          return;
        }
        resolve(resp.result);
      });
    });
  }

  async function activeOrigin() {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    try {
      return tab && tab.url ? new URL(tab.url).origin : '';
    } catch (_) {
      return '';
    }
  }

  async function refresh() {
    const res = await chrome.storage.local.get({ bridgeUrl: '' });
    urlInput.value = res.bridgeUrl || '';
    try {
      const pageOrigin = await activeOrigin();
      const s = await callBg('GET_STATUS', { pageOrigin });
      if (!s.configured) {
        pillEl.textContent = 'Setup Needed';
        pillEl.className = 'pill warn';
        setupDetails.open = true;
        statusEl.textContent = s.error;
      } else if (s.unlocked) {
        pillEl.textContent = 'Ready';
        pillEl.className = 'pill ok';
        setupDetails.open = false;
        const count = (s.seats || []).filter((x) => x.enabled).length;
        statusEl.textContent = `Connected to ${s.site || 'your project'} · ${count} AI helper(s) ready.`;
      } else {
        pillEl.textContent = 'Locked';
        pillEl.className = 'pill warn';
        statusEl.textContent = s.error || 'Tap your Security Key to unlock.';
      }
    } catch (err) {
      pillEl.textContent = 'Offline';
      pillEl.className = 'pill';
      statusEl.textContent = err.message;
    }
  }

  copyIdBtn.addEventListener('click', async () => {
    await navigator.clipboard.writeText(chrome.runtime.id);
    copyIdBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyIdBtn.textContent = 'Copy ID';
    }, 1500);
  });

  saveUrlBtn.addEventListener('click', async () => {
    try {
      const out = await callBg('SET_BRIDGE_URL', { bridgeUrl: urlInput.value.trim() });
      urlInput.value = out.bridgeUrl;
      statusEl.textContent = 'Connection address saved. Click Unlock with Security Key.';
      refresh();
    } catch (err) {
      statusEl.textContent = err.message;
    }
  });

  unlockBtn.addEventListener('click', async () => {
    statusEl.textContent = 'Waiting for your Security Key touch…';
    try {
      const pageOrigin = await activeOrigin();
      const res = await callBg('UNLOCK', { pageOrigin });
      pillEl.textContent = 'Ready';
      pillEl.className = 'pill ok';
      setupDetails.open = false;
      statusEl.textContent = `Unlocked with ${res.keyLabel}. Click "Point at a Problem" above!`;
    } catch (err) {
      statusEl.textContent = err.message;
    }
  });

  lockBtn.addEventListener('click', async () => {
    await callBg('LOCK');
    refresh();
  });

  toggleBtn.addEventListener('click', async () => {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) return;
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['content.js'],
    });
    window.close();
  });

  refresh();
})();
