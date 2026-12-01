(() => {
  const qs = new URLSearchParams(window.location.search);
  const mode = qs.get('mode') || 'verify';
  const enrollNonce = qs.get('enroll') || '';
  const cid = qs.get('cid') || '';

  const titleEl = document.getElementById('title');
  const subtitleEl = document.getElementById('subtitle');
  const detailsEl = document.getElementById('details');
  const enrollRow = document.getElementById('enroll-row');
  const labelInput = document.getElementById('labelInput');
  const actionBtn = document.getElementById('actionBtn');
  const statusEl = document.getElementById('status');

  function setStatus(msg, kind) {
    statusEl.textContent = msg;
    statusEl.className = 'status' + (kind ? ' ' + kind : '');
  }

  function b64urlToBuf(b64u) {
    const pad = '='.repeat((4 - (b64u.length % 4)) % 4);
    const std = (b64u + pad).replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(std);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out.buffer;
  }

  function bufToB64url(buf) {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function apiJson(path, opts) {
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || ('HTTP ' + res.status));
    }
    return data;
  }

  async function runEnroll() {
    actionBtn.disabled = true;
    try {
      setStatus('Requesting enrollment challenge…');
      const opts = await apiJson('/api/auth/enroll/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollNonce,
          label: labelInput.value.trim() || undefined,
        }),
      });
      opts.challenge = b64urlToBuf(opts.challenge);
      opts.user.id = b64urlToBuf(opts.user.id);
      if (Array.isArray(opts.excludeCredentials)) {
        opts.excludeCredentials = opts.excludeCredentials.map((c) => ({
          ...c,
          id: b64urlToBuf(c.id),
        }));
      }
      setStatus('Insert your YubiKey, enter its PIN if prompted, and touch the metal contact…');
      const cred = await navigator.credentials.create({ publicKey: opts });
      if (!cred || !cred.response) {
        throw new Error('No credential returned by authenticator.');
      }
      const saved = await apiJson('/api/auth/enroll/finish', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollNonce,
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          attestationObject: bufToB64url(cred.response.attestationObject),
        }),
      });
      setStatus(
        'Enrolled "' +
          saved.label +
          '" (ID: ' +
          saved.id +
          ', AAGUID: ' +
          saved.aaguidHex +
          '). You can close this window.',
        'ok'
      );
    } catch (err) {
      setStatus('Enrollment failed: ' + (err && err.message ? err.message : String(err)), 'err');
      actionBtn.disabled = false;
    }
  }

  async function runVerify(summary) {
    actionBtn.disabled = true;
    try {
      const pubKey = {
        challenge: b64urlToBuf(summary.challenge),
        rpId: 'localhost',
        timeout: 60000,
        userVerification: summary.userVerification || 'required',
        allowCredentials: (summary.allowCredentials || []).map((c) => ({
          type: 'public-key',
          id: b64urlToBuf(c.id),
          transports: c.transports || ['usb', 'nfc'],
        })),
      };
      setStatus('Waiting for your YubiKey touch (PIN + tap if required)…');
      const assertion = await navigator.credentials.get({ publicKey: pubKey });
      if (!assertion || !assertion.response) {
        throw new Error('Authentication was canceled.');
      }
      const out = await apiJson('/api/auth/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          challengeId: cid,
          credentialId: bufToB64url(assertion.rawId),
          clientDataJSON: bufToB64url(assertion.response.clientDataJSON),
          authenticatorData: bufToB64url(assertion.response.authenticatorData),
          signature: bufToB64url(assertion.response.signature),
        }),
      });
      setStatus('Verified with ' + out.keyLabel + '. Closing…', 'ok');
      setTimeout(() => window.close(), 500);
    } catch (err) {
      setStatus('Verification failed: ' + (err && err.message ? err.message : String(err)), 'err');
      actionBtn.disabled = false;
    }
  }

  async function init() {
    if (window.location.hostname !== 'localhost') {
      setStatus('Redirecting to localhost for WebAuthn Secure Context…');
      window.location.hostname = 'localhost';
      return;
    }

    if (mode === 'enroll') {
      titleEl.textContent = 'Enroll Hardware Security Key';
      subtitleEl.textContent = 'Touch ID and software passkeys are blocked; external USB/NFC YubiKey required.';
      enrollRow.hidden = false;
      actionBtn.textContent = 'Enroll YubiKey Now';
      setStatus('Ready. Enter a label and click "Enroll YubiKey Now".');
      actionBtn.onclick = runEnroll;
      return;
    }

    if (!cid) {
      actionBtn.disabled = true;
      setStatus('Missing challenge ID (?cid=...). Trigger verification from Wingwalk.', 'err');
      return;
    }

    try {
      const summary = await apiJson('/api/auth/challenge-info?cid=' + encodeURIComponent(cid));
      document.getElementById('d-intent').textContent = summary.intent || 'session:unlock';
      document.getElementById('d-site').textContent = summary.site || 'default';
      document.getElementById('d-job').textContent = summary.canonicalId || '—';
      document.getElementById('d-digest').textContent = summary.artifactDigest || '—';
      detailsEl.hidden = false;

      if (summary.intent === 'gate2:deploy') {
        titleEl.textContent = 'Confirm Production Deploy (Gate 2)';
      } else if (summary.intent === 'gate1:approve') {
        titleEl.textContent = 'Approve Source Patch (Gate 1)';
      } else {
        titleEl.textContent = 'Unlock Wingwalk Bridge';
      }

      actionBtn.textContent = 'Touch YubiKey to Sign';
      actionBtn.onclick = () => runVerify(summary);
      await runVerify(summary);
    } catch (err) {
      actionBtn.disabled = true;
      setStatus(err && err.message ? err.message : String(err), 'err');
    }
  }

  init();
})();
