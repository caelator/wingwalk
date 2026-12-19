import { AuthGateMachine, type TransportResult } from '@wingwalk/bridge-client';
import type { AuthChallengeInfo } from '@wingwalk/protocol';
import { PROTOCOL_HEADER, PROTOCOL_VERSION } from '@wingwalk/protocol';
import { WysiwysAuthCeremonyController, type AuthCeremonyViewState } from '@wingwalk/overlay-ui';

export interface PkcePair {
  readonly resultVerifier: string;
  readonly resultChallenge: string;
}

export function b64urlToArrayBuffer(b64u: string): ArrayBuffer {
  const pad = '='.repeat((4 - (b64u.length % 4)) % 4);
  const std = (b64u + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = globalThis.atob(std);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function arrayBufferToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return globalThis.btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Generates an RFC 7636 S256 PKCE `resultVerifier` / `resultChallenge` pair
 * binding `/api/auth/result` redemption strictly to the caller that initiated the ceremony.
 */
export async function generatePkcePair(): Promise<PkcePair> {
  const raw = new Uint8Array(32);
  globalThis.crypto.getRandomValues(raw);
  const resultVerifier = arrayBufferToB64url(raw.buffer);
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(resultVerifier)
  );
  const resultChallenge = arrayBufferToB64url(digest);
  return { resultVerifier, resultChallenge };
}

export function formatWysiwysSummaryFields(summary: AuthChallengeInfo): {
  readonly intent: string;
  readonly site: string;
  readonly workspace: string;
  readonly job: string;
  readonly digest: string;
  readonly files: string;
  readonly commands: string;
  readonly warnings: string;
} {
  const filesStr =
    summary.files && summary.files.length > 0
      ? summary.files
          .map(
            (f) =>
              `${f.path} (+${f.addedLines}/-${f.removedLines}${f.isDeleted ? ' DELETED' : ''})`
          )
          .join(', ')
      : 'None';
  const cmdsStr =
    summary.commandsToRun && summary.commandsToRun.length > 0
      ? summary.commandsToRun.join(' && ')
      : 'None';
  const warnStr =
    summary.riskFlags && summary.riskFlags.length > 0
      ? summary.riskFlags
          .map((f) => `[${f.severity.toUpperCase()}] ${f.summary}`)
          .join('; ')
      : 'None';

  return {
    intent: summary.riskTier ? `${summary.intent} (${summary.riskTier})` : summary.intent,
    site: summary.site || 'session',
    workspace: summary.workspacePath || '—',
    job: summary.canonicalId || '—',
    digest: summary.artifactDigest || '—',
    files: filesStr,
    commands: cmdsStr,
    warnings: warnStr,
  };
}

export function resolveWebAuthnRpId(hostname: string): {
  readonly rpId: string;
  readonly warning?: string;
} {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h || h === 'localhost' || h.endsWith('.localhost')) {
    return { rpId: 'localhost' };
  }
  if (h === '127.0.0.1' || h === '::1') {
    return {
      rpId: 'localhost',
      warning:
        'WebAuthn requires the "localhost" origin instead of raw IP 127.0.0.1. Reopen this verification URL with http://localhost:<port>/auth?cid=… if your browser rejects the key prompt.',
    };
  }
  return { rpId: h };
}

export async function mountAuthCeremonyPage(
  doc: Document,
  search: string,
  fetchImpl: typeof globalThis.fetch = globalThis.fetch.bind(globalThis),
  hostname?: string
): Promise<WysiwysAuthCeremonyController> {
  const qs = new URLSearchParams(search);
  const cid = (qs.get('cid') ?? '').trim();
  const resolvedHost =
    hostname ?? (typeof window !== 'undefined' ? window.location.hostname : 'localhost');
  const rpResolution = resolveWebAuthnRpId(resolvedHost);

  const actionBtn = doc.getElementById('actionBtn') as HTMLButtonElement | null;
  const statusEl = doc.getElementById('status') as HTMLElement | null;
  const detailsEl = doc.getElementById('details') as HTMLElement | null;

  const setStatus = (msg: string, tone: 'info' | 'warn' | 'error' | 'success' = 'info') => {
    if (!statusEl) return;
    statusEl.textContent = msg;
    if (statusEl.dataset) statusEl.dataset['tone'] = tone;
  };

  const syncUi = (st: AuthCeremonyViewState) => {
    const tone: 'info' | 'warn' | 'error' | 'success' = st.completed
      ? 'success'
      : st.statusMessage.startsWith('Verification failed:')
        ? 'error'
        : rpResolution.warning
          ? 'warn'
          : 'info';
    const fullMsg =
      rpResolution.warning && !st.completed && !st.statusMessage.startsWith('Verification failed:')
        ? `${st.statusMessage} (${rpResolution.warning})`
        : st.statusMessage;
    setStatus(fullMsg, tone);
    if (actionBtn) {
      actionBtn.disabled = !st.readyForUserClick || st.inFlight;
      actionBtn.textContent = st.arming
        ? 'Reviewing action summary…'
        : st.completed
          ? 'Verified'
          : 'Verify with Security Key';
    }
  };

  const ctrl = new WysiwysAuthCeremonyController({
    onStateChange: syncUi,
    loadChallengeInfo: async (challengeId) => {
      const res = await fetchImpl(
        `/api/auth/challenge-info?cid=${encodeURIComponent(challengeId)}`,
        { headers: { [PROTOCOL_HEADER]: String(PROTOCOL_VERSION) } }
      );
      const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
      if (!res.ok) throw new Error(String(data['error'] ?? `HTTP ${res.status}`));
      return data as unknown as AuthChallengeInfo;
    },
    executeWebAuthnAssertion: async (summary) => {
      if (typeof navigator === 'undefined' || !navigator.credentials?.get) {
        throw new Error('WebAuthn is unavailable in this browser context. Open this page in Chrome, Safari, or Firefox via http://localhost:<port>.');
      }
      const assertion = (await navigator.credentials.get({
        publicKey: {
          challenge: b64urlToArrayBuffer(summary.challenge),
          rpId: rpResolution.rpId,
          timeout: 60_000,
          userVerification: summary.userVerification || 'required',
          allowCredentials: (summary.allowCredentials ?? []).map((c) => ({
            type: 'public-key',
            id: b64urlToArrayBuffer(c.id),
            ...(c.transports ? { transports: c.transports as AuthenticatorTransport[] } : {}),
          })),
        },
      })) as PublicKeyCredential | null;

      if (!assertion || !assertion.response) {
        throw new Error('Authentication was canceled.');
      }
      const resp = assertion.response as AuthenticatorAssertionResponse;
      // PKCE resultVerifier is held strictly in caller memory and sent ONLY to POST /api/auth/result (never in URL query).
      const verifyRes = await fetchImpl('/api/auth/verify', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
        },
        body: JSON.stringify({
          challengeId: cid,
          credentialId: arrayBufferToB64url(assertion.rawId),
          clientDataJSON: arrayBufferToB64url(resp.clientDataJSON),
          authenticatorData: arrayBufferToB64url(resp.authenticatorData),
          signature: arrayBufferToB64url(resp.signature),
        }),
      });
      const out = (await verifyRes.json().catch(() => ({}))) as Record<string, unknown>;
      if (!verifyRes.ok) throw new Error(String(out['error'] ?? `HTTP ${verifyRes.status}`));
      return { keyLabel: String(out['keyLabel'] ?? 'Security Key') };
    },
  });

  // WYSIWYS: init ONLY loads and displays the full summary; NEVER auto-fires WebAuthn!
  let viewState: AuthCeremonyViewState;
  try {
    viewState = await ctrl.init(cid);
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err);
    const reason = raw.replace(/^([^:]{2,24}):\s*(?=.*\1)/i, '').replace(/\.+$/, '');
    const sub = doc.getElementById('subtitle');
    if (sub) sub.hidden = true;
    if (actionBtn) {
      actionBtn.disabled = true;
      actionBtn.hidden = true;
    }
    const ret = doc.getElementById('returnLink');
    if (ret) ret.hidden = false;
    setStatus(
      `Unable to load verification challenge: ${reason}. Return to Wingwalk Studio or the extension and retry to issue a fresh challenge.`,
      'error'
    );
    return ctrl;
  }

  const fields = formatWysiwysSummaryFields(viewState.summary);
  if (detailsEl) detailsEl.hidden = false;
  const setTxt = (id: string, val: string) => {
    const el = doc.getElementById(id);
    if (el) el.textContent = val;
  };
  setTxt('d-summary', viewState.summary.summary ?? '—');
  setTxt('d-intent', fields.intent);
  setTxt('d-site', fields.site);
  setTxt('d-workspace', fields.workspace);
  setTxt('d-job', fields.job);
  setTxt('d-digest', fields.digest);
  setTxt('d-files', fields.files);
  setTxt('d-commands', fields.commands);
  setTxt('d-warnings', fields.warnings);
  syncUi(viewState);

  if (actionBtn) {
    actionBtn.addEventListener('click', async () => {
      try {
        await ctrl.confirmByUserGesture();
      } catch {
        // Error state already propagated through onStateChange
      }
    });
  }

  return ctrl;
}

function checkedResponse(result: TransportResult): Record<string, unknown> {
  const data = (result.data ?? {}) as Record<string, unknown>;
  if (!result.ok || result.status === 202) {
    throw new Error(String(data['error'] ?? `HTTP ${result.status}`));
  }
  return data;
}

export function enrollmentOptions(data: Record<string, unknown>): PublicKeyCredentialCreationOptions {
  if (data['rpId'] !== 'localhost' || !data['challengeB64url'] || !data['userIdB64url'] || !data['requestId']) {
    throw new Error('Incomplete or invalid localhost registration challenge.');
  }
  const attachment = data['authenticatorAttachment'];
  const attestation = data['attestation'];
  const userVerification = data['userVerification'];
  if (!((attachment === 'cross-platform' && attestation === 'direct') ||
        (attachment === 'platform' && attestation === 'none')) ||
      !['required', 'preferred', 'discouraged'].includes(String(userVerification)) ||
      typeof userVerification !== 'string' ||
      !Array.isArray(data['excludeCredentialIds']) ||
      !data['excludeCredentialIds'].every(id => typeof id === 'string' && id.length > 0)) {
    throw new Error('Invalid enrollment policy returned by Wingwalk.');
  }
  return {
    rp: { id: 'localhost', name: 'Wingwalk' },
    challenge: b64urlToArrayBuffer(String(data['challengeB64url'])),
    user: { id: b64urlToArrayBuffer(String(data['userIdB64url'])), name: 'Wingwalk', displayName: 'Wingwalk' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    authenticatorSelection: {
      authenticatorAttachment: attachment,
      userVerification: userVerification as UserVerificationRequirement,
      ...(attachment === 'platform' ? { residentKey: 'required' } : {}),
    },
    attestation,
    excludeCredentials: data['excludeCredentialIds'].map(id => ({
      id: b64urlToArrayBuffer(id), type: 'public-key',
    })),
    timeout: 60_000,
  };
}

function mountEnrollment(doc: Document, btn: HTMLButtonElement): void {
  const code = doc.getElementById('bootstrapToken') as HTMLInputElement;
  const additional = doc.getElementById('additional') as HTMLInputElement;
  const label = doc.getElementById('keyLabel') as HTMLInputElement;
  const status = doc.getElementById('status')!;
  doc.getElementById('title')!.textContent = 'Enroll a security key';
  doc.getElementById('subtitle')!.textContent = 'Use the one-time code in the local file shown at launch. Never share it or put it in a URL.';
  doc.getElementById('enrollment')!.hidden = false;
  btn.textContent = 'Enroll key';
  status.textContent = 'Have your security key or platform passkey ready.';
  if (location.hostname !== 'localhost') {
    status.dataset['tone'] = 'warn';
    const warn = resolveWebAuthnRpId(location.hostname).warning;
    status.textContent = warn || 'Open this page on localhost to enroll.';
    if (location.hostname === '127.0.0.1' || location.hostname === '::1') {
      const u = new URL(location.href);
      u.hostname = 'localhost';
      const a = doc.createElement('a');
      a.href = u.href;
      a.textContent = 'Open on localhost';
      status.append(' ', a);
    }
    return;
  }
  additional.addEventListener('change', () => {
    code.value = '';
    code.disabled = additional.checked;
  });
  btn.disabled = false;
  btn.addEventListener('click', async () => {
    const bootstrapToken = code.value.trim();
    const withKey = additional.checked;
    code.value = '';
    btn.disabled = true;
    status.dataset['tone'] = 'info';
    status.textContent = 'Requesting registration options from Wingwalk…';
    let authSite = '';
    const transport = {
      setSessionScope(_token: string, site: string) { authSite = site; },
      async requestJson(path: string, body?: Record<string, unknown>, opts?: { readonly token?: string }) {
        const res = await fetch(path, {
          method: 'POST', redirect: 'error',
          headers: {
            'Content-Type': 'application/json',
            [PROTOCOL_HEADER]: String(PROTOCOL_VERSION),
            ...(opts?.token ? { Authorization: `Bearer ${opts.token}`, 'X-Wingwalk-Site': authSite } : {}),
          },
          body: JSON.stringify(body ?? {}),
        });
        return { ok: res.ok, status: res.status, data: await res.json() };
      },
    };
    let token = '';
    const machine = new AuthGateMachine(transport, {
      getSessionToken: async () => token,
      setSessionToken: async next => { token = next; },
      openWebAuthnWindow: async (url, cid) => {
        const dest = new URL(url);
        if (dest.origin !== location.origin || dest.pathname !== '/auth' || dest.searchParams.get('cid') !== cid) {
          throw new Error('Unexpected confirmation origin.');
        }
        // Additional keys require two gestures, possibly minutes apart. Avoid automatic popups.
        status.textContent = 'Open the confirmation page, verify the action, then return here.';
        const link = doc.createElement('a');
        link.href = dest.href;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = token ? 'Review and approve adding this key' : 'Unlock with an existing key';
        status.append(' ', link);
        return {};
      },
      requestOobApprovalCode: async () => null,
    });
    try {
      if (!withKey && !bootstrapToken) throw new Error('Enter a single-use enrollment code.');
      if (withKey) await machine.unlockSession();
      const auth = withKey ? {} : { bootstrapToken };
      const data = checkedResponse(await machine.callWithGateRetry('/api/auth/enroll/challenge', auth));
      const publicKey = enrollmentOptions(data);
      status.textContent = publicKey.authenticatorSelection?.authenticatorAttachment === 'platform'
        ? 'Confirm the passkey on this device.' : 'Confirm registration on your hardware security key.';
      if (withKey) {
        // The previous approval may have completed in a different tab. Registration
        // must start in the foreground with a fresh user gesture.
        await new Promise<void>((resolve, reject) => {
          const next = doc.createElement('button');
          next.type = 'button';
          next.textContent = 'Register the new credential';
          const timer = setTimeout(() => reject(new Error('Registration expired. Retry enrollment.')), 60_000);
          next.addEventListener('click', () => {
            clearTimeout(timer);
            next.remove();
            resolve();
          }, { once: true });
          status.append(' ', next);
        });
      }
      const key = await navigator.credentials.create({ publicKey }) as PublicKeyCredential | null;
      if (!key) throw new Error('Registration was canceled.');
      const resp = key.response as AuthenticatorAttestationResponse;
      checkedResponse(await transport.requestJson('/api/auth/enroll/verify', {
        ...auth,
        requestId: data['requestId'],
        label: label.value.trim() || 'Security Key',
        attestationObject: arrayBufferToB64url(resp.attestationObject),
        clientDataJSON: arrayBufferToB64url(resp.clientDataJSON),
        transports: resp.getTransports?.() ?? [],
      }, { token }));
      doc.getElementById('enrollment')!.hidden = true;
      btn.textContent = 'Key registered';
      status.dataset['tone'] = 'success';
      status.textContent = 'Return to Wingwalk and unlock with the registered key.';
    } catch (err) {
      status.dataset['tone'] = 'error';
      status.textContent = err instanceof Error ? err.message : String(err);
      btn.disabled = false;
    } finally {
      if (token) await transport.requestJson('/api/auth/logout', {}, { token }).catch(() => {});
      transport.setSessionScope('', '');
    }
  });
}

function autoMountAuthPage(): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const btn = document.getElementById('actionBtn');
  if (!btn || btn.dataset['wwAuthMounted'] === '1') return;
  btn.dataset['wwAuthMounted'] = '1';
  if (new URLSearchParams(window.location.search).get('enroll') === '1') {
    mountEnrollment(document, btn as HTMLButtonElement);
  } else {
    void mountAuthCeremonyPage(document, window.location.search);
  }
}

if (typeof document !== 'undefined' && typeof window !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoMountAuthPage, { once: true });
  } else {
    autoMountAuthPage();
  }
}
