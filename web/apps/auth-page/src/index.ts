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

export async function mountAuthCeremonyPage(
  doc: Document,
  search: string,
  fetchImpl: typeof globalThis.fetch = globalThis.fetch.bind(globalThis)
): Promise<WysiwysAuthCeremonyController> {
  const qs = new URLSearchParams(search);
  const cid = qs.get('cid') ?? '';
  const resultVerifier = qs.get('verifier') ?? '';

  const actionBtn = doc.getElementById('actionBtn') as HTMLButtonElement | null;
  const statusEl = doc.getElementById('status');
  const detailsEl = doc.getElementById('details') as HTMLElement | null;

  const syncUi = (st: AuthCeremonyViewState) => {
    if (statusEl) statusEl.textContent = st.statusMessage;
    if (actionBtn) {
      actionBtn.disabled = !st.readyForUserClick || st.inFlight;
      actionBtn.textContent = st.arming
        ? 'Reviewing action summary…'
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
      const assertion = (await navigator.credentials.get({
        publicKey: {
          challenge: b64urlToArrayBuffer(summary.challenge),
          rpId: 'localhost',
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
          ...(resultVerifier ? { resultVerifier } : {}),
        }),
      });
      const out = (await verifyRes.json().catch(() => ({}))) as Record<string, unknown>;
      if (!verifyRes.ok) throw new Error(String(out['error'] ?? `HTTP ${verifyRes.status}`));
      return { keyLabel: String(out['keyLabel'] ?? 'Security Key') };
    },
  });

  // WYSIWYS: init ONLY loads and displays the full summary; NEVER auto-fires WebAuthn!
  const viewState = await ctrl.init(cid);
  const fields = formatWysiwysSummaryFields(viewState.summary);
  if (detailsEl) detailsEl.hidden = false;
  const setTxt = (id: string, val: string) => {
    const el = doc.getElementById(id);
    if (el) el.textContent = val;
  };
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
