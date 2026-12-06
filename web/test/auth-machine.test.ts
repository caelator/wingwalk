import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthGateMachine,
  LoopbackHttpTransport,
  NativeMessagingTransport,
  type BridgeTransport,
  type NativePortLike,
  type TransportResult,
} from '@wingwalk/bridge-client';

function makeMockTransport(
  handler: (path: string, body?: Record<string, unknown>, token?: string) => TransportResult
): BridgeTransport {
  return {
    kind: 'loopback_http',
    async requestJson(path, body, opts) {
      return handler(path, body, opts?.token);
    },
    async uploadBinary(bytes, mimeType) {
      return { mediaRefId: 'med_1', sha256: 'abc', bytes: bytes.byteLength, mimeType };
    },
    subscribeEvents() {
      return { close() {} };
    },
  };
}

test('AuthGateMachine handles WebAuthnMode::Off (202 OOB terminal approvalRequired)', async () => {
  const calls: { path: string; body?: Record<string, unknown> }[] = [];
  const transport = makeMockTransport((path, body) => {
    calls.push({ path, ...(body ? { body } : {}) });
    if (body && body['approvalCode'] === 'CODE-42') {
      return { status: 200, ok: true, data: { deployed: true } };
    }
    return {
      status: 202,
      ok: true,
      data: {
        approvalRequired: true,
        challengeId: 'oob_99',
        action: 'deploy',
        message: 'Enter terminal code',
      },
    };
  });

  let tok = 'static_tok';
  const machine = new AuthGateMachine(transport, {
    getSessionToken: async () => tok,
    setSessionToken: async (t) => {
      tok = t;
    },
    openWebAuthnWindow: async () => {
      throw new Error('Should not open WebAuthn in Off mode');
    },
    requestOobApprovalCode: async (ch) => {
      assert.equal(ch.challengeId, 'oob_99');
      return 'CODE-42';
    },
    sleep: async () => {},
  });

  const res = await machine.callWithGateRetry('/api/deploy', { canonicalId: 'c1' });
  assert.equal(res.status, 200);
  assert.deepEqual(res.data, { deployed: true });
  assert.equal(calls.length, 2);
});

test('AuthGateMachine handles WebAuthnMode::GatesOnly (202 webauthnRequired)', async () => {
  let pollCount = 0;
  const transport = makeMockTransport((path, body) => {
    if (path === '/api/auth/result') {
      pollCount += 1;
      if (pollCount === 1) return { status: 202, ok: true, data: { done: false, pending: true } };
      return {
        status: 200,
        ok: true,
        data: {
          done: true,
          intent: 'gate1:approve',
          token: 'gate_tok_1',
          canonicalId: 'c1',
          artifactDigest: 'sha_1',
          keyLabel: 'YubiKey 5C',
        },
      };
    }
    if (body && body['webauthnApprovalToken'] === 'gate_tok_1') {
      return { status: 200, ok: true, data: { approved: true } };
    }
    return {
      status: 202,
      ok: true,
      data: {
        webauthnRequired: true,
        challengeId: 'ch_gate',
        authUrl: 'http://localhost:50000/auth?cid=ch_gate',
        intent: 'gate1:approve',
      },
    };
  });

  let openedUrl = '';
  const machine = new AuthGateMachine(transport, {
    getSessionToken: async () => 'sess_tok',
    setSessionToken: async () => {},
    openWebAuthnWindow: async (url) => {
      openedUrl = url;
      return {};
    },
    requestOobApprovalCode: async () => null,
    sleep: async () => {},
  });

  const res = await machine.callWithGateRetry('/api/repair/approve', {
    canonicalId: 'c1',
    patchSha256: 'sha_1',
  });
  assert.equal(res.status, 200);
  assert.equal(openedUrl, 'http://localhost:50000/auth?cid=ch_gate');
  assert.equal(pollCount, 2);
});

test('AuthGateMachine handles WebAuthnMode::Strict (401 unlock -> 202 gate -> 200 success)', async () => {
  let tok = '';
  const transport = makeMockTransport((path, body, authToken) => {
    if (path === '/api/auth/challenge') {
      return {
        status: 200,
        ok: true,
        data: { challengeId: 'ch_unlock', authUrl: 'http://localhost:50000/auth?cid=ch_unlock' },
      };
    }
    if (path === '/api/auth/result') {
      const cid = String(body?.['cid'] ?? '');
      return {
        status: 200,
        ok: true,
        data: {
          status: 'completed',
          intent: cid === 'ch_unlock' ? 'session:unlock' : 'gate2:deploy',
          token: cid === 'ch_unlock' ? 'session_tok_fresh' : 'gate_deploy_tok',
          canonicalId: 'c1',
          artifactDigest: 'sha_deploy',
          keyLabel: 'YubiKey 5C',
        },
      };
    }
    if (authToken !== 'session_tok_fresh') {
      return { status: 401, ok: false, data: { webauthnRequired: true } };
    }
    if (body?.['webauthnApprovalToken'] !== 'gate_deploy_tok') {
      return {
        status: 202,
        ok: true,
        data: {
          gateRequired: 'webauthn',
          challengeId: 'ch_deploy',
          authUrl: 'http://localhost:50000/auth?cid=ch_deploy',
          intent: 'gate2:deploy',
        },
      };
    }
    return { status: 200, ok: true, data: { deployed: true } };
  });

  const machine = new AuthGateMachine(transport, {
    getSessionToken: async () => tok,
    setSessionToken: async (t) => {
      tok = t;
    },
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => null,
    sleep: async () => {},
  });

  const res = await machine.callWithGateRetry('/api/deploy', { canonicalId: 'c1' });
  assert.equal(res.status, 200);
  assert.equal(tok, 'session_tok_fresh');
  assert.deepEqual(res.data, { deployed: true });
});

test('AuthGateMachine aborts immediately on expired challenge (HTTP 410)', async () => {
  const transport = makeMockTransport((path) => {
    if (path === '/api/auth/result') {
      return { status: 410, ok: false, data: { status: 'expired', error: 'Challenge expired' } };
    }
    return {
      status: 202,
      ok: true,
      data: { webauthnRequired: true, challengeId: 'ch_exp', authUrl: 'http://localhost:50000/auth?cid=ch_exp' },
    };
  });

  const machine = new AuthGateMachine(transport, {
    getSessionToken: async () => 'tok',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => null,
    sleep: async () => {},
  });

  await assert.rejects(
    () => machine.callWithGateRetry('/api/deploy', { canonicalId: 'c1' }),
    /Challenge expired/
  );
});

test('NativeMessagingTransport framed RPC and LoopbackHttpTransport binary upload + 401 SSE abort', async () => {
  const msgListeners: ((m: unknown) => void)[] = [];
  const fakePort: NativePortLike = {
    postMessage(raw) {
      const req = raw as { id: string; method: string };
      for (const cb of msgListeners) {
        cb({ id: req.id, ok: true, status: 200, result: { echoedMethod: req.method } });
      }
    },
    disconnect() {},
    onMessage: {
      addListener(cb) {
        msgListeners.push(cb);
      },
      removeListener() {},
    },
    onDisconnect: { addListener() {}, removeListener() {} },
  };

  const nm = new NativeMessagingTransport(() => fakePort);
  const nmRes = await nm.requestJson('/api/health', { pageOrigin: 'https://app.example.com' });
  assert.equal(nmRes.ok, true);
  assert.deepEqual(nmRes.data, { echoedMethod: '/api/health' });

  // LoopbackHttpTransport binary upload & 401 SSE auto-abort
  let seenProtoHeader = '';
  let seenContentType = '';
  const http = new LoopbackHttpTransport('http://localhost:55555', async (url, init) => {
    const hdrs = (init?.headers ?? {}) as Record<string, string>;
    seenProtoHeader = hdrs['X-Wingwalk-Protocol'] ?? '';
    seenContentType = hdrs['Content-Type'] ?? '';
    if (String(url).endsWith('/api/media/upload')) {
      return new Response(
        JSON.stringify({ mediaRefId: 'med_bin_1', sha256: 'deadbeef', bytes: 4, mimeType: 'image/png' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ error: 'expired' }), { status: 401 });
  });

  const uploaded = await http.uploadBinary(new Uint8Array([1, 2, 3, 4]), 'image/png', {
    token: 'tok',
    filename: 'crop.png',
  });
  assert.equal(seenProtoHeader, '2');
  assert.equal(seenContentType, 'image/png');
  assert.equal(uploaded.mediaRefId, 'med_bin_1');

  let unauthorizedCalled = false;
  await new Promise<void>((resolve) => {
    http.subscribeEvents('c1', {
      token: 'stale',
      onUpdate() {},
      onUnauthorized() {
        unauthorizedCalled = true;
        resolve();
      },
      onError() {
        resolve();
      },
    });
  });
  assert.equal(unauthorizedCalled, true);
});
