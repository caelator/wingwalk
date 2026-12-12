import test from 'node:test';
import assert from 'node:assert/strict';
import {
  AuthGateMachine,
  JobsUnauthorized,
  hmacSha256Hex,
  sha256Hex,
  LoopbackHttpTransport,
  NativeMessagingTransport,
  WingwalkBridgeClient,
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

test('long requests use distinct job IDs and retain their identity across approval', async () => {
  const ids: string[] = [];
  const client = new WingwalkBridgeClient(makeMockTransport((path, body) => {
    const id = String(body?.['operationId']);
    assert.match(id, /^[0-9a-f-]{36}$/);
    ids.push(id);
    if (path === '/api/repair/approve' && !body?.['approvalCode']) {
      return {
        status: 202, ok: true,
        data: { approvalRequired: true, challengeId: 'oob', action: 'approve', message: 'Confirm' },
      };
    }
    return { status: 200, ok: true, data: { canonicalId: 'sample' } };
  }), {
    getSessionToken: async () => 'tok',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => 'confirm',
  });
  await client.explain({ title: 'sample', userPrompt: 'test', deliberation: 'parallel' });
  await client.stageRepair({ canonicalId: 'sample' });
  await client.approveDiff({ canonicalId: 'sample', patchSha256: 'a'.repeat(64) });
  assert.equal(new Set(ids).size, 3);
  assert.equal(ids[2], ids[3]);
});

test('job lookup and cancellation require authenticated, matching results and never start a ceremony', async () => {
  const job = {
    operationId: crypto.randomUUID(), kind: 'approve', state: 'running', phase: 'verifying',
    cancellable: true, updatedAtMs: Date.now(),
  };
  const seen: string[] = [];
  let token = 'tok';
  const client = new WingwalkBridgeClient(makeMockTransport((path, body, auth) => {
    assert.equal(auth, token);
    seen.push(path);
    if (token === 'expired') return { status: 401, ok: false, data: { webauthnRequired: true } };
    if (path === '/api/jobs/cancel') {
      assert.deepEqual(body, { operationId: job.operationId });
      return { status: 200, ok: true, data: { ...job, state: 'cancelling', cancellable: false } };
    }
    return { status: 200, ok: true, data: body?.['operationId'] ? job : { jobs: [job] } };
  }), {
    getSessionToken: async () => token,
    setSessionToken: async () => assert.fail(),
    openWebAuthnWindow: async () => assert.fail(),
    requestOobApprovalCode: async () => assert.fail(),
  });
  assert.deepEqual(await client.listJobs(), [job]);
  assert.deepEqual(await client.getJob(job.operationId), job);
  await assert.rejects(client.getJob(crypto.randomUUID()), /Mismatched/);
  assert.equal((await client.cancelJob(job.operationId)).state, 'cancelling');
  token = 'expired';
  await assert.rejects(client.listJobs(), JobsUnauthorized);
  token = '';
  await assert.rejects(client.cancelJob(job.operationId), JobsUnauthorized);
  assert.deepEqual(seen, ['/api/jobs', '/api/jobs', '/api/jobs', '/api/jobs/cancel', '/api/jobs']);
});

test('undo history validates cursors and submits the selected backup and generation', async () => {
  const entry = {
    canonicalId: 'session:one', backupId: 'backup-a', generation: 15,
    createdAtMs: Date.now(), fileCount: 2, patchSha256: 'a'.repeat(64),
  };
  const client = new WingwalkBridgeClient(makeMockTransport((path, body, auth) => {
    assert.equal(auth, 'tok');
    if (path === '/api/revert') {
      assert.equal(body?.['canonicalId'], entry.canonicalId);
      assert.equal(body?.['backupId'], entry.backupId);
      assert.equal(body?.['generation'], entry.generation);
      return { status: 200, ok: true, data: { reverted: true } };
    }
    assert.equal(path, '/api/undo/history');
    if (body?.['after']) assert.equal(body['after'], entry.backupId);
    return { status: 200, ok: true, data: { backups: [entry], next: entry.backupId } };
  }), {
    getSessionToken: async () => 'tok',
    setSessionToken: async () => assert.fail(),
    openWebAuthnWindow: async () => assert.fail(),
    requestOobApprovalCode: async () => assert.fail(),
  });
  const page = await client.listUndoHistory();
  assert.deepEqual(page.backups, [entry]);
  await assert.rejects(client.listUndoHistory(page.next!), /Invalid undo history/);
  const { canonicalId, backupId, generation } = page.backups[0]!;
  await client.revert({ canonicalId, backupId, generation });
});

test('a tab refresh reuses an uncertain deploy ID until a matching receipt arrives', async () => {
  const ids: string[] = [];
  const saved = new Map<string, string>();
  const storage = {
    getItem: (k: string) => saved.get(k) ?? null,
    setItem: (k: string, v: string) => { saved.set(k, v); },
    removeItem: (k: string) => { saved.delete(k); },
  };
  const transport = makeMockTransport((_path, body) => {
    const operationId = String(body?.['operationId']);
    ids.push(operationId);
    if (ids.length === 1) throw new Error('connection lost');
    const receipt = ids.length === 2 ? 'different' : operationId;
    if (ids.length === 5) return { status: 403, ok: false, data: { operationRetired: true, error: 'ID retired' } };
    return { status: 200, ok: true, data: { deployed: true, offlineValidated: true, networkEnabled: false, operationId: receipt } };
  });
  const deploy = (workspace: string) => new WingwalkBridgeClient(transport, {
    getSessionToken: async () => 'tok',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => null,
  }).deploy({ canonicalId: 'sample' }, { workspace, storage });
  await assert.rejects(deploy('/project'), /connection lost/);
  await assert.rejects(deploy('/project'), /outcome is unknown/);
  await deploy('/other');
  await deploy('/project');
  assert.equal(saved.size, 0);
  await assert.rejects(deploy('/project'), /ID retired/);
  assert.equal(saved.size, 0);
  assert.equal(ids.length, 5);
  await deploy('/project');
  assert.notEqual(ids[4], ids[5]);
  assert.equal(ids[0], ids[1]);
  assert.notEqual(ids[0], ids[2]);
  assert.equal(ids[0], ids[3]);
  assert.notEqual(ids[0], ids[4]);
});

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
          site: 'workspace', bridgeId: 'bridge-42',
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
          protocolVersion: 2, webauthnRequired: true,
          gateRequired: {
            kind: 'webauthn',
            challengeId: 'ch_deploy',
            authUrl: 'http://localhost:50000/auth?cid=ch_deploy',
            intent: 'gate2:deploy',
          },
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

test('extension handshake preserves Origin without disclosing the bearer or accepting a wrong-origin proof', async () => {
  const token = 'temporary-session-token';
  const extension = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
  const shell = 'http://localhost:55556';
  for (const [origin, method] of [[extension, 'POST'], [shell, 'GET']] as const) {
    let proofOrigin = origin;
    const transport = new LoopbackHttpTransport('http://localhost:55555', async (url, init) => {
      const query = new URL(String(url)).searchParams;
      assert.equal(init?.method, method);
      assert.equal(init?.redirect, 'error');
      assert.equal(init?.body, undefined);
      assert(!new Headers(init?.headers).has('authorization'));
      assert(!String(url).includes(token));
      assert.equal(query.get('sessionHint'), await sha256Hex(token));
      assert.equal(query.get('site'), 'project');
      const proof = await hmacSha256Hex(token, `wingwalk-server-proof:${query.get('nonce')}:${proofOrigin}`);
      return Response.json({ protocolVersion: 2, protocol: 'wingwalk-bridge-v2', bridgeId: 'bridge', proof });
    });
    transport.setSessionScope(token, 'project');
    assert.equal((await transport.verifyBridgeHandshake(token, origin)).bridgeId, 'bridge');
    proofOrigin = origin === extension ? shell : extension;
    await assert.rejects(transport.verifyBridgeHandshake(token, origin), /proof mismatch/);
  }
});

test('NativeMessagingTransport framed RPC and LoopbackHttpTransport binary upload + 401 SSE abort', async () => {
  const msgListeners: ((m: unknown) => void)[] = [];
  const fakePort: NativePortLike = {
    postMessage(raw) {
      const req = raw as { id: string; method: string; params: Record<string, unknown> };
      assert.equal(req.params['authSite'], 'scope');
      assert.equal(req.params['authBridgeId'], 'bridge-42');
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
  nm.setSessionScope('tok', 'scope', 'bridge-42');
  const nmRes = await nm.requestJson('/api/health', { pageOrigin: 'https://app.example.com' }, { token: 'tok' });
  assert.equal(nmRes.ok, true);
  assert.deepEqual(nmRes.data, { echoedMethod: '/api/health' });

  // LoopbackHttpTransport binary upload & 401 SSE auto-abort
  let seenProtoHeader = '';
  let seenContentType = '';
  const http = new LoopbackHttpTransport('http://localhost:55555', async (url, init) => {
    const hdrs = (init?.headers ?? {}) as Record<string, string>;
    seenProtoHeader = hdrs['X-Wingwalk-Protocol'] ?? '';
    assert.equal(hdrs['X-Wingwalk-Site'], hdrs['Authorization'] === 'Bearer tok' ? 'scope' : undefined);
    seenContentType = hdrs['Content-Type'] ?? '';
    if (String(url).endsWith('/api/media/upload')) {
      return new Response(
        JSON.stringify({ mediaRefId: 'med_bin_1', sha256: 'deadbeef', bytes: 4, mimeType: 'image/png' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    return new Response(JSON.stringify({ error: 'expired' }), { status: 401 });
  });

  http.setSessionScope('tok', 'scope');
  await http.requestJson('/api/health', {}, { token: 'tok' });
  await http.requestBinary('/api/surface/frame', { token: 'tok' });
  const uploaded = await http.uploadBinary(new Uint8Array([1, 2, 3, 4]), 'image/png', {
    token: 'tok',
    filename: 'crop.png',
  });
  assert.equal(seenProtoHeader, '2');
  assert.equal(seenContentType, 'image/png');
  assert.equal(uploaded.mediaRefId, 'med_bin_1');

  await http.requestJson('/api/health', {}, { token: 'stale' });
  let unauthorizedCalled = false;
  await new Promise<void>((resolve) => {
    http.subscribeEvents('c1', {
      token: 'tok',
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

test('a second pending gate is never treated as a successful mutation or retried again', async () => {
  let calls = 0;
  const transport = makeMockTransport(() => {
    calls++;
    return {
      status: 202,
      ok: true,
      data: {
        protocolVersion: 2,
        gateRequired: { kind: 'oob_terminal', challengeId: 'oob-1', action: 'deploy' },
      },
    };
  });
  const machine = new AuthGateMachine(transport, {
    getSessionToken: async () => 'static',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => '1234',
  });
  await assert.rejects(machine.callWithGateRetry('/api/deploy', { canonicalId: 'c1' }), /HTTP 202/);
  assert.equal(calls, 2);
});
