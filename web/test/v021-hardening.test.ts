import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  WATCH_EVENT_TYPES,
  isProtocolCompatible,
  isValidSessionId,
  validateHealthResponse,
  validateLoopbackOrigin,
  validateLoopbackUrl,
  validateWatchEvent,
} from '@wingwalk/protocol';
import {
  AuthGateMachine,
  DurableSwSessionStore,
  LoopbackHttpTransport,
  NativeMessagingTransport,
  WingwalkBridgeClient,
  type BridgeTransport,
  type NativePortLike,
  type StorageAreaLike,
  type TransportResult,
} from '@wingwalk/bridge-client';
import {
  MainWorldTap,
  isSensitiveEventPath,
  matchesIgnoredOrigin,
  sanitizeTelemetryEvent,
  scrubSensitiveText,
  type MainTapGlobals,
} from '@wingwalk/dom-telemetry';
import {
  DissentFirstCouncilDrawer,
  RiskTieredApprovalCockpit,
  TopLayerShadowHost,
  approvalBlockReasons,
} from '@wingwalk/overlay-ui';
import { toCssVariables } from '@wingwalk/design-tokens';
import {
  ADMIN_ONLY_VERBS,
  assertAuthorizedSender,
  dispatchExtensionMessage,
} from '../apps/extension/src/background-core.ts';
import { deleteRecordingMedia, openMediaDb } from '../apps/extension/src/media-db.ts';
import { loadRecordingBlob } from '../apps/extension/src/replay.ts';
import { mountAuthCeremonyPage, resolveWebAuthnRpId } from '../apps/auth-page/src/index.ts';
import { parseFrameMessage } from '../apps/widget/src/index.ts';
import {
  buildSurfaceConnectRequest,
  mapViewportRectToFrame,
  normalizeStudioConfig,
} from '../apps/studio-ui/src/index.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');

function makeMemStore(): StorageAreaLike {
  const m = new Map<string, unknown>();
  return {
    async get(keys) {
      const out: Record<string, unknown> = {};
      for (const [k, d] of Object.entries(keys)) out[k] = m.has(k) ? structuredClone(m.get(k)) : d;
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) m.set(k, structuredClone(v));
    },
  };
}

function makeStubEl(tag: string): Record<string, unknown> {
  const attrs = new Map<string, string>();
  const children: unknown[] = [];
  const listeners = new Map<string, ((ev: unknown) => void)[]>();
  return {
    tagName: tag.toUpperCase(),
    className: '',
    textContent: '',
    value: '',
    title: '',
    type: '',
    checked: false,
    disabled: false,
    hidden: false,
    tabIndex: 0,
    dataset: {} as Record<string, string>,
    style: {} as Record<string, string>,
    classList: { add() {}, remove() {}, toggle() {} },
    append(...nodes: unknown[]) {
      children.push(...nodes);
    },
    appendChild(node: unknown) {
      children.push(node);
      return node;
    },
    replaceChildren(...nodes: unknown[]) {
      children.length = 0;
      children.push(...nodes);
    },
    remove() {},
    setAttribute(k: string, v: string) {
      attrs.set(k, v);
    },
    getAttribute(k: string) {
      return attrs.get(k) ?? null;
    },
    addEventListener(name: string, fn: (ev: unknown) => void) {
      const arr = listeners.get(name) ?? [];
      arr.push(fn);
      listeners.set(name, arr);
    },
    removeEventListener(name: string, fn: (ev: unknown) => void) {
      const arr = listeners.get(name) ?? [];
      listeners.set(
        name,
        arr.filter((x) => x !== fn)
      );
    },
    dispatch(name: string, ev: unknown) {
      for (const fn of listeners.get(name) ?? []) fn(ev);
    },
    attachShadow() {
      return makeStubEl('shadow-root');
    },
    focus() {},
    getBoundingClientRect: () => ({ left: 0, top: 0, width: 0, height: 0 }),
    get childElementCount() {
      return children.length;
    },
    _children: children,
  };
}

function makeFakeIdb(): {
  idb: IDBFactory;
  stores: Map<string, Map<string, unknown>>;
  upgradeCount: () => number;
} {
  const stores = new Map<string, Map<string, unknown>>();
  let version = 0;
  let upgrades = 0;
  const keyStr = (k: unknown) => (Array.isArray(k) ? JSON.stringify(k) : String(k));

  const makeReq = <T>() => {
    const req: {
      result?: T;
      error?: Error | null;
      onsuccess?: (() => void) | null;
      onerror?: (() => void) | null;
      onupgradeneeded?: (() => void) | null;
    } = {};
    return req;
  };

  const makeDb = () =>
    ({
      objectStoreNames: {
        contains: (name: string) => stores.has(name),
      },
      createObjectStore: (name: string) => {
        if (!stores.has(name)) stores.set(name, new Map());
        return {};
      },
      transaction: (names: string | string[]) => {
        const list = Array.isArray(names) ? names : [names];
        for (const n of list) {
          if (!stores.has(n)) throw new DOMException(`Missing store ${n}`, 'NotFoundError');
        }
        const tx: {
          oncomplete?: (() => void) | null;
          onerror?: (() => void) | null;
          objectStore: (name: string) => unknown;
        } = {
          objectStore: (name: string) => {
            const map = stores.get(name)!;
            return {
              put(val: Record<string, unknown>) {
                const k =
                  name === 'media_chunks'
                    ? keyStr([val['recordingId'], val['chunkIndex']])
                    : keyStr(val['recordingId']);
                map.set(k, val);
                return makeReq();
              },
              get(k: unknown) {
                const r = makeReq();
                queueMicrotask(() => {
                  r.result = map.get(keyStr(k));
                  r.onsuccess?.();
                });
                return r;
              },
              delete(k: unknown) {
                if (k && typeof k === 'object' && 'lower' in k && 'upper' in k) {
                  const lower = (k as { lower: [string, number] }).lower;
                  const prefix = lower[0];
                  for (const existing of Array.from(map.keys())) {
                    const parsed = JSON.parse(existing) as [string, number];
                    if (Array.isArray(parsed) && parsed[0] === prefix) map.delete(existing);
                  }
                } else {
                  map.delete(keyStr(k));
                }
                return makeReq();
              },
            };
          },
        };
        queueMicrotask(() => tx.oncomplete?.());
        return tx;
      },
      close() {},
    }) as unknown as IDBDatabase;

  const idb = {
    open(_name: string, requestedVersion = 1) {
      const req = makeReq<IDBDatabase>();
      const db = makeDb();
      req.result = db;
      queueMicrotask(() => {
        if (requestedVersion > version) {
          version = requestedVersion;
          upgrades += 1;
          req.onupgradeneeded?.();
        }
        req.onsuccess?.();
      });
      return req;
    },
  } as unknown as IDBFactory;

  return { idb, stores, upgradeCount: () => upgrades };
}

test('validateWatchEvent explicitly validates and bounds ALL 18 event kinds (zero raw pass-through)', () => {
  const huge = 'X'.repeat(5000);
  for (const kind of WATCH_EVENT_TYPES) {
    const out = validateWatchEvent({
      tMs: 123.4,
      type: kind,
      injectedExtra: 'MUST_BE_STRIPPED',
      targetText: huge,
      targetSelector: huge,
      text: huge,
      key: huge,
      surface: huge,
      target: huge,
      summary: huge,
      regionSummary: huge,
      from: huge,
      to: huge,
      url: huge,
      message: huge,
      name: huge,
      source: huge,
      x: Number.POSITIVE_INFINITY,
      samples: Array.from({ length: 500 }, (_, i) => [i, i, i]),
      modifiers: ['cmd', 'evil_mod', 'shift', 'ctrl', 'alt', 'meta', 'extra'],
    });
    assert.ok(out, `expected validated event for ${kind}`);
    assert.equal(out.type, kind);
    assert.equal(out.tMs, 123);
    assert.equal('injectedExtra' in out, false, `${kind} leaked unknown key`);
    if (out.type === 'pointer_path') {
      assert.equal(out.samples.length, 120);
    }
    if (out.type === 'pointer_click') {
      assert.equal(out.x, 0);
      assert.ok((out.targetText?.length ?? 0) <= 120);
      assert.ok(!out.modifiers.includes('evil_mod'));
    }
    if (out.type === 'text_input') {
      assert.ok(out.text.length <= 160);
    }
  }

  // Fail-closed protocol/health/origin validators
  assert.equal(isProtocolCompatible(undefined), false);
  assert.equal(isValidSessionId('.'), false);
  assert.equal(isValidSessionId('foo.bar'), false);
  assert.throws(() => validateLoopbackOrigin('http://user:pass@localhost:8080'));
  assert.throws(() => validateLoopbackOrigin('http://localhost:8080?x=1'));
  assert.equal(
    validateLoopbackUrl('http://localhost:54321/auth?cid=abc'),
    'http://localhost:54321/auth?cid=abc'
  );
  assert.throws(() => validateLoopbackUrl('https://evil.example/auth?cid=abc'));
  assert.throws(() => normalizeStudioConfig({ bridgeUrl: 'http://localhost:5000', authUrl: 'javascript:alert(1)' }));

  const emptyHealth = validateHealthResponse({});
  assert.equal(emptyHealth.ok, false);
  assert.equal(emptyHealth.siteAllowed, false);
  assert.equal(emptyHealth.webauthnMode, 'strict');
});

test('AuthGateMachine enforces in-memory S256 PKCE and rejects non-loopback authUrl', async () => {
  let seenChallenge = '';
  let seenVerifier = '';
  let openedUrl = '';
  const transport: BridgeTransport = {
    kind: 'loopback_http',
    async requestJson(reqPath, body): Promise<TransportResult> {
      if (reqPath === '/api/auth/challenge') {
        seenChallenge = String(body?.['resultChallenge'] ?? '');
        return {
          status: 200,
          ok: true,
          data: { challengeId: 'cid_pkce', authUrl: 'http://localhost:51111/auth?cid=cid_pkce' },
        };
      }
      if (reqPath === '/api/auth/result') {
        seenVerifier = String(body?.['resultVerifier'] ?? '');
        return {
          status: 200,
          ok: true,
          data: { status: 'completed', intent: 'session:unlock', token: 'tok_pkce', keyLabel: 'YK' },
        };
      }
      return { status: 404, ok: false, data: {} };
    },
    async uploadBinary(bytes, mimeType) {
      return { mediaRefId: 'm', sha256: 's', bytes: bytes.byteLength, mimeType };
    },
    subscribeEvents() {
      return { close() {} };
    },
  };

  let savedTok = '';
  const machine = new AuthGateMachine(transport, {
    getSessionToken: async () => savedTok,
    setSessionToken: async (t) => {
      savedTok = t;
    },
    openWebAuthnWindow: async (u) => {
      openedUrl = u;
      return {};
    },
    requestOobApprovalCode: async () => null,
    sleep: async () => {},
  });

  const tok = await machine.unlockSession('http://localhost:3000');
  assert.equal(tok, 'tok_pkce');
  assert.ok(seenChallenge.length >= 43);
  assert.ok(seenVerifier.length >= 43);
  assert.ok(!openedUrl.includes('verifier='), 'PKCE verifier must NEVER be placed in authUrl');

  // Verify SHA-256(seenVerifier) == base64url(seenChallenge)
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(seenVerifier));
  const b64u = Buffer.from(digest).toString('base64url');
  assert.equal(b64u, seenChallenge);

  // Reject hostile non-loopback authUrl returned by untrusted bridge
  const evilTransport: BridgeTransport = {
    ...transport,
    async requestJson() {
      return {
        status: 200,
        ok: true,
        data: { challengeId: 'c_evil', authUrl: 'https://phish.example/auth?cid=c_evil' },
      };
    },
  };
  const evilMachine = new AuthGateMachine(evilTransport, {
    getSessionToken: async () => '',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => null,
    sleep: async () => {},
  });
  await assert.rejects(() => evilMachine.unlockSession(), /localhost|127\.0\.0\.1/i);
});

test('WingwalkBridgeClient rejects unhandled HTTP 202 gate on mutating RPCs', async () => {
  const transport = new LoopbackHttpTransport('http://localhost:52222', async () =>
    new Response(JSON.stringify({ pending: true }), {
      status: 202,
      headers: { 'Content-Type': 'application/json' },
    })
  );
  const client = new WingwalkBridgeClient(transport, {
    getSessionToken: async () => 'tok',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => null,
  });

  await assert.rejects(() => client.deleteSession('s1'), /Unhandled HTTP 202/);
  await assert.rejects(() => client.switchStudioProfile({ workspacePath: '/tmp' }), /Unhandled HTTP 202/);
  await assert.rejects(() => client.connectSurface({ kind: 'screen' }), /Unhandled HTTP 202/);
  await assert.rejects(() => client.captureRegion({ x: 0, y: 0, w: 10, h: 10 }), /Unhandled HTTP 202/);
  await assert.rejects(() => client.transcribeVoice('m1'), /Unhandled HTTP 202/);
});

test('MV3 background-core enforces strict sender.id, mutating ADMIN_ONLY_VERBS, STOP_LIVE_RECORDING, and /api/watch/event', async () => {
  const extId = 'abcdefghijklmnopqrstuvwxyzabcdef';
  const storage = makeMemStore();
  const store = new DurableSwSessionStore(storage);

  // Missing (undefined) sender.id MUST fail closed!
  assert.throws(() => assertAuthorizedSender('GET_STATUS', {}, extId), /unauthorized extension/i);

  // All mutating repair/session verbs MUST be blocked from content scripts
  for (const verb of [
    'STAGE_REPAIR',
    'APPROVE_DIFF',
    'REJECT_DIFF',
    'REVERT',
    'DEPLOY',
    'DELETE_SESSION',
  ]) {
    assert.ok(ADMIN_ONLY_VERBS.has(verb), `${verb} must be in ADMIN_ONLY_VERBS`);
    assert.throws(
      () => assertAuthorizedSender(verb, { id: extId, tab: { id: 1, url: 'https://app.example' } }, extId),
      /forbidden from content scripts/i
    );
  }

  const calledPaths: string[] = [];
  const stoppedRecs: { id: string; discard: boolean }[] = [];
  const ctx = {
    extensionId: extId,
    store,
    getBridgeUrl: async () => 'http://localhost:54321',
    setBridgeUrl: async () => {},
    probeBridge: async () => false,
    callBridge: async (p: string, payload: Record<string, unknown>) => {
      calledPaths.push(p);
      if (p === '/api/watch/start') assert.equal(payload['sequenced'], true);
      return { status: 200, ok: true, data: {
        ok: true, protocolVersion: 2, siteAllowed: true, bridgeId: 'bridge', watchId: 'rec_9',
        ackThrough: payload['clientSeq'], watchLive: true,
      } };
    },
    runUnlock: async () => ({ token: 'tok', keyLabel: 'YK', site: 'project', bridgeId: 'bridge' }),
    stopOffscreenRecording: async (id: string, discard: boolean) => {
      stoppedRecs.push({ id, discard });
    },
    closeOffscreenIfIdle: async () => {},
  };

  // Locked GET_STATUS reflects real probeBridge() (false when unreachable)
  const locked = (await dispatchExtensionMessage({ type: 'GET_STATUS' }, { id: extId }, ctx)) as {
    reachable: boolean;
  };
  assert.equal(locked.reachable, false);

  await assert.rejects(dispatchExtensionMessage(
    { type: 'PIN_ORIGIN', pageOrigin: 'https://app.example' }, { id: extId }, ctx
  ), /Unlock/);
  await dispatchExtensionMessage({ type: 'UNLOCK', pageOrigin: 'https://app.example' }, { id: extId }, ctx);
  await dispatchExtensionMessage({ type: 'START_WATCH' }, { id: extId, tab: { id: 9, url: 'https://app.example' } }, ctx);
  assert.equal((await store.getRecording(9))?.recordingId, 'rec_9');
  // PIN_ORIGIN + SUBMIT_WATCH routes to /api/watch/event (never dead /api/watch)
  await dispatchExtensionMessage(
    { type: 'PIN_ORIGIN', pageOrigin: 'https://app.example' },
    { id: extId },
    ctx
  );
  await dispatchExtensionMessage(
    {
      type: 'SUBMIT_WATCH', watchId: 'rec_9',
      payload: {
        firstSeq: 1,
        events: [{ type: 'pointer_click', tMs: 10, x: 5, y: 6, button: 'left', modifiers: [], doubleClick: false }],
      },
    },
    { id: extId, tab: { id: 9, url: 'https://app.example/home' } },
    ctx
  );
  assert.deepEqual(calledPaths, ['/api/health', '/api/watch/start', '/api/health', '/api/watch/event']);
  const event = { type: 'pointer_click', tMs: 20, x: 2, y: 3, button: 'left', modifiers: [], doubleClick: false };
  const partial = await dispatchExtensionMessage(
    { type: 'SUBMIT_WATCH', watchId: 'rec_9', payload: { firstSeq: 2, events: [event, { type: 'invalid' }, event] } },
    { id: extId, tab: { id: 9, url: 'https://app.example' } }, ctx);
  assert.deepEqual(partial, { ok: false, forwarded: 1 });
  await assert.rejects(dispatchExtensionMessage(
    { type: 'SUBMIT_WATCH', watchId: 'other', payload: { events: [event] } },
    { id: extId, tab: { id: 9, url: 'https://app.example' } }, ctx), /does not belong/);

  const sender = { id: extId, tab: { id: 9, url: 'https://app.example' } };
  await assert.rejects(dispatchExtensionMessage(
    { type: 'SUBMIT_WATCH', watchId: 'rec_9', payload: { events: [event] } }, sender, ctx), /sequence/i);
  await dispatchExtensionMessage({ type: 'WATCH_HEARTBEAT', watchId: 'rec_9' }, sender, ctx);
  assert.equal(calledPaths.at(-1), '/api/watch/heartbeat');
  await assert.rejects(dispatchExtensionMessage(
    { type: 'WATCH_HEARTBEAT', watchId: 'rec_9' },
    { ...sender, tab: { ...sender.tab, id: 10 } }, ctx), /does not belong/);

  // Recreate the worker immediately after an accepted append and lose its reply.
  const forwarded: number[] = [];
  const restartWorker = () => ({
    ...ctx, store: new DurableSwSessionStore(storage),
    callBridge: async (path: string, payload: Record<string, unknown>) => {
      forwarded.push(Number(payload['clientSeq']));
      const res = await ctx.callBridge(path, payload);
      if (forwarded.length === 1) throw new Error('Worker dropped before reply');
      return res;
    },
  });
  const batch = { type: 'SUBMIT_WATCH', watchId: 'rec_9', payload: { firstSeq: 3, events: [event, event] } };
  assert.deepEqual(await dispatchExtensionMessage(batch, sender, restartWorker()), { ok: false, forwarded: 0 });
  assert.deepEqual(await dispatchExtensionMessage(batch, sender, restartWorker()), { ok: true, forwarded: 2 });
  assert.deepEqual(forwarded, [3, 3, 4]);

  // STOP_LIVE_RECORDING removes active recording and signals offscreen
  await store.putRecording({
    recordingId: 'rec_9',
    tabId: 9,
    threadId: null,
    origin: 'https://app.example',
    watching: true,
    speaking: false,
    everWatched: true,
    everSpoke: false,
    startEpochMs: 1,
    captureMode: 'tabCapture',
    fps: 15,
    micInOffscreen: false,
    pagesVisited: [],
    lastUrl: 'https://app.example',
    eventCount: 0,
    keyframeCount: 0,
  });
  await dispatchExtensionMessage(
    { type: 'STOP_LIVE_RECORDING', discard: true, watchId: 'rec_9' },
    { id: extId, tab: { id: 9, url: 'https://app.example' } },
    ctx
  );
  assert.equal(await store.getRecording(9), null);
  const before = calledPaths.length;
  const repeat = { type: 'PANIC_DISCARD_RECORDING', watchId: 'rec_9' };
  assert.deepEqual(await dispatchExtensionMessage(repeat, sender, restartWorker()),
    { stopped: true, discard: true, recordingId: 'rec_9' });
  await assert.rejects(dispatchExtensionMessage(repeat, { ...sender, tab: { ...sender.tab, id: 10 } }, ctx), /does not belong/);
  await dispatchExtensionMessage({ type: 'SET_BRIDGE_URL', bridgeUrl: 'http://localhost:54323' }, { id: extId }, {
    ...ctx, setBridgeUrl: async () => {
      const state = await store.load();
      assert.equal(state.sessionToken, '');
      assert.deepEqual(state.allowedSiteOrigins, []);
    }
  });
  assert.equal(calledPaths.length, before);
  assert.deepEqual(stoppedRecs, [{ id: 'rec_9', discard: true }]);
});

test('Panic Discard purges all media_chunks from IndexedDB and replay cold-open initializes schema', async () => {
  const fake = makeFakeIdb();
  // Cold open via replay.ts MUST run onupgradeneeded instead of throwing NotFoundError
  const missing = await loadRecordingBlob('rec_missing', fake.idb);
  assert.equal(missing, null);
  assert.equal(fake.upgradeCount(), 1);
  assert.ok(fake.stores.has('media_chunks'));
  assert.ok(fake.stores.has('media_meta'));

  const db = await openMediaDb(fake.idb);
  const tx = db.transaction(['media_chunks', 'media_meta'], 'readwrite');
  tx.objectStore('media_chunks').put({ recordingId: 'rec_a', chunkIndex: 0, blob: new Blob(['a0']) });
  tx.objectStore('media_chunks').put({ recordingId: 'rec_a', chunkIndex: 1, blob: new Blob(['a1']) });
  tx.objectStore('media_chunks').put({ recordingId: 'rec_keep', chunkIndex: 0, blob: new Blob(['k0']) });
  tx.objectStore('media_meta').put({ recordingId: 'rec_a', chunks: 2, mimeType: 'video/webm' });
  tx.objectStore('media_meta').put({ recordingId: 'rec_keep', chunks: 1, mimeType: 'video/webm' });
  await new Promise((r) => queueMicrotask(() => r(undefined)));

  await deleteRecordingMedia(db, 'rec_a', 2);
  assert.equal(fake.stores.get('media_chunks')!.size, 1);
  assert.equal(fake.stores.get('media_meta')!.has('rec_a'), false);
  assert.equal(fake.stores.get('media_meta')!.has('rec_keep'), true);
  db.close();
});

test('Open Shadow DOM password redaction, secret text scrubbing, and MainWorldTap origin/stop safety', () => {
  const shadowHost = { nodeType: 1, tagName: 'LOGIN-FORM', getAttribute: () => null, closest: () => null };
  const shadowPwd = {
    nodeType: 1,
    tagName: 'INPUT',
    type: 'password',
    name: 'pw',
    id: 'pw',
    getAttribute: () => null,
    closest: () => null,
  };
  assert.equal(
    isSensitiveEventPath({
      target: shadowHost as unknown as EventTarget,
      composedPath: () => [shadowPwd as unknown as EventTarget, shadowHost as unknown as EventTarget],
    }),
    true
  );

  const scrubbed = scrubSensitiveText(
    'Failed call https://u:p@api.test/x?token=abc Bearer supersecrettoken1234 sk-1234567890abcdef'
  );
  assert.ok(!scrubbed.includes('supersecrettoken1234'));
  assert.ok(!scrubbed.includes('sk-1234567890abcdef'));
  assert.ok(!scrubbed.includes('token=abc'));

  const logEv = sanitizeTelemetryEvent({
    tMs: 1,
    type: 'app_log',
    level: 'error',
    source: 'console.error',
    message: 'Authorization: Bearer topsecretvalue99999',
  });
  assert.equal(logEv.type, 'app_log');
  assert.ok(!logEv.message.includes('topsecretvalue99999'));

  // Exact origin comparison (:8080 must NOT match :80800)
  assert.equal(matchesIgnoredOrigin('http://127.0.0.1:8080/api', 'http://127.0.0.1:8080'), true);
  assert.equal(matchesIgnoredOrigin('http://127.0.0.1:80800/api', 'http://127.0.0.1:8080'), false);

  // Chained stop() -> start() must NOT stack duplicate fetch wrappers
  const orig = async () => new Response('ok');
  const g: MainTapGlobals = { fetch: orig };
  const tap = new MainWorldTap({ startEpochMs: Date.now(), emit: () => {}, globals: g });
  tap.start();
  const wrappedOnce = g.fetch!;
  const thirdParty: typeof globalThis.fetch = (i, init) => wrappedOnce(i, init);
  g.fetch = thirdParty;
  tap.stop();
  assert.equal(g.fetch, thirdParty);
  tap.start();
  assert.equal(g.fetch, thirdParty, 're-starting while chained must not stack another wrapper');
});

test('auth-page & widget source/dist auto-mount, rpId warning, ev.source check, and Studio helpers', async () => {
  assert.equal(resolveWebAuthnRpId('localhost').warning, undefined);
  assert.ok(resolveWebAuthnRpId('127.0.0.1').warning?.includes('localhost'));

  // Verify auth-page NEVER reads ?verifier=
  const authSrc = fs.readFileSync(path.join(webRoot, 'apps/auth-page/src/index.ts'), 'utf8');
  assert.ok(!authSrc.includes("get('verifier')"));

  // Missing cid displays actionable error instead of stalling on Loading...
  const els = new Map<string, Record<string, unknown>>([
    ['actionBtn', makeStubEl('button')],
    ['status', makeStubEl('p')],
    ['details', makeStubEl('dl')],
  ]);
  const stubDoc = {
    readyState: 'complete',
    getElementById: (id: string) => els.get(id) ?? null,
    addEventListener() {},
  } as unknown as Document;
  await mountAuthCeremonyPage(stubDoc, '', async () => new Response('{}', { status: 404 }), 'localhost');
  assert.match(String(els.get('status')!['textContent']), /Unable to load verification challenge/);
  assert.equal(els.get('actionBtn')!['disabled'], true);

  // Verify dist/auth-page/auth.js auto-mounts when imported with window/document
  const distAuthPath = path.join(webRoot, 'dist/auth-page/auth.js');
  if (fs.existsSync(distAuthPath)) {
    const prevDoc = (globalThis as Record<string, unknown>)['document'];
    const prevWin = (globalThis as Record<string, unknown>)['window'];
    const autoBtn = makeStubEl('button');
    const autoStatus = makeStubEl('p');
    try {
      (globalThis as Record<string, unknown>)['document'] = {
        readyState: 'complete',
        getElementById: (id: string) => (id === 'actionBtn' ? autoBtn : id === 'status' ? autoStatus : null),
        addEventListener() {},
      };
      (globalThis as Record<string, unknown>)['window'] = {
        location: { search: '', hostname: 'localhost' },
      };
      await import(`${pathToFileURL(distAuthPath).href}?t=${Date.now()}`);
      await new Promise((r) => setTimeout(r, 15));
      assert.equal((autoBtn['dataset'] as Record<string, string>)['wwAuthMounted'], '1');
      assert.match(String(autoStatus['textContent']), /Unable to load verification challenge/);
    } finally {
      (globalThis as Record<string, unknown>)['document'] = prevDoc;
      (globalThis as Record<string, unknown>)['window'] = prevWin;
    }
  }

  // Verify dist/widget/wingwalk.js auto-defines <wingwalk-bubble> & exposes globalName
  const distWidgetPath = path.join(webRoot, 'dist/widget/wingwalk.js');
  if (fs.existsSync(distWidgetPath)) {
    const code = fs.readFileSync(distWidgetPath, 'utf8');
    const defined = new Map<string, unknown>();
    const sandbox: Record<string, unknown> = {
      URL,
      HTMLElement: class {},
      customElements: {
        get: (n: string) => defined.get(n),
        define: (n: string, ctor: unknown) => defined.set(n, ctor),
      },
      document: {
        currentScript: { getAttribute: () => 'http://localhost:54321' },
        querySelector: () => null,
      },
    };
    sandbox['window'] = sandbox;
    sandbox['top'] = sandbox;
    vm.runInNewContext(code, sandbox);
    assert.ok(defined.has('wingwalk-bubble'), 'dist/widget/wingwalk.js must auto-define <wingwalk-bubble>');
    assert.ok(sandbox['WingwalkWidget'], 'WingwalkWidget globalName must be exposed');
  }

  // Widget parseFrameMessage enforces ev.source when provided
  const fakeWin = { tag: 'iframe' };
  assert.equal(
    parseFrameMessage(
      'http://localhost:53000',
      { origin: 'http://localhost:53000', source: { tag: 'other' }, data: { channel: 'wingwalk-widget-v2', type: 'SET_WATCH_ACTIVE', active: true } },
      fakeWin
    ),
    null
  );
  assert.deepEqual(
    parseFrameMessage(
      'http://localhost:53000',
      { origin: 'http://localhost:53000', source: fakeWin, data: { channel: 'wingwalk-widget-v2', type: 'SET_WATCH_ACTIVE', active: true } },
      fakeWin
    ),
    { channel: 'wingwalk-widget-v2', type: 'SET_WATCH_ACTIVE', active: true }
  );

  // Select-Area object-fit: contain mapping & IPv6 SSH target parsing
  const mapped = mapViewportRectToFrame(
    { x: 100, y: 150, w: 200, h: 100 },
    { left: 0, top: 0, width: 600, height: 400 },
    { left: 100, top: 100, width: 400, height: 200 },
    1600,
    800
  );
  assert.deepEqual(mapped, { x: 0, y: 200, w: 800, h: 400 });

  assert.deepEqual(buildSurfaceConnectRequest({ kind: 'ssh_pty', target: 'ops@[::1]:2222' }), {
    kind: 'ssh_pty',
    nativeCapture: true,
    host: '::1',
    user: 'ops',
    port: 2222,
    label: 'ops@[::1]:2222',
  });
  assert.deepEqual(buildSurfaceConnectRequest({ kind: 'ssh_pty', target: '::1' }), {
    kind: 'ssh_pty',
    nativeCapture: true,
    host: '::1',
    label: '::1',
  });
});

test('SSE supports CRLF, multi-line data, onOpen, and NativeMessagingTransport enforces timeout', async () => {
  const enc = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    start(ctrl) {
      ctrl.enqueue(enc.encode('event: message\r\ndata: {"canonicalId":\r\ndata: "s1"}\r\n\r\n'));
      ctrl.close();
    },
  });
  const http = new LoopbackHttpTransport('http://localhost:55556', async () =>
    new Response(body, { status: 200, headers: { 'Content-Type': 'text/event-stream' } })
  );
  let opened = false;
  let receivedId = '';
  await new Promise<void>((resolve) => {
    http.subscribeEvents('s1', {
      reconnect: false,
      onOpen: () => {
        opened = true;
      },
      onUpdate: (snap) => {
        receivedId = snap.canonicalId;
      },
      onUnauthorized: () => resolve(),
      onError: () => resolve(),
      onClose: () => resolve(),
    });
  });
  assert.equal(opened, true);
  assert.equal(receivedId, 's1');

  const silentPort: NativePortLike = {
    postMessage() {},
    disconnect() {},
    onMessage: { addListener() {}, removeListener() {} },
    onDisconnect: { addListener() {}, removeListener() {} },
  };
  const nm = new NativeMessagingTransport(() => silentPort);
  await assert.rejects(() => nm.requestJson('/api/health', {}, { timeoutMs: 25 }), /timed out/i);
  nm.disconnect();
});

test('overlay-ui clears stale DOM, resets murderboardAck on canonicalId change, gates Escape on open, and exposes token typography vars', () => {
  const docListeners = new Map<string, ((ev: unknown) => void)[]>();
  const stubDoc: Record<string, unknown> = {
    activeElement: null,
    addEventListener(name: string, fn: (ev: unknown) => void) {
      const a = docListeners.get(name) ?? [];
      a.push(fn);
      docListeners.set(name, a);
    },
    removeEventListener(name: string, fn: (ev: unknown) => void) {
      docListeners.set(
        name,
        (docListeners.get(name) ?? []).filter((x) => x !== fn)
      );
    },
  };
  const makeOwnedEl = (tag: string) => ({ ...makeStubEl(tag), ownerDocument: stubDoc });
  stubDoc['documentElement'] = makeOwnedEl('html');
  stubDoc['createElement'] = (tag: string) => makeOwnedEl(tag);
  const doc = stubDoc as unknown as Document;

  const drawer = new DissentFirstCouncilDrawer(doc);
  assert.equal(drawer.root.getAttribute('role'), 'region');
  const sharedDiag = {
    headline: 'Council Diagnosis',
    whatHappened: 'Blocked',
    severity: 'critical' as const,
    canFix: true,
    fixTitle: 'Fix',
    fixPlan: 'Plan',
    requiresRelaunch: false,
    questionForUser: '',
    seatSummary: 'Done',
    modelsUsed: [],
    seatNotes: [],
    deliberation: 'murderboard' as const,
    roundCount: 1,
    murderboardObjections: [],
    murderboardBlocked: true,
  };
  drawer.updateSession(
    {
      canonicalId: 'sess:A',
      title: 'Council Diagnosis',
      category: 'Studio',
      currentValue: '',
      uiHint: '',
      startedAtMs: 1,
      deliberation: 'murderboard',
      loading: false,
      currentRound: 1,
      totalRounds: 1,
      diagnosis: sharedDiag,
      liveSeats: [],
      history: [],
      hasVisual: false,
      hasWatch: false,
    },
    true
  );
  drawer.setMurderboardAcknowledged(true);
  assert.equal(drawer.isMurderboardAcknowledged, true);
  // Switching to a different session with the SAME headline MUST reset murderboardAck!
  drawer.updateSession(
    {
      canonicalId: 'sess:B',
      title: 'Council Diagnosis',
      category: 'Studio',
      currentValue: '',
      uiHint: '',
      startedAtMs: 2,
      deliberation: 'murderboard',
      loading: false,
      currentRound: 1,
      totalRounds: 1,
      diagnosis: sharedDiag,
      liveSeats: [],
      history: [],
      hasVisual: false,
      hasWatch: false,
    },
    true
  );
  assert.equal(drawer.isMurderboardAcknowledged, false);
  drawer.setMurderboardAcknowledged(true);
  drawer.updateSession(null, true);
  assert.equal(drawer.isMurderboardAcknowledged, false);

  const reasons = approvalBlockReasons({
    vm: {
      protocolVersion: 2,
      sessionId: 's1',
      canonicalId: 's1',
      requiredGate: 'live_promote',
      riskTier: 't3_critical_blast_radius',
      authTier: 'hardware_key_strict',
      patchSha256: 'abc',
      headline: 'H',
      summary: 'S',
      workspacePath: '/repo',
      files: [],
      riskFlags: [],
      murderboardBlocked: true,
      diffTruncated: true,
      isolatedWorktree: true,
    },
    murderboardAck: false,
    warningAck: false,
    typedPhrase: '',
  });
  assert.deepEqual(reasons, ['resolve blocking objections and request a new diagnosis']);

  const cockpit = new RiskTieredApprovalCockpit(doc, { onApprove() {}, onReject() {} });
  cockpit.render(
    {
      protocolVersion: 2,
      sessionId: 's1',
      canonicalId: 's1',
      requiredGate: 'live_promote',
      riskTier: 't2_high_impact',
      authTier: 'hardware_key_strict',
      patchSha256: 'abc',
      headline: 'H',
      summary: 'S',
      workspacePath: '/repo',
      files: [],
      riskFlags: [],
      murderboardBlocked: true,
      diffTruncated: true,
      isolatedWorktree: true,
    },
    {
      phase: 'AWAITING_DIFF_APPROVAL',
      statusLine: 'Awaiting',
      modelsUsed: [],
      startedAtMs: 0,
      filesModified: [],
      relaunchScheduled: false,
      verified: false,
      securityWarnings: [],
      canRevert: false,
      reverted: false,
    },
    false
  );
  const children = (cockpit.root as unknown as { _children: Record<string, unknown>[] })._children;
  assert.ok(
    children.some((c) => (c['dataset'] as Record<string, string>)?.['testid'] === 'diff-truncated-banner')
  );

  let escCalls = 0;
  const host = new TopLayerShadowHost(doc, { onEscape: () => (escCalls += 1) });
  let stopped = false;
  for (const fn of docListeners.get('keydown') ?? []) {
    fn({ key: 'Escape', stopPropagation: () => (stopped = true) });
  }
  assert.equal(stopped, false, 'hidden overlay must not swallow host Escape');
  assert.equal(escCalls, 0);
  host.show();
  for (const fn of docListeners.get('keydown') ?? []) {
    fn({ key: 'Escape', stopPropagation: () => (stopped = true) });
  }
  assert.equal(stopped, true);
  assert.equal(escCalls, 1);
  host.destroy();

  const css = toCssVariables();
  assert.ok(css.includes('--ww-text-body-size: 13px;'));
  assert.ok(css.includes('--ww-target-touch: 44px;'));
  assert.ok(css.includes(':host(:not([data-ww-theme]))'));
});
