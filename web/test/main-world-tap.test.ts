import test from 'node:test';
import assert from 'node:assert/strict';
import type { WatchEvent } from '@wingwalk/protocol';
import {
  IsolatedDomCollector,
  MainWorldTap,
  extractFetchMethod,
  safeXhrResponseBytes,
  type MainTapGlobals,
} from '@wingwalk/dom-telemetry';

test('safeXhrResponseBytes never throws InvalidStateError on arraybuffer/blob/json XHRs', () => {
  const throwingGetter = {
    responseType: 'arraybuffer',
    response: new ArrayBuffer(1024),
    get responseText(): string {
      throw new DOMException('InvalidStateError', 'InvalidStateError');
    },
  };
  assert.equal(safeXhrResponseBytes(throwingGetter), 1024);

  const blobXhr = {
    responseType: 'blob',
    response: new Blob(['hello world']),
    get responseText(): string {
      throw new DOMException('InvalidStateError', 'InvalidStateError');
    },
  };
  assert.equal(safeXhrResponseBytes(blobXhr), 11);

  const jsonXhr = {
    responseType: 'json',
    response: { ok: true },
    get responseText(): string {
      throw new DOMException('InvalidStateError', 'InvalidStateError');
    },
  };
  assert.equal(safeXhrResponseBytes(jsonXhr), JSON.stringify({ ok: true }).length);
});

test('MainWorldTap handles binary XHR, Request.method, URL scrubbing, and preserves chained SDK wrappers', async () => {
  const events: WatchEvent[] = [];

  class FakeXhr {
    status = 200;
    statusText = 'OK';
    responseType = 'arraybuffer';
    response: unknown = new ArrayBuffer(256);
    private listeners: (() => void)[] = [];
    get responseText(): string {
      throw new Error('InvalidStateError: cannot read responseText for arraybuffer');
    }
    open(_method: string, _url: string) {}
    send() {
      for (const fn of this.listeners) fn();
    }
    addEventListener(name: string, fn: () => void) {
      if (name === 'loadend') this.listeners.push(fn);
    }
  }

  const origFetch = async (_input: RequestInfo | URL, _init?: RequestInit) =>
    new Response('ok', { status: 201, headers: { 'content-length': '2' } });

  let thirdPartyFetchCalls = 0;
  const g: MainTapGlobals = {
    fetch: origFetch,
    XMLHttpRequest: FakeXhr as unknown as NonNullable<MainTapGlobals['XMLHttpRequest']>,
    location: { href: 'https://app.example.com/', pathname: '/', search: '', hash: '' },
    history: {
      pushState(_s: unknown, _t: unknown, url?: unknown) {
        if (g.location && typeof url === 'string') g.location.pathname = url;
      },
      replaceState() {},
    },
    console: { warn() {}, error() {} },
    performance: { now: () => 100 },
  };

  const tap = new MainWorldTap({
    startEpochMs: Date.now() - 50,
    emit: (ev) => events.push(ev),
    globals: g,
  });
  tap.start();

  // 1. fetch(new Request(..., { method: 'POST' })) extracts POST & scrubs token
  assert.equal(extractFetchMethod(new Request('https://api.example.com/items', { method: 'POST' })), 'POST');
  await g.fetch!(new Request('https://api.example.com/items?token=secret123&ok=1', { method: 'POST' }));

  // 2. Binary XHR never throws InvalidStateError
  const xhr = new FakeXhr();
  xhr.open('GET', 'https://api.example.com/blob?api_key=k_secret');
  xhr.send();

  // 3. Simulate a third-party APM SDK wrapping fetch AFTER Wingwalk started
  const wwWrapped = g.fetch!;
  const thirdPartyFetch: typeof globalThis.fetch = async (input, init) => {
    thirdPartyFetchCalls += 1;
    return await wwWrapped(input, init);
  };
  g.fetch = thirdPartyFetch;

  // 4. Stopping tap MUST NOT overwrite thirdPartyFetch!
  tap.stop();
  assert.equal(g.fetch, thirdPartyFetch);

  // Calling fetch after stop still invokes thirdPartyFetch without emitting Wingwalk events
  const countBefore = events.length;
  await g.fetch('https://api.example.com/after-stop');
  assert.equal(thirdPartyFetchCalls, 1);
  assert.equal(events.length, countBefore);

  // Verify captured telemetry
  const netEvents = events.filter((e) => e.type === 'network_call');
  assert.equal(netEvents.length, 2);
  assert.equal(netEvents[0]!.method, 'POST');
  assert.ok(!netEvents[0]!.url.includes('secret123'));
  assert.equal(netEvents[1]!.respBytes, 256);
  assert.ok(!netEvents[1]!.url.includes('k_secret'));
});

test('IsolatedDomCollector validates and rate-limits untrusted MAIN-world payloads', () => {
  const received: WatchEvent[] = [];
  const collector = new IsolatedDomCollector({
    startEpochMs: Date.now(),
    isOwnNode: () => false,
    onEvent: (ev) => received.push(ev),
  });

  // Invalid payloads rejected
  assert.equal(collector.ingestMainWorldPayload({ type: 'bogus', tMs: 1 }), false);
  assert.equal(collector.ingestMainWorldPayload('not-an-object'), false);

  // Rate cap at 50 events/sec
  let accepted = 0;
  for (let i = 0; i < 65; i++) {
    const ok = collector.ingestMainWorldPayload({
      tMs: i,
      type: 'app_log',
      level: 'warn',
      source: 'console.warn',
      message: `msg ${i}`,
    });
    if (ok) accepted += 1;
  }
  assert.equal(accepted, 50);
  assert.equal(received.length, 50);
});
