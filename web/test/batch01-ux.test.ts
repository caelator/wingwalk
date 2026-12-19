import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { pathToFileURL } from 'node:url';
import { parseWidgetHostOrigin } from '../apps/widget/src/frame.ts';
import { hasExtensionRuntime } from '../apps/extension/src/popup.ts';
import { mountAuthCeremonyPage } from '../apps/auth-page/src/index.ts';
import { RiskTieredApprovalCockpit, SafetyChromeBar } from '@wingwalk/overlay-ui';
import { WingwalkStudioShell } from '../apps/studio-ui/src/index.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');

function makeStubEl(tag: string): Record<string, unknown> {
  const attrs = new Map<string, string>();
  const children: unknown[] = [];
  const listeners = new Map<string, ((ev: unknown) => void)[]>();
  const el: Record<string, unknown> = {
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
    removeAttribute(k: string) {
      attrs.delete(k);
    },
    addEventListener(name: string, fn: (ev: unknown) => void) {
      const arr = listeners.get(name) ?? [];
      arr.push(fn);
      listeners.set(name, arr);
    },
    removeEventListener(name: string, fn: (ev: unknown) => void) {
      const arr = listeners.get(name) ?? [];
      listeners.set(name, arr.filter((x) => x !== fn));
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
  return el;
}

function collectText(node: unknown): string {
  if (typeof node === 'string') return node;
  if (!node || typeof node !== 'object') return '';
  const rec = node as { textContent?: string; _children?: unknown[] };
  return [rec.textContent ?? '', ...(rec._children ?? []).map(collectText)].join(' ');
}

function collectByClass(node: unknown, cls: string, out: Record<string, unknown>[] = []): Record<string, unknown>[] {
  if (!node || typeof node !== 'object') return out;
  const rec = node as { className?: string; _children?: unknown[] };
  if (typeof rec.className === 'string' && rec.className.split(/\s+/).includes(cls)) {
    out.push(rec as Record<string, unknown>);
  }
  for (const c of rec._children ?? []) collectByClass(c, cls, out);
  return out;
}

test('F-007: parseWidgetHostOrigin handles malformed hashes without throwing', () => {
  assert.equal(parseWidgetHostOrigin('#%E0%A4%A', 'http://localhost:54321'), null);
  assert.equal(parseWidgetHostOrigin('#https://a:b:c', 'http://localhost:54321'), null);
  assert.equal(parseWidgetHostOrigin('#javascript:alert(1)', 'http://localhost:54321'), null);
  assert.equal(parseWidgetHostOrigin('#http://127.0.0.1:5173/path', 'http://localhost:54321'), null);
  assert.equal(parseWidgetHostOrigin('#http://localhost:54321', 'http://localhost:54321'), null);
  assert.equal(
    parseWidgetHostOrigin('#' + encodeURIComponent('http://127.0.0.1:5173'), 'http://localhost:54321'),
    'http://127.0.0.1:5173'
  );
});

test('F-015: widget iframe starts hidden and reveals only on valid origin+source RESIZE_FRAME', () => {
  const distWidgetPath = path.join(webRoot, 'dist/widget/wingwalk.js');
  assert.equal(fs.existsSync(distWidgetPath), true, 'expected built dist/widget/wingwalk.js');
  const code = fs.readFileSync(distWidgetPath, 'utf8');
  const defined = new Map<string, new () => Record<string, unknown>>();
  const winListeners = new Map<string, ((ev: unknown) => void)[]>();
  const iframeWin = { tag: 'iframe' };
  let shadowRoot: Record<string, unknown> | null = null;
  let createdIframe: Record<string, unknown> | null = null;

  class FakeHTMLElement {
    attachShadow() {
      shadowRoot = makeStubEl('shadow-root');
      return shadowRoot;
    }
    getAttribute(name: string) {
      return name === 'data-bridge-origin' ? 'http://localhost:54321' : null;
    }
  }

  const sandbox: Record<string, unknown> = {
    URL,
    HTMLElement: FakeHTMLElement,
    location: { origin: 'http://127.0.0.1:5173' },
    customElements: {
      get: (n: string) => defined.get(n),
      define: (n: string, ctor: new () => Record<string, unknown>) => defined.set(n, ctor),
    },
    addEventListener(name: string, fn: (ev: unknown) => void) {
      const arr = winListeners.get(name) ?? [];
      arr.push(fn);
      winListeners.set(name, arr);
    },
    removeEventListener() {},
    document: {
      currentScript: null,
      querySelector: () => null,
      createElement: (tag: string) => {
        const el = makeStubEl(tag);
        if (tag === 'iframe') {
          el['contentWindow'] = iframeWin;
          createdIframe = el;
        }
        return el;
      },
    },
  };
  sandbox['window'] = sandbox;
  sandbox['top'] = sandbox;
  vm.runInNewContext(code, sandbox);

  const Ctor = defined.get('wingwalk-bubble')!;
  const host = new Ctor();
  (host['connectedCallback'] as () => void)();
  assert.ok(createdIframe);
  const style = createdIframe!['style'] as Record<string, string>;
  assert.equal(style['width'], '0px');
  assert.equal(style['height'], '0px');
  assert.equal(style['opacity'], '0');
  assert.equal(style['visibility'], 'hidden');
  assert.equal(style['pointerEvents'], 'none');
  assert.equal((createdIframe!['getAttribute'] as (k: string) => string | null)('aria-hidden'), 'true');

  const dispatchMsg = (ev: unknown) => {
    for (const fn of winListeners.get('message') ?? []) fn(ev);
  };
  // Wrong origin must remain hidden
  dispatchMsg({
    origin: 'https://evil.example',
    source: iframeWin,
    data: { channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME', width: 64, height: 64 },
  });
  assert.equal(style['visibility'], 'hidden');
  // Wrong source must remain hidden
  dispatchMsg({
    origin: 'http://localhost:54321',
    source: { tag: 'other' },
    data: { channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME', width: 64, height: 64 },
  });
  assert.equal(style['visibility'], 'hidden');
  // Exact origin + source reveals iframe
  dispatchMsg({
    origin: 'http://localhost:54321',
    source: iframeWin,
    data: { channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME', width: 64, height: 64 },
  });
  assert.equal(style['width'], '64px');
  assert.equal(style['height'], '64px');
  assert.equal(style['opacity'], '1');
  assert.equal(style['visibility'], 'visible');
  assert.equal(style['pointerEvents'], 'auto');
  assert.equal((createdIframe!['getAttribute'] as (k: string) => string | null)('aria-hidden'), null);
});

test('F-008 & F-016: popup guards partial window.chrome, has viewport meta, neutral Lock & error pill', async () => {
  assert.equal(hasExtensionRuntime(undefined), false);
  assert.equal(hasExtensionRuntime({}), false);
  assert.equal(hasExtensionRuntime({ runtime: {} }), false);
  assert.equal(hasExtensionRuntime({ tabs: { query: () => {} } }), false);
  assert.equal(
    hasExtensionRuntime({ runtime: { sendMessage: () => {} }, tabs: { query: () => {} } }),
    true
  );

  // Built popup.js (ESM) running with partial window.chrome = {} renders calm preview notice without throwing
  const distPopupPath = path.join(webRoot, 'dist/extension/popup.js');
  assert.equal(fs.existsSync(distPopupPath), true);
  const rootEl = makeStubEl('main');
  const prevDoc = (globalThis as Record<string, unknown>)['document'];
  const prevChrome = (globalThis as Record<string, unknown>)['chrome'];
  try {
    (globalThis as Record<string, unknown>)['chrome'] = {};
    (globalThis as Record<string, unknown>)['document'] = {
      readyState: 'complete',
      getElementById: (id: string) => (id === 'popup-root' ? rootEl : null),
      createElement: (tag: string) => makeStubEl(tag),
      addEventListener() {},
    };
    await import(`${pathToFileURL(distPopupPath).href}?t=${Date.now()}`);
  } finally {
    (globalThis as Record<string, unknown>)['document'] = prevDoc;
    (globalThis as Record<string, unknown>)['chrome'] = prevChrome;
  }
  const txt = collectText(rootEl);
  assert.match(txt, /Chrome extension toolbar popup/i);
  assert.ok(!/Cannot read properties/i.test(txt));

  const popupHtml = fs.readFileSync(path.join(webRoot, 'apps/extension/popup.html'), 'utf8');
  assert.ok(popupHtml.includes('<meta name="viewport" content="width=device-width, initial-scale=1"'));
  const popupCss = fs.readFileSync(path.join(webRoot, 'apps/extension/popup.css'), 'utf8');
  assert.ok(popupCss.includes('.ww-pill.err'));
  assert.ok(popupCss.includes('--ww-danger-soft'));
  const popupSrc = fs.readFileSync(path.join(webRoot, 'apps/extension/src/popup.ts'), 'utf8');
  assert.ok(!popupSrc.includes("lockBtn.className = 'ww-pop-btn danger'"));
  assert.ok(popupSrc.includes("pill.className = 'ww-pill err'"));
});

test('F-009 & F-017: auth.css single padding, clean error copy, hidden stale subtitle/CTA, Return to Studio link', async () => {
  const authCss = fs.readFileSync(path.join(webRoot, 'apps/auth-page/auth.css'), 'utf8');
  const htmlBlock = authCss.match(/html\s*\{[^}]*\}/)?.[0] ?? '';
  assert.ok(htmlBlock.includes('padding: 0'));
  assert.ok(!htmlBlock.includes('display: grid'));
  assert.ok(authCss.includes('label.ww-check-row'));

  // Missing cid: single period, subtitle & button hidden, returnLink shown
  const mkEls = () =>
    new Map<string, Record<string, unknown>>([
      ['actionBtn', makeStubEl('button')],
      ['subtitle', makeStubEl('p')],
      ['status', makeStubEl('p')],
      ['details', makeStubEl('dl')],
      ['returnLink', Object.assign(makeStubEl('a'), { hidden: true })],
    ]);

  const els1 = mkEls();
  const doc1 = { readyState: 'complete', getElementById: (id: string) => els1.get(id) ?? null } as unknown as Document;
  await mountAuthCeremonyPage(doc1, '', async () => new Response('{}', { status: 404 }), 'localhost');
  const msg1 = String(els1.get('status')!['textContent']);
  assert.ok(msg1.includes('(?cid=...). Return'), `expected single period after (?cid=...): ${msg1}`);
  assert.ok(!msg1.includes(')..'), `unexpected double period: ${msg1}`);
  assert.equal(els1.get('subtitle')!['hidden'], true);
  assert.equal(els1.get('actionBtn')!['hidden'], true);
  assert.equal(els1.get('returnLink')!['hidden'], false);

  // Redundant prefix deduplicated
  const els2 = mkEls();
  const doc2 = { readyState: 'complete', getElementById: (id: string) => els2.get(id) ?? null } as unknown as Document;
  await mountAuthCeremonyPage(
    doc2,
    '?cid=bad',
    async () =>
      new Response(JSON.stringify({ error: 'not found: challenge not found or expired.' }), {
        status: 404,
        headers: { 'Content-Type': 'application/json' },
      }),
    'localhost'
  );
  const msg2 = String(els2.get('status')!['textContent']);
  assert.ok(!/not found:\s*challenge not found/i.test(msg2), `expected deduped error: ${msg2}`);
  assert.match(msg2, /challenge not found or expired\./);
});

test('F-010/F-012/F-013/F-014/F-018: Studio shell chrome, locked state, Select Area gating, and humanized copy', () => {
  const stubDoc = {
    documentElement: makeStubEl('html'),
    createElement: (tag: string) => makeStubEl(tag),
  } as unknown as Document;

  // SafetyChromeBar hides '.' placeholder and uses basename + full title tooltip
  const bar = new SafetyChromeBar(stubDoc, { onStopAndReview: () => {}, onPanicDiscard: () => {} });
  bar.update({
    mode: 'idle',
    executionMode: 'read_only',
    targetLabel: 'Wingwalk',
    workspaceLabel: '.',
    micLive: false,
    watchLive: false,
    simulated: true,
    elapsedMs: 0,
  });
  const targetSlot = (bar.root as unknown as { _children: Record<string, unknown>[] })._children[1]!;
  assert.equal(targetSlot['textContent'], 'Wingwalk');
  bar.update({
    mode: 'idle',
    executionMode: 'worktree',
    targetLabel: 'Wingwalk',
    workspaceLabel: '/tmp/deep/runtime/workspace-a',
    micLive: false,
    watchLive: false,
    simulated: false,
    elapsedMs: 0,
  });
  assert.equal(targetSlot['textContent'], 'Wingwalk (workspace-a)');
  assert.equal(targetSlot['title'], 'Wingwalk — /tmp/deep/runtime/workspace-a');
  bar.update({
    mode: 'idle',
    executionMode: 'worktree',
    targetLabel: 'workspace-a',
    workspaceLabel: '/tmp/deep/runtime/workspace-a',
    micLive: false,
    watchLive: false,
    simulated: false,
    elapsedMs: 0,
  });
  assert.equal(targetSlot['textContent'], 'workspace-a');
  assert.equal(targetSlot['title'], 'workspace-a — /tmp/deep/runtime/workspace-a');

  // RiskTieredApprovalCockpit humanizes phase & uses basename + tooltip on Impacted Files
  const cockpit = new RiskTieredApprovalCockpit(stubDoc, { onApprove: () => {}, onReject: () => {} });
  cockpit.render(
    {
      protocolVersion: 2,
      sessionId: 's1',
      canonicalId: 's1',
      requiredGate: 'live_promote',
      riskTier: 't1_local_source',
      authTier: 'hardware_key_strict',
      patchSha256: 'abc123',
      headline: 'Fix label',
      summary: 'Fix label',
      workspacePath: '/tmp/deep/runtime/workspace-a',
      files: [{ path: 'src/a.ts', addedLines: 1, removedLines: 1, isNewFile: false, isDeleted: false, isTestFile: false, touchesSensitiveSurface: false }],
      riskFlags: [],
      murderboardBlocked: false,
      diffText: '+a\n-b',
      diffTruncated: false,
      isolatedWorktree: true,
    },
    {
      phase: 'AWAITING_DIFF_APPROVAL',
      statusLine: 'Fix label',
      modelsUsed: [],
      startedAtMs: 0,
      filesModified: ['src/a.ts'],
      relaunchScheduled: false,
      patchDiff: '+a\n-b',
      patchSha256: 'abc123',
      verified: true,
      securityWarnings: [],
      canRevert: false,
      reverted: false,
    },
    false
  );
  const cockpitTxt = collectText(cockpit.root);
  assert.ok(cockpitTxt.includes('Awaiting Diff Approval: Fix label'));
  assert.ok(!cockpitTxt.includes('AWAITING_DIFF_APPROVAL'));
  assert.ok(cockpitTxt.includes('Impacted Files (1) · workspace-a'));
  assert.ok(!cockpitTxt.includes('Impacted Files (1) · /tmp/deep'));

  // WingwalkStudioShell: locked mode, hint inside single banner, Select Area disabled while disconnected, Live/Off metrics, no '.' prefill
  const shell = new WingwalkStudioShell(stubDoc, {
    onStopAndReview: () => {},
    onPanicDiscard: () => {},
    onApproveDiff: () => {},
    onRejectDiff: () => {},
  });
  shell.setAuthRequired(true, 'Enroll a security key first.');
  assert.equal((shell.root.dataset as Record<string, string>)['wwLocked'], '1');
  const authBanners = collectByClass(shell.root, 'ww-auth-banner');
  assert.equal(authBanners.length, 1);
  assert.ok(collectText(authBanners[0]).includes('Enroll a security key first.'));
  shell.setAuthRequired(false);
  assert.equal((shell.root.dataset as Record<string, string>)['wwLocked'], undefined);

  const selectBtn = ((shell.root as unknown as { _children: unknown[] })._children
    .flatMap((n) => collectByClass(n, 'ww-btn'))
    .find((b) => (b['dataset'] as Record<string, string>)?.['testid'] === 'select-area-btn'))!;
  assert.equal(selectBtn['disabled'], true);
  shell.updateSurfaceState({
    connected: true,
    kind: 'browser',
    label: 'http://localhost:3000',
    width: 1280,
    height: 720,
    seq: 1,
    fps: 10,
    dropped: 0,
  });
  assert.equal(selectBtn['disabled'], false);
  shell.updateSurfaceState({
    connected: false,
    kind: 'browser',
    label: '',
    width: 0,
    height: 0,
    seq: 0,
    fps: 0,
    dropped: 0,
  });
  assert.equal(selectBtn['disabled'], true);

  shell.updateTargetStatus({
    profileName: 'Wingwalk',
    workspacePath: '.',
    branch: 'main',
    dirtyFiles: 0,
    modeLabel: 'SIM · WORKTREE',
    mutationsEnabled: false,
    connectionLabel: 'Auth Required',
    protocolVersion: 2,
    watchLive: false,
    micLive: false,
    sseConnected: false,
  });
  shell.updateTargetStatus({
    profileName: 'Wingwalk',
    workspacePath: '/tmp/real-workspace',
    branch: 'main',
    dirtyFiles: 0,
    modeLabel: 'SIM · WORKTREE',
    mutationsEnabled: false,
    connectionLabel: 'Live · SSE v2',
    protocolVersion: 2,
    watchLive: false,
    micLive: false,
    sseConnected: true,
  });
  const inputs = collectByClass(shell.root, 'ww-input');
  const wsInput = inputs.find((i) => i['value'] === '/tmp/real-workspace');
  assert.ok(wsInput, 'real workspace path should replace initial "." placeholder');

  shell.updateMetrics({
    uptimeSecs: 10,
    activeSessions: 1,
    sseClients: 1,
    apiRequestsTotal: 5,
    errorsTotal: 0,
    activeProfile: 'Wingwalk',
    watchLive: false,
    micLive: true,
    frameTelemetry: '0 frames',
  });
  const shellTxt = collectText(shell.root);
  assert.ok(!shellTxt.includes('(/api/metrics)'));
  assert.ok(shellTxt.includes('Off'));
  assert.ok(shellTxt.includes('Live'));

  const css = fs.readFileSync(path.join(webRoot, 'apps/studio-ui/studio-ui.css'), 'utf8');
  assert.ok(css.includes('grid-template-columns: repeat(3, minmax(0, 1fr))'));
  assert.ok(css.includes('.ww-btn.danger:disabled'));
  assert.ok(css.includes('::file-selector-button'));
  assert.ok(css.includes('tabular-nums'));
  assert.ok(css.includes('data-ww-locked'));
});
