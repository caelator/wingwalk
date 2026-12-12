import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DurableSwSessionStore,
  LoopbackHttpTransport,
  WingwalkBridgeClient,
  type StorageAreaLike,
} from '@wingwalk/bridge-client';
import {
  ADMIN_ONLY_VERBS,
  assertAuthorizedSender,
  dispatchExtensionMessage,
  extractAuthoritativeOrigin,
} from '../apps/extension/src/background-core.ts';
import {
  WIDGET_IFRAME_SANDBOX,
  buildHostToFrameTelemetry,
  parseFrameMessage,
} from '../apps/widget/src/index.ts';
import { enrollmentOptions, formatWysiwysSummaryFields, generatePkcePair } from '../apps/auth-page/src/index.ts';
import {
  STUDIO_GUARDRAIL_LABELS,
  STUDIO_WORKSPACES,
  WingwalkStudioShell,
  buildSurfaceConnectRequest,
  formatWorkspacePathDisplay,
  nextWorkspaceTabForKey,
  normalizeApprovalViewModel,
  normalizeExplainDiagnosis,
  normalizeMetrics,
  normalizeSessionRecord,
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

test('MV3 manifest enforces minimal permissions (no <all_urls>, no hardcoded 41900, nativeMessaging)', () => {
  const raw = fs.readFileSync(path.join(webRoot, 'apps/extension/manifest.json'), 'utf8');
  assert.ok(!raw.includes('<all_urls>'), 'manifest must NOT contain <all_urls>');
  assert.ok(!raw.includes('41900'), 'manifest must NOT contain hardcoded port 41900');

  const manifest = JSON.parse(raw) as {
    manifest_version: number;
    icons: Record<string, string>;
    action: { default_popup: string; default_icon: Record<string, string> };
    permissions: string[];
    host_permissions: string[];
    optional_host_permissions: string[];
    background: { service_worker: string; type: string };
    content_security_policy: { extension_pages: string };
  };
  assert.equal(manifest.manifest_version, 3);
  assert.ok(manifest.permissions.includes('activeTab'));
  assert.ok(manifest.permissions.includes('nativeMessaging'));
  assert.ok(manifest.permissions.includes('alarms'));
  assert.deepEqual(manifest.host_permissions, ['http://localhost/*', 'http://127.0.0.1/*']);
  assert.deepEqual(manifest.optional_host_permissions, ['http://*/*', 'https://*/*']);
  assert.equal(manifest.background.type, 'module');
  assert.ok(manifest.content_security_policy.extension_pages.includes("script-src 'self'"));
  assert.ok(manifest.content_security_policy.extension_pages.includes("object-src 'none'"));

  // Verify icon paths in manifest, source assets, and (when built) unpacked dist/extension/ bundle
  const repoRoot = path.resolve(webRoot, '..');
  assert.equal(
    fs.existsSync(path.join(repoRoot, 'extension')),
    false,
    'legacy extension/ monolith directory must be retired'
  );
  const distExtDir = path.join(webRoot, 'dist/extension');
  const hasDistBuild = fs.existsSync(distExtDir);
  for (const size of ['16', '32', '48', '128']) {
    const relIcon = manifest.icons[size];
    assert.equal(relIcon, `icons/icon-${size}.png`);
    assert.equal(manifest.action.default_icon[size], relIcon);
    const srcIcon = path.join(webRoot, 'apps/extension', relIcon);
    assert.equal(fs.existsSync(srcIcon), true, `missing source icon ${srcIcon}`);
    // Verify PNG signature (89 50 4E 47)
    const srcHdr = fs.readFileSync(srcIcon).subarray(0, 4);
    assert.deepEqual(Array.from(srcHdr), [0x89, 0x50, 0x4e, 0x47]);
    if (hasDistBuild) {
      const distIcon = path.join(distExtDir, relIcon);
      assert.equal(fs.existsSync(distIcon), true, `missing built dist icon ${distIcon}`);
      const distHdr = fs.readFileSync(distIcon).subarray(0, 4);
      assert.deepEqual(Array.from(distHdr), [0x89, 0x50, 0x4e, 0x47]);
    }
  }
  if (hasDistBuild) {
    for (const requiredDistFile of [
      'manifest.json',
      'background.js',
      'content.js',
      'offscreen.js',
      'pcm-worklet.js',
      'popup.js',
      'replay.js',
      'popup.html',
      'popup.css',
      'offscreen.html',
      'replay.html',
      'tokens.css',
    ]) {
      assert.equal(
        fs.existsSync(path.join(distExtDir, requiredDistFile)),
        true,
        `missing load-unpacked file dist/extension/${requiredDistFile}`
      );
    }
  }
});

test('MV3 background enforces sender.tab == null admin-verb guard and authoritative sender.tab.url origin', async () => {
  const extId = 'abcdefghijklmnopqrstuvwxyzabcdef';
  const store = new DurableSwSessionStore(makeMemStore());

  // Content scripts (sender.tab != null) are forbidden from invoking admin verbs
  for (const verb of ADMIN_ONLY_VERBS) {
    assert.throws(
      () =>
        assertAuthorizedSender(
          verb,
          { id: extId, tab: { id: 7, url: 'https://app.example.com/page' } },
          extId
        ),
      /forbidden from content scripts/
    );
  }
  // Popup (sender.tab == null) is permitted
  assert.doesNotThrow(() => assertAuthorizedSender('UNLOCK', { id: extId }, extId));
  // Foreign extension rejected
  assert.throws(
    () => assertAuthorizedSender('GET_STATUS', { id: 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz' }, extId),
    /unauthorized extension/
  );

  // Authoritative origin uses sender.tab.url, NEVER spoofed msg.pageOrigin
  assert.equal(
    extractAuthoritativeOrigin(
      { tab: { id: 1, url: 'https://real.example.com/checkout' } },
      'https://spoofed.attacker.example'
    ),
    'https://real.example.com'
  );

  // Dispatch rejects SET_BRIDGE_URL from content script and accepts from popup
  let savedUrl = '';
  const ctx = {
    extensionId: extId,
    store,
    getBridgeUrl: async () => savedUrl,
    setBridgeUrl: async (u: string) => {
      savedUrl = u;
    },
    callBridge: async () => ({ status: 200, ok: true, data: {} }),
    runUnlock: async () => ({ token: 't', keyLabel: 'YK' }),
    closeOffscreenIfIdle: async () => {},
  };

  await assert.rejects(
    () =>
      dispatchExtensionMessage(
        { type: 'SET_BRIDGE_URL', bridgeUrl: 'http://localhost:52000' },
        { id: extId, tab: { id: 1, url: 'https://evil.example' } },
        ctx
      ),
    /forbidden from content scripts/
  );
  const res = await dispatchExtensionMessage(
    { type: 'SET_BRIDGE_URL', bridgeUrl: 'http://localhost:52000/' },
    { id: extId },
    ctx
  );
  assert.deepEqual(res, { bridgeUrl: 'http://localhost:52000' });
  assert.equal(savedUrl, 'http://localhost:52000');
});

test('sandboxed cross-origin widget enforces exact origin postMessage isolation and zero token/api exposure', () => {
  const widgetSrc = fs.readFileSync(path.join(webRoot, 'apps/widget/src/index.ts'), 'utf8');
  assert.ok(!widgetSrc.includes('sessionToken'), 'host widget shim must never hold sessionToken');
  assert.ok(!widgetSrc.includes('async api('), 'host widget shim must never expose .api()');
  assert.ok(WIDGET_IFRAME_SANDBOX.includes('allow-scripts'));

  // Reject wrong origin
  assert.equal(
    parseFrameMessage('http://localhost:53000', {
      origin: 'https://evil.example',
      data: { channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME', width: 400, height: 500 },
    }),
    null
  );
  // Accept exact bridge origin and clamp dimensions
  assert.deepEqual(
    parseFrameMessage('http://localhost:53000', {
      origin: 'http://localhost:53000',
      data: { channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME', width: 9999, height: 10 },
    }),
    { channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME', width: 640, height: 56 }
  );
  assert.equal(buildHostToFrameTelemetry({ type: 'invalid', tMs: 0 }), null);
});

test('auth-page PKCE pair generation and WYSIWYS HTML + studio-ui strict CSP & 3-workspace IA', async () => {
  const pkce = await generatePkcePair();
  assert.ok(pkce.resultVerifier.length >= 43);
  assert.ok(pkce.resultChallenge.length >= 43);
  assert.notEqual(pkce.resultVerifier, pkce.resultChallenge);

  const fields = formatWysiwysSummaryFields({
    challengeId: 'c1',
    intent: 'gate2:deploy',
    site: 'prod',
    canonicalId: 'web:9',
    workspacePath: '/repo/prod',
    artifactDigest: 'sha_9',
    riskTier: 't3_critical_blast_radius',
    files: [
      {
        path: 'Cargo.toml',
        addedLines: 2,
        removedLines: 1,
        isNewFile: false,
        isDeleted: false,
        isTestFile: false,
        touchesSensitiveSurface: true,
      },
    ],
    riskFlags: [{ kind: 'deploy_execution', severity: 'critical', summary: 'Live deploy' }],
    commandsToRun: ['cargo test', 'fly deploy'],
    challenge: 'AAAA',
    userVerification: 'required',
  });
  assert.equal(fields.workspace, '/repo/prod');
  assert.ok(fields.files.includes('Cargo.toml (+2/-1)'));
  assert.ok(fields.commands.includes('fly deploy'));
  assert.ok(fields.warnings.includes('[CRITICAL] Live deploy'));

  const authHtml = fs.readFileSync(path.join(webRoot, 'apps/auth-page/index.html'), 'utf8');
  assert.ok(authHtml.includes("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'"));
  assert.ok(authHtml.includes('href="/auth/favicon.svg"'));
  assert.ok(authHtml.includes('href="/auth/tokens.css"'));
  assert.ok(authHtml.includes('href="/auth/auth.css"'));
  assert.ok(authHtml.includes('src="/auth/auth.js"'));
  assert.ok(authHtml.includes('id="d-warnings"'));
  assert.ok(authHtml.includes('id="d-files"'));
  assert.ok(authHtml.includes('id="d-commands"'));
  assert.ok(authHtml.includes('id="d-workspace"'));
  assert.ok(!authHtml.includes('41900'));

  const studioHtml = fs.readFileSync(path.join(webRoot, 'apps/studio-ui/index.html'), 'utf8');
  assert.ok(studioHtml.includes("default-src 'self'"));
  assert.ok(studioHtml.includes("script-src 'self'"));
  assert.ok(studioHtml.includes("style-src 'self'"));
  assert.ok(studioHtml.includes("connect-src 'self' http://127.0.0.1:* http://localhost:*;"));
  assert.ok(!studioHtml.includes('ipc:'), 'dead Tauri ipc: CSP scheme must be removed');
  assert.ok(studioHtml.includes("object-src 'none'"));
  assert.ok(!studioHtml.includes('frame-ancestors'), 'frame-ancestors must be HTTP header only to avoid meta CSP console errors');
  assert.ok(!studioHtml.includes('<style'), 'studio-ui HTML must not contain inline <style> tags');
  assert.ok(studioHtml.includes('id="wingwalk-studio-root"'));
  assert.ok(studioHtml.includes('href="/favicon.svg"'));
  assert.ok(studioHtml.includes('href="tokens.css"'));
  assert.ok(studioHtml.includes('href="studio-ui.css"'));
  assert.ok(!studioHtml.includes('41900'));

  const studioCss = fs.readFileSync(path.join(webRoot, 'apps/studio-ui/studio-ui.css'), 'utf8');
  assert.ok(studioCss.includes('@media (max-width: 640px)'), 'studio-ui.css must define mobile responsive rules');
  assert.ok(studioCss.includes('44px'), 'mobile touch targets must be >= 44px');
  assert.ok(studioCss.includes('.ww-scrubber'), 'scrubber must be included in mobile styles');
  assert.ok(studioCss.includes('overflow-x: hidden'), 'must prevent horizontal overflow');
  assert.ok(studioCss.includes('word-break: keep-all'), 'guardrail labels must not break mid-word');
  assert.ok(studioCss.includes('.ww-btn:disabled'), 'disabled buttons must have muted styling');

  const distStudioDir = path.join(webRoot, 'dist/studio-ui');
  if (fs.existsSync(distStudioDir)) {
    for (const f of ['index.html', 'studio-ui.js', 'studio-ui.css', 'tokens.css', 'favicon.svg']) {
      assert.equal(fs.existsSync(path.join(distStudioDir, f)), true, `missing dist/studio-ui/${f}`);
    }
    assert.equal(fs.existsSync(path.join(webRoot, 'dist/auth-page/favicon.svg')), true);
  }

  assert.deepEqual(
    STUDIO_WORKSPACES.map((w) => w.id),
    ['cockpit', 'threads_diff', 'project_guardrails']
  );
  assert.equal(nextWorkspaceTabForKey('cockpit', 'ArrowRight'), 'threads_diff');
  assert.equal(nextWorkspaceTabForKey('cockpit', 'ArrowLeft'), 'project_guardrails');
  assert.equal(nextWorkspaceTabForKey('threads_diff', 'Home'), 'cockpit');
  assert.equal(nextWorkspaceTabForKey('cockpit', 'End'), 'project_guardrails');
});

test('studio-ui normalizers validate loopback studio-config.json and decode snake_case + camelCase bridge payloads', () => {
  const cfg = normalizeStudioConfig({
    bridgeUrl: 'http://127.0.0.1:54321/',
    authUrl: 'http://127.0.0.1:54322/auth',
    mode: 'sim',
    workspace: '/tmp/sample-repo',
    protocolVersion: 2,
  });
  assert.equal(cfg.bridgeUrl, 'http://127.0.0.1:54321');
  assert.equal(cfg.mode, 'sim');
  assert.equal(cfg.protocolVersion, 2);
  assert.throws(
    () => normalizeStudioConfig({ bridgeUrl: 'https://evil.example:443' }),
    /localhost|127\.0\.0\.1/i
  );

  const diag = normalizeExplainDiagnosis({
    diagnosis: {
      headline: 'Unit mismatch',
      what_happened: 'Feet multiplied twice',
      seat_notes: [{ office: 'Physicist', seat_id: 's1', summary: 'Found factor 3.28', elapsed_ms: 12 }],
      murderboard_blocked: true,
      murderboard_objections: [
        {
          office: 'Jurist',
          seat_id: 's2',
          severity: 'blocker',
          verdict: 'kill',
          summary: 'Missing unit test',
          counterexample: 'altitude=-500',
        },
      ],
      questions_for_user: ['Keep SI internally?'],
    },
  });
  assert.ok(diag);
  assert.equal(diag.headline, 'Unit mismatch');
  assert.equal(diag.seatNotes.length, 1);
  assert.equal(diag.murderboardBlocked, true);
  assert.equal(diag.murderboardObjections[0]?.counterexample, 'altitude=-500');
  assert.equal(diag.questionForUser, 'Keep SI internally?');

  const vm = normalizeApprovalViewModel({
    protocol_version: 2,
    session_id: 'studio:1',
    canonical_id: 'studio:1',
    required_gate: 'live_promote',
    risk_tier: 't2_high_impact',
    auth_tier: 'hardware_key_strict',
    patch_sha256: 'abc123',
    headline: 'Fix unit conversion',
    workspace_path: '/tmp/sample-repo',
    files: [{ path: 'src/alt.rs', added_lines: 1, removed_lines: 1, touches_sensitive_surface: false }],
    risk_flags: [{ kind: 'test_modification', severity: 'warn', summary: 'Modifies test' }],
    diff_text: '--- a/src/alt.rs\n+++ b/src/alt.rs\n@@ -1 +1 @@\n-bad\n+good',
  });
  assert.ok(vm);
  assert.equal(vm.riskTier, 't2_high_impact');
  assert.equal(vm.files[0]?.addedLines, 1);

  const rec = normalizeSessionRecord({
    session_id: 'studio:1',
    explain: { Diagnosed: { headline: 'Fix unit conversion', summary: 'Double scaling' } },
    repair: { AwaitingApproval: { approval_vm: vm, staged: { patch_sha256: 'abc123' } } },
  });
  assert.ok(rec);
  assert.equal(rec.canonicalId, 'studio:1');
  assert.equal(rec.repair?.phase, 'AWAITING_DIFF_APPROVAL');
  assert.equal(rec.listItem.riskTier, 't2_high_impact');

  const snapshot = (state: string, fields: Record<string, unknown> = {}) =>
    normalizeSessionRecord({
      session_id: 'studio:1',
      explain: { state: 'diagnosed', headline: 'Unit mismatch', summary: 'Double scaling' },
      repair: { state, generation: 7, ...fields },
    });
  const pending = snapshot('awaiting_approval', { approval_vm: vm, staged: { patch_sha256: 'abc123' } });
  assert.equal(pending?.approval?.generation, 7);
  assert.equal(pending?.approval?.patchSha256, 'abc123');
  assert.equal(snapshot('staging')?.repair?.phase, 'PATCHING_SOURCE');
  assert.equal(snapshot('promoting')?.repair?.phase, 'TESTING_AND_BUILDING');
  const applied = snapshot('applied', { backup_id: 'bk_1', patch_sha256: 'abc123', files_modified: ['src/alt.rs'], verified: true, can_revert: true });
  assert.equal(applied?.repair?.canRevert, true);
  assert.equal(applied?.repair?.verified, true);
  assert.deepEqual(applied?.repair?.filesModified, ['src/alt.rs']);
  assert.equal(snapshot('applied', { can_revert: false })?.repair?.canRevert, false);
  assert.equal(snapshot('reverted')?.repair?.reverted, true);
  assert.equal(snapshot('failed', { error: 'failed check' })?.repair?.statusLine, 'failed check');
  assert.match(snapshot('rejected', { reason: 'declined' })?.repair?.statusLine ?? '', /declined/);

  const metrics = normalizeMetrics({
    uptime_secs: 42,
    active_sessions: 2,
    sse_clients: 1,
    api_requests_total: 17,
    errors_total: 0,
    active_profile: 'demo',
    watch_live: true,
    mic_live: false,
    frame_telemetry: { frames_published: 120, dropped_frames: 0 },
  });
  assert.equal(metrics.uptimeSecs, 42);
  assert.equal(metrics.apiRequestsTotal, 17);
  assert.equal(metrics.frameTelemetry, '120 frames (0 dropped)');
});

test('studio-ui F-009 guardrail labels + path truncation and F-010 Stage Repair disabled state', () => {
  // F-009: clean human-readable guardrail labels (zero raw uppercase snake_case)
  const labels = Object.values(STUDIO_GUARDRAIL_LABELS);
  assert.ok(labels.includes('Auto-Test Worktree'));
  assert.ok(labels.includes('Isolated Worktree'));
  assert.ok(labels.includes('Diff Approval'));
  assert.ok(labels.includes('Signed HEAD'));
  assert.ok(labels.includes('Allowed Exts'));
  assert.ok(labels.includes('Mutations'));
  for (const lbl of labels) {
    assert.ok(!lbl.includes('_'), `guardrail label must not contain raw snake_case: ${lbl}`);
  }
  assert.equal(
    formatWorkspacePathDisplay('/tmp/deep/nested/workspaces/sample-app'),
    '…/workspaces/sample-app'
  );
  assert.equal(formatWorkspacePathDisplay('/tmp/short'), '/tmp/short');

  // F-010: Stage Repair is disabled with helper text when no session is selected, enabled once selected
  const makeStubEl = (tag: string): Record<string, unknown> => {
    const attrs = new Map<string, string>();
    const children: unknown[] = [];
    const el: Record<string, unknown> = {
      tagName: tag.toUpperCase(),
      className: '',
      textContent: '',
      value: '',
      title: '',
      disabled: false,
      hidden: false,
      tabIndex: 0,
      dataset: {} as Record<string, string>,
      style: {} as Record<string, string>,
      classList: {
        add() {},
        remove() {},
        toggle() {},
      },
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
      setAttribute(k: string, v: string) {
        attrs.set(k, v);
      },
      getAttribute(k: string) {
        return attrs.get(k) ?? null;
      },
      addEventListener() {},
      removeEventListener() {},
      focus() {},
      getBoundingClientRect: () => ({ left: 0, top: 0 }),
      get childElementCount() {
        return children.length;
      },
      _children: children,
    };
    return el;
  };
  const stubDoc = {
    documentElement: makeStubEl('html'),
    createElement: (tag: string) => makeStubEl(tag),
  } as unknown as Document;

  const shell = new WingwalkStudioShell(stubDoc, {
    onStopAndReview: () => {},
    onPanicDiscard: () => {},
    onApproveDiff: () => {},
    onRejectDiff: () => {},
  });
  assert.equal(shell.isStageRepairDisabled, true);
  assert.equal(shell.stageRepairHelperText, 'Select or run an Explain session first');

  shell.renderSessions(
    [
      {
        canonicalId: 'studio:1',
        headline: 'Test issue',
        phase: 'IDLE',
        canRevert: false,
        murderboardBlocked: false,
      },
    ],
    'studio:1',
    {}
  );
  assert.equal(shell.isStageRepairDisabled, false);
  assert.equal(shell.stageRepairHelperText, '');

  // Surface bar state, blob URL revocation, attached crop badge, and detected CLIs
  assert.equal(shell.isSurfaceDisconnectDisabled, true);
  assert.equal(shell.surfaceTelemetryText, 'Disconnected');
  assert.equal(shell.capturedCropSummary, '');
  assert.ok(shell.detectedClisSummary.includes('None detected'));

  shell.updateSurfaceState({
    connected: true,
    kind: 'browser',
    label: 'http://127.0.0.1:18765',
    width: 1280,
    height: 720,
    seq: 7,
    fps: 12.5,
    dropped: 0,
  });
  assert.equal(shell.isSurfaceDisconnectDisabled, false);
  assert.equal(shell.surfaceTelemetryText, '1280x720 · seq #7 · 12.5 fps · 0 drop');

  shell.setCapturedRegionAttachment({
    mediaId: 'med_crop_1',
    width: 320,
    height: 180,
    sha256: '0123456789abcdef',
    region: { x: 10, y: 20, w: 320, h: 180 },
  });
  assert.ok(shell.capturedCropSummary.includes('med_crop_1'));
  assert.ok(shell.capturedCropSummary.includes('320x180'));
  assert.ok(shell.capturedCropSummary.includes('0123456789'));

  shell.updateDetectedClis(['claude', 'codex', 'gemini', 'agy']);
  assert.ok(shell.detectedClisSummary.includes('claude'));
  assert.ok(shell.detectedClisSummary.includes('agy'));
});

test('BridgeClient surface connect/disconnect/frame/capture-region/voice-transcribe and SSH target parser', async () => {
  assert.deepEqual(buildSurfaceConnectRequest({ kind: 'screen', target: '' }), {
    kind: 'screen', nativeCapture: true,
  });
  const video = 'http://localhost:18765/display.mp4';
  assert.deepEqual(buildSurfaceConnectRequest({ kind: 'device', target: '  ' + video + '  ' }), {
    kind: 'device', nativeCapture: true, url: video,
  });
  assert.throws(() => buildSurfaceConnectRequest({ kind: 'device', target: '  ' }), /stream URL/);
  assert.throws(() => buildSurfaceConnectRequest({ kind: 'ssh_pty', target: 'ops@host:65536' }), /SSH target/);
  assert.deepEqual(buildSurfaceConnectRequest({ kind: 'browser', target: 'http://127.0.0.1:18765' }), {
    kind: 'browser',
    url: 'http://127.0.0.1:18765',
    label: 'http://127.0.0.1:18765',
  });
  assert.deepEqual(buildSurfaceConnectRequest({ kind: 'ssh_pty', target: 'ops@devbox.local:2222' }), {
    kind: 'ssh_pty',
    nativeCapture: true,
    host: 'devbox.local',
    user: 'ops',
    port: 2222,
    label: 'ops@devbox.local:2222',
  });

  let frameCalls = 0;
  const seenPaths: string[] = [];
  const transport = new LoopbackHttpTransport('http://127.0.0.1:59001', async (url, init) => {
    const pathname = new URL(String(url)).pathname;
    seenPaths.push(`${init?.method ?? 'GET'} ${pathname}`);
    if (pathname === '/api/surface/connect') {
      return new Response(JSON.stringify({ connected: true, kind: 'screen', label: 'Primary' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (pathname === '/api/surface/frame') {
      frameCalls += 1;
      if (frameCalls === 1) {
        return new Response(null, { status: 204 });
      }
      return new Response(new Uint8Array([0x89, 0x50, 0x4e, 0x47]), {
        status: 200,
        headers: {
          'Content-Type': 'image/png',
          'X-Wingwalk-Frame-Seq': '42',
          'X-Wingwalk-Frame-Width': '1440',
          'X-Wingwalk-Frame-Height': '900',
        },
      });
    }
    if (pathname === '/api/surface/capture-region') {
      return new Response(
        JSON.stringify({
          mediaId: 'med_42',
          hasLiveFrame: true,
          region: { x: 12, y: 34, w: 300, h: 200 },
          width: 300,
          height: 200,
          sha256: 'deadbeefcafebabe',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }
    if (pathname === '/api/voice/transcribe') {
      return new Response(JSON.stringify({ transcript: 'fix altitude units', ok: true }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (pathname === '/api/surface/disconnect') {
      return new Response(JSON.stringify({ connected: false }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response('{}', { status: 404 });
  });

  const client = new WingwalkBridgeClient(transport, {
    getSessionToken: async () => 'tok_test',
    setSessionToken: async () => {},
    openWebAuthnWindow: async () => ({}),
    requestOobApprovalCode: async () => null,
  });

  const conn = await client.connectSurface({ kind: 'screen', label: 'Primary' });
  assert.equal(conn['connected'], true);

  const emptyFrame = await client.fetchSurfaceFrame();
  assert.equal(emptyFrame.status, 204);

  const liveFrame = await client.fetchSurfaceFrame();
  assert.equal(liveFrame.status, 200);
  if (liveFrame.status === 200) {
    assert.equal(liveFrame.seq, 42);
    assert.equal(liveFrame.width, 1440);
    assert.equal(liveFrame.height, 900);
    assert.equal(liveFrame.blob.size, 4);
  }

  const crop = await client.captureRegion({ x: 12, y: 34, w: 300, h: 200 });
  assert.equal(crop.mediaId, 'med_42');
  assert.equal(crop.sha256, 'deadbeefcafebabe');

  const stt = await client.transcribeVoice('med_audio_1');
  assert.equal(stt['transcript'], 'fix altitude units');

  const disc = await client.disconnectSurface();
  assert.equal(disc['connected'], false);

  assert.deepEqual(seenPaths, [
    'POST /api/surface/connect',
    'GET /api/surface/frame',
    'GET /api/surface/frame',
    'POST /api/surface/capture-region',
    'POST /api/voice/transcribe',
    'POST /api/surface/disconnect',
  ]);
});

test('registration enforces the localhost hardware or platform policy from the challenge', () => {
  const data = {
    rpId: 'localhost', requestId: 'key-1', userIdB64url: 'YQ',
    challengeB64url: 'Yg', excludeCredentialIds: ['Yw'],
    userVerification: 'required', authenticatorAttachment: 'cross-platform', attestation: 'direct',
  };
  const opts = enrollmentOptions(data);
  assert.equal(opts.authenticatorSelection?.authenticatorAttachment, 'cross-platform');
  assert.equal(opts.authenticatorSelection?.userVerification, 'required');
  assert.equal(opts.attestation, 'direct');
  assert.deepEqual(new Uint8Array(opts.excludeCredentials![0]!.id as ArrayBuffer), new Uint8Array([99]));
  const platform = enrollmentOptions({
    ...data, authenticatorAttachment: 'platform', attestation: 'none', userVerification: 'preferred',
  });
  assert.equal(platform.authenticatorSelection?.authenticatorAttachment, 'platform');
  assert.equal(platform.authenticatorSelection?.userVerification, 'preferred');
  assert.equal(platform.attestation, 'none');
  assert.throws(() => enrollmentOptions({ ...data, attestation: 'none' }));
  assert.throws(() => enrollmentOptions({ ...data, authenticatorAttachment: 'platform' }));
  assert.throws(() => enrollmentOptions({ ...data, userVerification: 'skip' }));
  assert.throws(() => enrollmentOptions({ ...data, rpId: 'example.com' }));
  assert.throws(() => enrollmentOptions({ ...data, requestId: '' }));
});

test('Watch WAV preserves PCM samples in a bounded 16 kHz mono stream', async () => {
  const { encodeWatchWav } = await import('../apps/studio-ui/src/watch-microphone.ts');
  const pcm = new Uint8Array([255, 127, 1, 128]);
  const wave = encodeWatchWav(pcm);
  const view = new DataView(wave);
  assert.equal(view.getUint32(24, true), 16000);
  assert.equal(view.getUint16(22, true), 1);
  assert.equal(view.getUint32(40, true), pcm.length);
  assert.deepEqual(new Uint8Array(wave, 44), pcm);
  assert.throws(() => encodeWatchWav(new Uint8Array(1)));
  assert.throws(() => encodeWatchWav(new Uint8Array(3_840_002)));
});
