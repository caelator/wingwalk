import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DurableSwSessionStore, type StorageAreaLike } from '@wingwalk/bridge-client';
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
import { formatWysiwysSummaryFields, generatePkcePair } from '../apps/auth-page/src/index.ts';
import { STUDIO_WORKSPACES, nextWorkspaceTabForKey } from '../apps/studio-ui/src/index.ts';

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
  assert.ok(authHtml.includes("default-src 'none'; script-src 'self'; style-src 'self'"));
  assert.ok(authHtml.includes('id="d-warnings"'));
  assert.ok(authHtml.includes('id="d-files"'));
  assert.ok(authHtml.includes('id="d-commands"'));
  assert.ok(authHtml.includes('id="d-workspace"'));
  assert.ok(!authHtml.includes('41900'));

  const studioHtml = fs.readFileSync(path.join(webRoot, 'apps/studio-ui/index.html'), 'utf8');
  assert.ok(studioHtml.includes("default-src 'self'"));
  assert.ok(studioHtml.includes("script-src 'self'"));
  assert.ok(studioHtml.includes("object-src 'none'"));
  assert.ok(studioHtml.includes("frame-ancestors 'none'"));
  assert.deepEqual(
    STUDIO_WORKSPACES.map((w) => w.id),
    ['cockpit', 'threads_diff', 'project_guardrails']
  );
  assert.equal(nextWorkspaceTabForKey('cockpit', 'ArrowRight'), 'threads_diff');
  assert.equal(nextWorkspaceTabForKey('cockpit', 'ArrowLeft'), 'project_guardrails');
  assert.equal(nextWorkspaceTabForKey('threads_diff', 'Home'), 'cockpit');
  assert.equal(nextWorkspaceTabForKey('cockpit', 'End'), 'project_guardrails');
});
