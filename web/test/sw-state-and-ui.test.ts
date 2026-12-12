import test from 'node:test';
import assert from 'node:assert/strict';
import { DurableSwSessionStore, type StorageAreaLike } from '@wingwalk/bridge-client';
import { DESIGN_TOKENS, toCssVariables } from '@wingwalk/design-tokens';
import {
  OVERLAY_BASE_CSS,
  WysiwysAuthCeremonyController,
  isApprovalUnlocked,
  parseUnifiedDiffLines,
  requiredTypedPhraseForTier,
  riskTierLabel,
} from '@wingwalk/overlay-ui';
import type { ApprovalViewModel } from '@wingwalk/protocol';

function makeMemoryStorage(): StorageAreaLike & { accessLevel?: string } {
  const map = new Map<string, unknown>();
  const area: StorageAreaLike & { accessLevel?: string } = {
    async get(keys) {
      const out: Record<string, unknown> = {};
      for (const [k, defVal] of Object.entries(keys)) {
        out[k] = map.has(k) ? structuredClone(map.get(k)) : defVal;
      }
      return out;
    },
    async set(items) {
      for (const [k, v] of Object.entries(items)) {
        map.set(k, structuredClone(v));
      }
    },
    async setAccessLevel(opts) {
      area.accessLevel = opts.accessLevel;
    },
  };
  return area;
}

test('DurableSwSessionStore survives simulated MV3 SW restarts and reaps orphaned recordings', async () => {
  const storage = makeMemoryStorage();
  let now = 1_000_000;
  const swInstance1 = new DurableSwSessionStore(storage, () => now);
  await swInstance1.hardenAccessLevel();
  assert.equal(storage.accessLevel, 'TRUSTED_CONTEXTS');

  await swInstance1.setSessionToken('tok_live');
  await swInstance1.allowOrigin('https://App.Example.com/');
  await swInstance1.putRecording({
    recordingId: 'rec_1',
    tabId: 42,
    threadId: 'thr_1',
    origin: 'https://app.example.com',
    watching: true,
    speaking: true,
    everWatched: true,
    everSpoke: true,
    startEpochMs: now,
    captureMode: 'tabCapture',
    fps: 30,
    micInOffscreen: true,
    pagesVisited: ['https://app.example.com/checkout'],
    lastUrl: 'https://app.example.com/checkout',
    eventCount: 12,
    keyframeCount: 3,
  });
  await swInstance1.putPendingCapture({
    captureId: 'cap_1',
    tabId: 42,
    createdAtMs: now,
    expiresAtMs: now + 60_000,
    byteLength: 48_000,
  });

  // Simulate SW termination & cold start with a brand-new DurableSwSessionStore instance
  const swInstance2 = new DurableSwSessionStore(storage, () => now + 5_000);
  const rec = await swInstance2.getRecording(42);
  assert.equal(rec?.recordingId, 'rec_1');
  assert.equal(await swInstance2.isOriginAllowed('https://app.example.com'), true);
  assert.equal(await swInstance2.isOriginAllowed('https://bank.example.com'), false);

  const cap = await swInstance2.takePendingCapture('cap_1');
  assert.equal(cap?.captureId, 'cap_1');
  assert.equal(await swInstance2.takePendingCapture('cap_1'), null);

  // Tab 42 closed while SW was asleep -> reapOrphanedRecordings catches it
  const orphaned = await swInstance2.reapOrphanedRecordings(new Set([99]));
  assert.equal(orphaned.length, 1);
  assert.equal(orphaned[0]!.recordingId, 'rec_1');
  assert.equal(await swInstance2.getRecording(42), null);

  // Lock clears both token and allowlisted origins
  await swInstance2.setSessionToken('');
  assert.equal(await swInstance2.isOriginAllowed('https://app.example.com'), false);
});

test('WysiwysAuthCeremonyController NEVER auto-fires on init() and enforces T2/T3 arming dwell', async () => {
  let assertionCalls = 0;
  const ctrl = new WysiwysAuthCeremonyController({
    elevatedArmingDwellMs: 30,
    loadChallengeInfo: async (cid) => ({
      protocolVersion: 2,
      challengeId: cid,
      intent: 'gate2:deploy',
      site: 'production-app',
      canonicalId: 'web:42',
      workspacePath: '/repo/app',
      artifactDigest: 'sha256_deadbeef',
      riskTier: 't3_critical_blast_radius',
      files: [
        {
          path: 'src/auth.rs',
          addedLines: 4,
          removedLines: 1,
          isNewFile: false,
          isDeleted: false,
          isTestFile: false,
          touchesSensitiveSurface: true,
        },
      ],
      riskFlags: [{ kind: 'deploy_execution', severity: 'critical', summary: 'Production deploy' }],
      commandsToRun: ['fly deploy'],
      challenge: 'AAAA',
      allowCredentials: [{ type: 'public-key', id: 'cred1', transports: ['usb'] }],
      userVerification: 'required',
    }),
    executeWebAuthnAssertion: async () => {
      assertionCalls += 1;
      return { keyLabel: 'YubiKey 5C' };
    },
  });

  const armingState = await ctrl.init('cid_123');
  assert.equal(armingState.arming, true);
  assert.equal(armingState.readyForUserClick, false);
  assert.equal(armingState.completed, false);
  // Critical WYSIWYS invariant: zero auto-fired WebAuthn calls during init!
  assert.equal(assertionCalls, 0);
  // Premature click while arming is rejected!
  await assert.rejects(() => ctrl.confirmByUserGesture(), /not ready/);

  await new Promise((r) => setTimeout(r, 50));
  assert.equal(ctrl.current?.arming, false);
  assert.equal(ctrl.current?.readyForUserClick, true);
  assert.equal(assertionCalls, 0);

  const doneState = await ctrl.confirmByUserGesture();
  assert.equal(assertionCalls, 1);
  assert.equal(doneState.completed, true);
  assert.match(doneState.statusMessage, /YubiKey 5C/);
  ctrl.dispose();
});

test('design tokens CSS parity with wingwalk-tokens, T2/T3 approval gates, and unified diff parser', () => {
  assert.equal(DESIGN_TOKENS.schema_version, 1);
  const css = toCssVariables();
  assert.ok(css.includes('[data-ww-theme="dark"]'));
  assert.ok(css.includes('[data-ww-theme="light"]'));
  assert.ok(css.includes('[data-ww-theme="high-contrast"]'));
  assert.ok(css.includes('--ww-bg-canvas: #0B0E14;'));
  assert.ok(css.includes('--ww-safety-bar-height: 36px;'));
  assert.ok(css.includes('--ww-focus-ring-width: 2px;'));
  assert.ok(css.includes('--ww-focus-ring-offset: 2px;'));
  assert.ok(css.includes('--ww-allow-pulse: 1;'));
  assert.ok(css.includes('--ww-allow-pulse: 0;'));
  assert.ok(css.includes('@media (prefers-color-scheme: light)'));
  assert.ok(css.includes('@media (prefers-contrast: more)'));
  assert.ok(css.includes('@media (prefers-reduced-motion: reduce)'));
  assert.ok(css.includes('@media (prefers-reduced-transparency: reduce)'));
  assert.ok(OVERLAY_BASE_CSS.includes('min-width: var(--ww-min-hit);'));
  assert.ok(OVERLAY_BASE_CSS.includes('.ww-sensor-mic-live'));

  assert.equal(riskTierLabel('t3_critical_blast_radius'), 'T3 · Critical Blast Radius');

  const t2Vm: ApprovalViewModel = {
    protocolVersion: 2,
    sessionId: 's1',
    canonicalId: 'c1',
    requiredGate: 'worktree_apply',
    riskTier: 't2_high_impact',
    authTier: 'hardware_key_strict',
    patchSha256: 'abc',
    headline: 'Fix',
    summary: 'Summary',
    workspacePath: '/repo',
    files: [],
    riskFlags: [{ kind: 'file_deletion', severity: 'warn', summary: 'Deletes file' }],
    murderboardBlocked: false,
    diffTruncated: false,
    isolatedWorktree: true,
  };
  assert.equal(requiredTypedPhraseForTier(t2Vm), null);
  assert.equal(
    isApprovalUnlocked({ vm: t2Vm, murderboardAck: false, warningAck: false, typedPhrase: '' }),
    false
  );
  assert.equal(
    isApprovalUnlocked({ vm: t2Vm, murderboardAck: false, warningAck: true, typedPhrase: '' }),
    true
  );

  const t3Vm: ApprovalViewModel = {
    ...t2Vm,
    riskTier: 't3_critical_blast_radius',
    murderboardBlocked: true,
  };
  assert.equal(requiredTypedPhraseForTier(t3Vm), null);
  assert.equal(
    isApprovalUnlocked({ vm: t3Vm, murderboardAck: true, warningAck: true, typedPhrase: 'CONFIRM' }),
    false
  );
  assert.equal(
    isApprovalUnlocked({ vm: t3Vm, murderboardAck: true, warningAck: true, typedPhrase: 'OVERRIDE' }),
    false
  );
  const permitted = { ...t3Vm, murderboardBlocked: false };
  assert.equal(requiredTypedPhraseForTier(permitted), 'APPLY c1');
  assert.equal(
    isApprovalUnlocked({ vm: permitted, murderboardAck: false, warningAck: true, typedPhrase: 'APPLY c2' }),
    false
  );
  assert.equal(
    isApprovalUnlocked({ vm: permitted, murderboardAck: false, warningAck: true, typedPhrase: 'APPLY c1' }),
    true
  );

  const lines = parseUnifiedDiffLines('--- a/f.ts\n+++ b/f.ts\n@@ -1,2 +1,2 @@\n-old\n+new\n ctx');
  assert.deepEqual(
    lines.map((l) => l.kind),
    ['ctx', 'ctx', 'hunk', 'del', 'add', 'ctx']
  );
});
