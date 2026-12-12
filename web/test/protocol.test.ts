import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PROTOCOL_HEADER,
  PROTOCOL_VERSION,
  classifyRiskTier,
  isActiveRepairPhase,
  isProtocolCompatible,
  isValidSessionId,
  parseAuthPollResult,
  parseGateRequired,
  validateHealthResponse,
  validateLoopbackOrigin,
  validateWatchEvent,
} from '@wingwalk/protocol';

test('protocol constants and loopback origin validation', () => {
  assert.equal(PROTOCOL_VERSION, 2);
  assert.equal(PROTOCOL_HEADER, 'X-Wingwalk-Protocol');
  assert.equal(isProtocolCompatible(2), true);
  assert.equal(isProtocolCompatible(undefined), false);
  assert.equal(isProtocolCompatible(99), false);

  assert.equal(validateLoopbackOrigin('http://localhost:54321/'), 'http://localhost:54321');
  assert.equal(validateLoopbackOrigin('http://127.0.0.1:8080'), 'http://127.0.0.1:8080');
  assert.throws(() => validateLoopbackOrigin(''));
  assert.throws(() => validateLoopbackOrigin('http://localhost'));
  assert.throws(() => validateLoopbackOrigin('https://localhost:8443'));
  assert.throws(() => validateLoopbackOrigin('http://evil.example:8080'));
  assert.throws(() => validateLoopbackOrigin('http://localhost:8080/api'));
});

test('risk tier classification across T0-T3 (snake_case wire format) and active repair phases', () => {
  assert.equal(classifyRiskTier({ intent: 'session:unlock' }), 't0_read_only');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve' }), 't1_local_source');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', touchesSensitivePath: true }), 't2_high_impact');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', deletesFiles: true }), 't2_high_impact');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', isolatedWorktree: false }), 't2_high_impact');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', worktreeVerifyPassed: false }), 't2_high_impact');
  assert.equal(classifyRiskTier({ intent: 'gate1:revert' }), 't2_high_impact');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', murderboardBlocked: true }), 't3_critical_blast_radius');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', touchesLockOrBuild: true }), 't3_critical_blast_radius');
  assert.equal(classifyRiskTier({ intent: 'gate2:deploy' }), 't3_critical_blast_radius');
  assert.equal(classifyRiskTier({ intent: 'gate1:approve', remoteTarget: true }), 't3_critical_blast_radius');

  assert.equal(isActiveRepairPhase('RELAUNCHING'), true);
  assert.equal(isActiveRepairPhase('TESTING_AND_BUILDING'), true);
  assert.equal(isActiveRepairPhase('AWAITING_DIFF_APPROVAL'), false);
  assert.equal(isActiveRepairPhase('COMPLETED'), false);
});

test('parseGateRequired unifies WebAuthn and OOB terminal challenges', () => {
  const webauthn = parseGateRequired(202, {
    webauthnRequired: true,
    challengeId: 'ch_1',
    authUrl: 'http://localhost:51234/auth?cid=ch_1',
    intent: 'gate1:approve',
  });
  assert.deepEqual(webauthn, {
    kind: 'webauthn',
    challengeId: 'ch_1',
    authUrl: 'http://localhost:51234/auth?cid=ch_1',
    intent: 'gate1:approve',
  });

  const oob = parseGateRequired(202, {
    approvalRequired: true,
    challengeId: 'oob_1',
    action: 'deploy',
    message: 'Enter code from terminal',
  });
  assert.deepEqual(oob, {
    kind: 'oob_terminal',
    challengeId: 'oob_1',
    action: 'deploy',
    message: 'Enter code from terminal',
  });

  assert.throws(() => parseGateRequired(202, { webauthnRequired: true }));
  assert.equal(parseGateRequired(200, { webauthnRequired: true }), null);
});

test('parseAuthPollResult distinguishes pending, completed, and expired', () => {
  assert.deepEqual(parseAuthPollResult(202, { done: false, pending: true }), { status: 'pending' });
  assert.deepEqual(parseAuthPollResult(410, { error: 'challenge expired' }), {
    status: 'expired',
    error: 'challenge expired',
  });
  assert.deepEqual(parseAuthPollResult(200, { status: 'expired' }), { status: 'expired' });
  const done = parseAuthPollResult(200, {
    done: true,
    intent: 'gate1:approve',
    token: 'tok_xyz',
    canonicalId: 'c1',
    artifactDigest: 'sha256_abc',
    keyLabel: 'YubiKey 5C',
  });
  assert.equal(done.status, 'completed');
  if (done.status === 'completed') {
    assert.equal(done.token, 'tok_xyz');
    assert.equal(done.keyLabel, 'YubiKey 5C');
  }
});

test('validateWatchEvent and validateHealthResponse reject malformed inputs', () => {
  assert.equal(validateWatchEvent(null), null);
  assert.equal(validateWatchEvent({ tMs: -1, type: 'network_call' }), null);
  assert.equal(validateWatchEvent({ tMs: 10, type: 'evil_injected_type' }), null);

  const valid = validateWatchEvent({
    tMs: 42.6,
    type: 'network_call',
    method: 'post',
    url: '/api/orders',
    status: 201,
    durationMs: 12.4,
    ok: true,
  });
  assert.ok(valid && valid.type === 'network_call');
  assert.equal(valid.tMs, 43);
  assert.equal(valid.method, 'POST');
  assert.equal(isValidSessionId('web:12345'), true);
  assert.equal(isValidSessionId('bad id/with spaces'), false);

  const health = validateHealthResponse({
    ok: true,
    protocolVersion: 2,
    seats: [{ id: 'claude', enabled: true }],
    mutationsEnabled: false,
    site: 'app',
    siteAllowed: true,
    webauthnMode: 'strict',
    enrolledKeys: 1,
  });
  assert.equal(health.webauthnMode, 'strict');
  assert.equal(health.mutationsEnabled, false);
  assert.equal(health.seats.length, 1);
});
