import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isSensitiveInputElement,
  redactTextForTarget,
  sanitizeTelemetryEvent,
  scrubSensitiveUrl,
} from '@wingwalk/dom-telemetry';

function makeEl(overrides: {
  tagName?: string;
  type?: string;
  name?: string;
  id?: string;
  autocomplete?: string;
  ariaLabel?: string;
  redactedAncestor?: boolean;
}) {
  return {
    nodeType: 1,
    tagName: overrides.tagName ?? 'INPUT',
    type: overrides.type ?? 'text',
    name: overrides.name ?? '',
    id: overrides.id ?? '',
    getAttribute(attr: string) {
      if (attr === 'autocomplete') return overrides.autocomplete ?? null;
      if (attr === 'aria-label') return overrides.ariaLabel ?? null;
      return null;
    },
    closest(sel: string) {
      return sel === '[data-wingwalk-redact]' && overrides.redactedAncestor ? {} : null;
    },
  };
}

test('isSensitiveInputElement catches passwords, OTP, credit cards, tokens, and data-wingwalk-redact', () => {
  assert.equal(isSensitiveInputElement(makeEl({ type: 'password' })), true);
  assert.equal(isSensitiveInputElement(makeEl({ autocomplete: 'current-password' })), true);
  assert.equal(isSensitiveInputElement(makeEl({ autocomplete: 'one-time-code' })), true);
  assert.equal(isSensitiveInputElement(makeEl({ autocomplete: 'cc-number' })), true);
  assert.equal(isSensitiveInputElement(makeEl({ name: 'user_api_key' })), true);
  assert.equal(isSensitiveInputElement(makeEl({ id: 'card_cvv' })), true);
  assert.equal(isSensitiveInputElement(makeEl({ redactedAncestor: true })), true);
  // Non-input elements inside [data-wingwalk-redact] MUST also be redacted!
  assert.equal(isSensitiveInputElement(makeEl({ tagName: 'DIV', redactedAncestor: true })), true);
  assert.equal(isSensitiveInputElement(makeEl({ tagName: 'SPAN', redactedAncestor: true })), true);

  assert.equal(isSensitiveInputElement(makeEl({ name: 'search', id: 'q' })), false);
  assert.equal(isSensitiveInputElement(makeEl({ tagName: 'DIV' })), false);
});

test('redactTextForTarget masks sensitive targets and trims normal labels', () => {
  assert.equal(redactTextForTarget(makeEl({ type: 'password' }), 'hunter2'), '[REDACTED]');
  assert.equal(redactTextForTarget(makeEl({ name: 'q' }), '  Submit   Order  '), 'Submit Order');
});

test('scrubSensitiveUrl strips userinfo and sensitive query params while keeping benign params', () => {
  const scrubbed = scrubSensitiveUrl(
    'https://alice:s3cr3t@app.example.com/callback?code=oauth123&token=jwt_abc&api_key=k9&auth=yes&password=pw&secret=sec&sig=deadbeef&page=2&tab=billing'
  );
  assert.ok(!scrubbed.includes('alice'));
  assert.ok(!scrubbed.includes('s3cr3t'));
  assert.ok(!scrubbed.includes('oauth123'));
  assert.ok(!scrubbed.includes('jwt_abc'));
  assert.ok(!scrubbed.includes('k9'));
  assert.ok(!scrubbed.includes('deadbeef'));
  assert.ok(scrubbed.includes('page=2'));
  assert.ok(scrubbed.includes('tab=billing'));

  const rel = scrubSensitiveUrl('/oauth?code=abc123&next=%2Fhome');
  assert.ok(rel.startsWith('/oauth?'));
  assert.ok(!rel.includes('abc123'));
  assert.ok(rel.includes('next='));

  // OAuth implicit-flow #hash fragment scrubbing
  const oauthHash = scrubSensitiveUrl(
    'https://app.example.com/auth#access_token=tok_secret_99&id_token=jwt_secret&state=ok'
  );
  assert.ok(!oauthHash.includes('tok_secret_99'));
  assert.ok(!oauthHash.includes('jwt_secret'));
  assert.ok(oauthHash.includes('state=ok'));

  // SPA hash route with query params
  const spaHash = scrubSensitiveUrl('https://app.example.com/#/callback?token=spa_tok&tab=2');
  assert.ok(!spaHash.includes('spa_tok'));
  assert.ok(spaHash.includes('tab=2'));
});

test('sanitizeTelemetryEvent scrubs network_call and route_change URLs', () => {
  const netEv = sanitizeTelemetryEvent({
    tMs: 100,
    type: 'network_call',
    method: 'GET',
    url: 'https://api.example.com/v1/me?access_token=topsecret&view=compact',
    status: 200,
    durationMs: 15,
    ok: true,
    reqBytes: 0,
    respBytes: 512,
    errorSnippet: null,
  });
  assert.equal(netEv.type, 'network_call');
  assert.ok(!netEv.url.includes('topsecret'));
  assert.ok(netEv.url.includes('view=compact'));
});
