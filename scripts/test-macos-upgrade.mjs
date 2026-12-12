// Run only with trusted, checksum-verified Wingwalk ZIPs. The app runs in
// simulation under a disposable home with synthetic records and no live providers.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createECDH, createHash } from 'node:crypto';
import { once } from 'node:events';
import fs from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const archives = process.argv.slice(2).map(file => resolve(file));
assert.equal(archives.length, 2, 'Usage: node scripts/test-macos-upgrade.mjs previous.zip candidate.zip');
const transaction = fileURLToPath(new URL('macos-install.swift', import.meta.url));
const root = fs.mkdtempSync('/private/tmp/wingwalk-upgrade-');
const base = join(root, 'Applications');
const app = join(base, 'Wingwalk.app');
const data = join(root, 'data');
const snapshot = join(root, 'snapshot');
const project = join(data, 'project');
const source = join(project, 'example.js');
const config = join(data, 'config');
const keys = join(config, 'keys.toml');
const env = { HOME: join(root, 'home'), PATH: '/usr/bin:/bin', TMPDIR: join(root, 'tmp') };
const options = { cwd: root, env, timeout: 60000 };
const digest = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function inventory(dir) {
  return fs.readdirSync(dir, { recursive: true }).sort().map(name => {
    const file = join(dir, name);
    const stat = fs.lstatSync(file);
    assert(stat.isDirectory() || stat.isFile(), 'Unexpected file type in ' + name);
    return [name, stat.mode, stat.isFile() ? digest(file) : null];
  });
}

function install(bundle, expected, previous) {
  execFileSync('swift', [transaction, '--install', base, bundle, app], options);
  for (const name of ['wingwalk-cli', 'wingwalk-helper', 'wingwalk-nmh', 'Wingwalk']) {
    execFileSync('codesign', ['--verify', '--strict', join(app, 'Contents/MacOS', name)], options);
  }
  execFileSync('codesign', ['--verify', '--strict', app], options);
  assert.deepEqual(inventory(app), expected);
  if (previous) assert.deepEqual(inventory(app + '.prev'), previous);
  assert(!fs.existsSync(join(base, '.wingwalk-install.json')));
}

async function withStudio(check) {
  const proc = spawn(join(app, 'Contents/MacOS/Wingwalk'), [
    '--workspace', project, '--config-dir', config, '--headless', '--sim',
    '--allow-mutations', '--webauthn-mode', 'off',
  ], { cwd: root, env, stdio: ['ignore', 'pipe', 'inherit'] });
  const exited = once(proc, 'exit');
  try {
    const lines = createInterface({ input: proc.stdout });
    const ready = once(lines, 'line', { signal: AbortSignal.timeout(15000) });
    const [line] = await Promise.race([ready, exited]);
    assert.equal(typeof line, 'string', 'Studio exited before startup');
    const { shellUrl, bridgeUrl } = JSON.parse(line);
    for (const url of [shellUrl, bridgeUrl]) assert.match(url, /^http:\/\/(localhost|127\.0\.0\.1):\d+$/);
    const request = async (url, init) => {
      const response = await fetch(url, { ...init, signal: AbortSignal.timeout(15000), redirect: 'error' });
      assert.equal(response.status, 200, new URL(url).pathname + ' returned HTTP ' + response.status);
      return response.json();
    };
    const { devToken } = await request(shellUrl + '/studio-config.json');
    assert(devToken);
    await check((path, body) => request(bridgeUrl + '/api/' + path, {
      method: 'POST', body: JSON.stringify(body),
      headers: { Origin: shellUrl, Authorization: 'Bearer ' + devToken,
        'Content-Type': 'application/json', 'X-Wingwalk-Protocol': '2' },
    }));
  } finally {
    proc.kill();
    const watchdog = setTimeout(() => proc.kill('SIGKILL'), 5000);
    try { await exited; } finally { clearTimeout(watchdog); }
  }
}

try {
  for (const dir of [base, data, project, config, env.HOME, env.TMPDIR]) fs.mkdirSync(dir, { mode: 0o700 });
  const [oldApp, nextApp] = archives.map((zip, index) => {
    const dir = join(root, 'archive-' + index);
    console.log(index ? 'Candidate SHA-256' : 'Previous SHA-256', digest(zip));
    execFileSync('ditto', ['-x', '-k', zip, dir], options);
    return join(dir, 'Wingwalk.app');
  });
  const previous = inventory(oldApp);
  const candidate = inventory(nextApp);
  assert.notDeepEqual(previous, candidate, 'Provide two distinct builds');
  install(oldApp, previous);
  execFileSync(join(app, 'Contents/MacOS/wingwalk-cli'), ['init', '--workspace', project], options);

  const original = 'let count = 1;\n';
  const repaired = 'let count = 2;\n';
  const canonicalId = 'test:upgrade';
  const operationId = 'macos-upgrade-approval-0001';
  fs.writeFileSync(source, original, { mode: 0o600 });
  const keyStore = `schema_version = 2
[[keys]]
id = "fixture"
label = "Synthetic credential"
credential_id = "Zml4dHVyZQ"
pubkey_sec1_hex = "${createECDH('prime256v1').generateKeys('hex')}"
aaguid_hex = "${'00'.repeat(16)}"
sign_count = 7
enrolled_at_utc = "2026-01-01T00:00:00Z"
legacy_unattested = true
`;
  fs.writeFileSync(keys, keyStore, { mode: 0o600 });
  let backupId;
  await withStudio(async post => {
    await post('explain', { canonicalId, title: 'Test upgrade', userPrompt: 'Change count' });
    const { patchSha256 } = await post('repair', { canonicalId, edits: { 'example.js': repaired } });
    const result = await post('repair/approve', { canonicalId, operationId, patchSha256, warningAck: true,
      typedPhrase: 'APPLY ' + canonicalId });
    backupId = result.backupId;
    assert(result.approved && backupId);
  });
  assert.equal(fs.readFileSync(source, 'utf8'), repaired);
  assert(fs.statSync(join(config, 'journal/wal.ndjson')).size > 0);
  const baseline = inventory(data);
  fs.cpSync(data, snapshot, { recursive: true });
  assert.deepEqual(inventory(snapshot), baseline);
  console.log('Previous build applied the repair. Verified stopped-state snapshot and file modes.');

  async function undo(post, fields) {
    assert.equal(fs.readFileSync(source, 'utf8'), repaired);
    const job = await post('jobs', { operationId });
    assert.equal(job.kind, 'approve');
    assert.equal(job.state, 'succeeded');
    const result = await post('revert', { canonicalId, backupId, ...fields });
    assert(result.reverted);
    assert.equal(fs.readFileSync(source, 'utf8'), original);
    assert.equal(fs.statSync(source).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(keys, 'utf8'), keyStore);
    assert.equal(fs.statSync(keys).mode & 0o777, 0o600);
  }
  install(nextApp, candidate, previous);
  assert.deepEqual(inventory(data), baseline);
  await withStudio(async post => {
    const { backups } = await post('undo/history', {});
    assert.equal(backups.length, 1);
    assert.equal(backups[0].backupId, backupId);
    assert(Number.isInteger(backups[0].generation));
    await undo(post, { generation: backups[0].generation });
  });
  console.log('Upgrade preserved the synthetic credential store, job status and backup. Undo passed.');

  // Keep the new data aside. Never run the earlier build on a newer journal.
  fs.renameSync(data, join(root, 'post-upgrade'));
  install(app + '.prev', previous, candidate);
  fs.renameSync(snapshot, data);
  assert.deepEqual(inventory(data), baseline);
  await withStudio(post => undo(post, {}));
  console.log('Restored the previous bundle and matching snapshot. Job status and undo passed.');
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
