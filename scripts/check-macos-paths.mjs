// Scan packaged bytes, including resources and non-printable Mach-O sections.
// Never print a matched private path in a build log.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const inputs = process.argv.slice(2);
if (!inputs.length) throw new Error('Expected at least one directory or file');
const root = fileURLToPath(new URL('..', import.meta.url));
const prefixes = new Set();
for (const dir of [root, os.homedir(), os.tmpdir(), process.env.CARGO_HOME,
  process.env.RUSTUP_HOME, process.env.CARGO_TARGET_DIR]) {
  if (!dir) continue;
  const absolute = path.resolve(dir);
  for (const p of [absolute, fs.existsSync(absolute) && fs.realpathSync(absolute)]) {
    if (p && p !== '/' && p !== '/tmp' && p !== '/private/tmp') prefixes.add(p + '/');
  }
}
// The CLI itself contains the hygiene scanner's bare directory markers.
// A private path has at least one real component below a marker.
const privatePath = /(?:\/(?:Users|Volumes|var\/folders)|(?<!\/)\/home)\/[^/\x00-\x1f]+\/|\/(?:\.cargo\/registry\/src|\.rustup\/toolchains|\.codex\/worktrees)\//;
let files = 0;
let failures = 0;
function scan(file, label) {
  const info = fs.lstatSync(file);
  if (info.isDirectory()) {
    for (const item of fs.readdirSync(file)) scan(path.join(file, item), path.join(label, item));
    return;
  }
  if (!info.isFile()) throw new Error('Unexpected file type in ' + label);
  files++;
  const bytes = fs.readFileSync(file);
  if (privatePath.test(bytes.toString('latin1')) || [...prefixes].some(prefix => bytes.includes(prefix))) {
    console.error('Embedded local build path in ' + label);
    failures++;
  }
}
for (const file of inputs) scan(file, path.basename(file));
if (!files) throw new Error('No package files to check');
if (failures) process.exitCode = 1;
else console.log('No local build paths found in ' + files + ' files.');
