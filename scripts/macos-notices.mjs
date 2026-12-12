// Generate before signing. Check against the same checkout, lockfile and Rust toolchain.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
const check = args[0] === '--check';
if (check) args.shift();
if (args.length !== 1 || !args[0] || args[0].startsWith('-')) {
  throw new Error('Usage: node scripts/macos-notices.mjs [--check] <Notices directory>');
}
const output = path.resolve(args[0]);
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(here);
const extra = path.join(here, 'notices');
const read = (dir, file) => {
  const src = path.join(dir, file);
  if (!fs.lstatSync(src).isFile()) throw new Error('Expected a regular file at ' + src);
  const bytes = fs.readFileSync(src);
  const text = bytes.toString('utf8');
  if (!text.trim() || !Buffer.from(text).equals(bytes)) throw new Error('Invalid notice at ' + src);
  return text;
};
const run = (cmd, ...args) => execFileSync(cmd, args, { cwd: root, encoding: 'utf8', maxBuffer: 16 << 20 }).trim();

// The web apps use local workspace code and the helper only links system frameworks.
// Require a review if either component adds an external package.
const web = JSON.parse(read(root, 'web/package-lock.json'));
for (const [name, pkg] of Object.entries(web.packages)) {
  if (name.includes('node_modules/') && !pkg.dev && !(pkg.link && name.startsWith('node_modules/@wingwalk/'))) {
    throw new Error('Review web notices for ' + name);
  }
}
if (JSON.parse(run('swift', 'package', '--package-path', 'swift/WingwalkHelper', 'dump-package')).dependencies.length) {
  throw new Error('Review Swift package notices');
}

const rustc = process.env.RUSTC || 'rustc';
const target = run(rustc, '-vV').match(/^host: (\S+)$/m)?.[1];
if (!/^(aarch64|x86_64)-apple-darwin$/.test(target)) throw new Error('Expected a native macOS build');
const rust = path.join(run(rustc, '--print', 'sysroot'), 'share/doc/rust');
const mit = read(root, 'LICENSE-MIT');
const apache = read(root, 'LICENSE-APACHE');

// cargo tree selects the actual binary roots and excludes dev edges. Metadata
// supplies the corresponding source directories without guessing registry paths.
// Cargo resolves the wider workspace when reading metadata. Allow a cold
// install to cache locked sources. Verification always runs offline.
const lock = check ? '--frozen' : '--locked';
const tree = run('cargo', 'tree', lock, '--target', target, '--prefix', 'none', '--color', 'never',
  '-e', 'normal,build', '-p', 'wingwalk-app', '-p', 'wingwalk-cli', '-p', 'wingwalk-nmh');
const metadata = JSON.parse(run('cargo', 'metadata', lock, '--filter-platform', target, '--format-version', '1'));
const packages = new Map();
for (const line of tree.split('\n').filter(Boolean)) {
  const key = line.match(/^[\w-]+ v[^ ]+/)?.[0];
  const matches = metadata.packages.filter(p => p.name + ' v' + p.version === key);
  if (matches.length !== 1) throw new Error('Unresolved package ' + line);
  const [pkg] = matches;
  if (metadata.workspace_members.includes(pkg.id)) continue;
  if (!pkg.license || pkg.source !== 'registry+https://github.com/rust-lang/crates.io-index') {
    throw new Error('Review source and license of ' + key);
  }
  packages.set(key, pkg);
}

// Pinned upstream texts for crates whose published archive omits license
// files or contains plain "../LICENSE" pointers. Never follow these pointers.
const upstream = {
  'codespan-reporting v0.11.1': ['brendanzab/codespan', 'fd389a13f5bb6d625b71e2e4694b26e127f393f9', 'LICENSE'],
  'malloc_buf v0.0.6': ['SSheldon/malloc_buf', 'd9a3e539642bd90e07df458d226b19cdfa606863', 'LICENSE'],
  'profiling v1.0.18': ['aclysma/profiling', '8271551172eb6fa4cba47369aedd93790c623df9', 'LICENSE-APACHE', 'LICENSE-MIT'],
  'naga v24.0.0': ['gfx-rs/wgpu', 'dc1e50e08cd4a5c8d6c3e8a180e93535d40bec4a', 'LICENSE.APACHE', 'LICENSE.MIT'],
  'wgpu-hal v24.0.4': ['gfx-rs/wgpu', '993fc39b07e8a4418a15043265298d7bc016d059', 'LICENSE.APACHE', 'LICENSE.MIT'],
};
for (const name of ['ecolor', 'egui', 'emath', 'epaint', 'epaint_default_fonts']) {
  upstream[name + ' v0.31.1'] = ['emilk/egui', '1669e52a7ccfc3489c1b0999b9ed48894a0b3887', 'LICENSE-APACHE', 'LICENSE-MIT'];
}

const inventory = [];
const notices = [];
for (const key of [...packages.keys()].sort()) {
  const pkg = packages.get(key);
  const dir = path.dirname(pkg.manifest_path);
  const files = new Map();
  for (const file of fs.readdirSync(dir).sort()) {
    if (!/^(licen[cs]es?|unlicense|copyright|copying|notices?)([.-]|$)/i.test(file)) continue;
    const text = read(dir, file);
    if (key === 'wgpu-hal v24.0.4' && text === '../' + file) continue;
    files.set(file, text);
  }
  if (upstream[key]) {
    const [repo, revision, ...names] = upstream[key];
    for (const file of names) {
      files.set('https://github.com/' + repo + '/blob/' + revision + '/' + file,
        read(extra, repo.split('/')[1] + '-' + file));
    }
  }
  if (key === 'block v0.1.6') {
    // The crate declares MIT and names an author but supplies no copyright line.
    const terms = mit.slice(mit.indexOf('Permission is hereby granted'));
    files.set('MIT terms (https://spdx.org/licenses/MIT.html)',
      'Author listed in Cargo.toml: ' + pkg.authors.join(', ') + '\n' +
      'https://github.com/SSheldon/rust-block/blob/47178790cfc9d4a8b092051d8b413b78bd31254a/Cargo.toml\n\n' + terms);
  }
  if (key === 'hexf-parse v0.2.1') {
    files.set('https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt', read(extra, 'CC0-1.0.txt'));
  }
  if (key === 'epaint_default_fonts v0.31.1') {
    // The OFL and UFL files omit the copyright lines from the fonts' name tables (name ID 0).
    files.set('fonts/Hack-Regular.txt', read(dir, 'fonts/Hack-Regular.txt'));
    files.set('fonts/OFL.txt', 'NotoEmoji-Regular.ttf\nCopyright 2013 Google Inc. All Rights Reserved.\n\n' + read(dir, 'fonts/OFL.txt'));
    files.set('fonts/UFL.txt', 'Ubuntu-Light.ttf\nCopyright 2011 Canonical Ltd.  Licensed under the Ubuntu Font Licence 1.0\n\n' + read(dir, 'fonts/UFL.txt'));
    files.set('fonts/emoji-icon-font-mit-license.txt', read(dir, 'fonts/emoji-icon-font-mit-license.txt'));
  }
  if (!files.size) throw new Error('Missing license for ' + key);
  inventory.push([key, pkg.license, [...files.keys()].join(', ')].join(' | '));
  notices.push('=== ' + key + ' (' + pkg.license + ') ===\n');
  for (const [src, text] of files) notices.push('--- ' + src + ' ---\n' + text);
}

// Pin the reviewed set and contents, including the supplementary notices.
// When dependencies change, inspect the differences before updating the digest.
const cargoNotices = notices.join('\n\n') + '\n';
const digest = createHash('sha256').update(cargoNotices).digest('hex');
if (digest !== '9cce9a71d35d629a5e414d965077a71dc2549584b23fdc7e789cc24b07b91988') {
  throw new Error('Review the macOS dependency notices. Generated SHA-256 ' + digest);
}

const expected = {
  'LICENSE-MIT': mit,
  'LICENSE-APACHE': apache,
  'DEPENDENCIES.txt': [
    'Wingwalk for macOS (' + target + ')',
    packages.size + ' third-party Cargo packages including build and procedural macro dependencies.',
    'Includes the frozen graph for wingwalk-app, wingwalk-cli and wingwalk-nmh.',
    'The Rust standard library has separate notices in RUST-STDLIB.html.',
    '', 'Package | Declared license | Files in THIRD-PARTY-NOTICES.txt', ...inventory, '',
  ].join('\n'),
  'THIRD-PARTY-NOTICES.txt': cargoNotices + '\n=== Rust standard library ===\n\n' +
    read(rust, 'licenses/MIT.txt') + '\n\n' + read(rust, 'licenses/Apache-2.0.txt'),
  'RUST-STDLIB.html': read(rust, 'COPYRIGHT-library.html'),
};
if (check) {
  if (!fs.lstatSync(output).isDirectory() || fs.readdirSync(output).length !== Object.keys(expected).length) {
    throw new Error('Unexpected notice directory contents');
  }
  for (const [file, text] of Object.entries(expected)) {
    if (read(output, file) !== text) throw new Error('Incorrect notice ' + file);
  }
} else {
  fs.mkdirSync(output);
  for (const [file, text] of Object.entries(expected)) fs.writeFileSync(path.join(output, file), text, { flag: 'wx' });
}
console.log((check ? 'Verified' : 'Prepared') + ' notices for Wingwalk, Rust and ' + packages.size + ' Cargo packages.');
