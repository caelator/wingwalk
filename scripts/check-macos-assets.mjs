// Produce a deterministic inventory of every web asset that is sealed into the app signature.
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';

const [root, expected] = process.argv.slice(2);
if (!root || !/^\d+\.\d+\.\d+$/.test(expected)) throw new Error('Expected an asset directory and x.y.z version');
const required = {
  'auth-page': ['index.html', 'auth.js', 'auth.css', 'tokens.css', 'favicon.svg'],
  'studio-ui': ['index.html', 'studio-ui.js', 'studio-ui.css', 'pcm-worklet.js', 'tokens.css', 'favicon.svg'],
  widget: ['wingwalk.js', 'widget-frame.html', 'frame.js', 'frame.css'],
  extension: [
    'manifest.json', 'content.js', 'background.js', 'offscreen.js', 'offscreen.html', 'pcm-worklet.js',
    'popup.html', 'popup.css', 'popup.js', 'replay.html', 'replay.js', 'tokens.css',
    'icons/icon-16.png', 'icons/icon-32.png', 'icons/icon-48.png', 'icons/icon-128.png',
  ],
};
const assets = {};
for (const [app, files] of Object.entries(required)) {
  const dir = path.join(root, app);
  if (!fs.lstatSync(dir).isDirectory()) throw new Error('Invalid asset directory ' + dir);
  for (const file of files) {
    const source = path.join(dir, file);
    if (!fs.lstatSync(path.dirname(source)).isDirectory() || !fs.lstatSync(source).isFile()) {
      throw new Error('Expected a regular asset at ' + source);
    }
    const bytes = fs.readFileSync(source);
    if (!bytes.length) throw new Error('Empty asset ' + source);
    assets[app + '/' + file] = createHash('sha256').update(bytes).digest('hex');
  }
  for (const file of fs.readdirSync(dir, { recursive: true })) {
    if (!files.includes(file) && !(app === 'extension' && file === 'icons')) {
      throw new Error('Unexpected asset ' + path.join(dir, file));
    }
  }
}
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'extension/manifest.json'), 'utf8'));
if (manifest.version !== expected || manifest.manifest_version !== 3) {
  throw new Error('Extension version does not match the release');
}
process.stdout.write(JSON.stringify({ version: expected, assets }, null, 2) + '\n');
