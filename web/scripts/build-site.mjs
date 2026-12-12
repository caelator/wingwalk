import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const web = fileURLToPath(new URL('../', import.meta.url));
const source = path.join(web, 'apps/website');
const output = path.join(web, 'dist-site');
const screenshots = [
  'select-area-dark.png',
  'callout-council-dark.png',
  'repair-progress-dark.png',
  'background-pill-light.png',
];

// Only publish static assets. Reject symlinks and keep local files and build
// inputs out of the public tree, even when building from a developer checkout.
const files = new Map();
function collect(dir) {
  if (!fs.lstatSync(dir).isDirectory()) throw new Error(`Invalid website directory: ${dir}`);
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collect(file);
    } else if (!entry.isFile()) {
      throw new Error(`Not a regular website file: ${file}`);
    } else if (/\.(?:html|css|m?js|png|jpe?g|avif|webp|svg|ico|woff2?|webmanifest)$/i.test(entry.name)
      || ['robots.txt', 'sitemap.xml'].includes(entry.name)) {
      files.set(path.relative(source, file), file);
    }
  }
}

collect(source);
if (!files.has('index.html')) throw new Error('Missing website index.html');
for (const name of screenshots) {
  const relative = path.join('assets', name);
  const file = path.join(web, '..', relative);
  if (files.has(relative) || !fs.lstatSync(file).isFile()) {
    throw new Error(`Invalid or duplicate product screenshot: ${relative}`);
  }
  files.set(relative, file);
}

fs.rmSync(output, { recursive: true, force: true });
for (const [relative, file] of files) {
  const destination = path.join(output, relative);
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.copyFileSync(file, destination, fs.constants.COPYFILE_EXCL);
}
console.log(`Built ${files.size} public website files in web/dist-site/`);
