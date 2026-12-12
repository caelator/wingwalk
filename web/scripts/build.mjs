import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');
const distRoot = path.join(webRoot, 'dist');

// 1. Regenerate design tokens from design/tokens.json
execFileSync(process.execPath, [path.join(webRoot, 'packages/design-tokens/src/generate.mjs')], {
  stdio: 'inherit',
});

fs.rmSync(distRoot, { recursive: true, force: true });
fs.mkdirSync(distRoot, { recursive: true });

const alias = {
  '@wingwalk/protocol': path.join(webRoot, 'packages/protocol/src/index.ts'),
  '@wingwalk/design-tokens': path.join(webRoot, 'packages/design-tokens/src/index.ts'),
  '@wingwalk/bridge-client': path.join(webRoot, 'packages/bridge-client/src/index.ts'),
  '@wingwalk/dom-telemetry': path.join(webRoot, 'packages/dom-telemetry/src/index.ts'),
  '@wingwalk/overlay-ui': path.join(webRoot, 'packages/overlay-ui/src/index.ts'),
};

const targets = [
  // Shared library bundles
  { name: 'pkg:protocol', entry: 'packages/protocol/src/index.ts', outfile: 'dist/packages/protocol.mjs', format: 'esm', target: 'es2022', maxBytes: 24 * 1024 },
  { name: 'pkg:design-tokens', entry: 'packages/design-tokens/src/index.ts', outfile: 'dist/packages/design-tokens.mjs', format: 'esm', target: 'es2022', maxBytes: 24 * 1024 },
  { name: 'pkg:bridge-client', entry: 'packages/bridge-client/src/index.ts', outfile: 'dist/packages/bridge-client.mjs', format: 'esm', target: 'chrome116', maxBytes: 40 * 1024 },
  { name: 'pkg:dom-telemetry', entry: 'packages/dom-telemetry/src/index.ts', outfile: 'dist/packages/dom-telemetry.iife.js', format: 'iife', globalName: 'WingwalkDomTelemetry', target: 'chrome116', maxBytes: 28 * 1024 },
  { name: 'pkg:overlay-ui', entry: 'packages/overlay-ui/src/index.ts', outfile: 'dist/packages/overlay-ui.mjs', format: 'esm', target: 'chrome116', maxBytes: 48 * 1024 },

  // App 1: MV3 Extension
  { name: 'ext:background', entry: 'apps/extension/src/background.ts', outfile: 'dist/extension/background.js', format: 'esm', target: 'chrome116', maxBytes: 36 * 1024 },
  { name: 'ext:content', entry: 'apps/extension/src/content.ts', outfile: 'dist/extension/content.js', format: 'iife', target: 'chrome116', maxBytes: 48 * 1024 },
  { name: 'ext:offscreen', entry: 'apps/extension/src/offscreen.ts', outfile: 'dist/extension/offscreen.js', format: 'esm', target: 'chrome116', maxBytes: 24 * 1024 },
  { name: 'ext:pcm-worklet', entry: 'apps/extension/src/pcm-worklet.ts', outfile: 'dist/extension/pcm-worklet.js', format: 'iife', target: 'chrome116', maxBytes: 4 * 1024 },
  { name: 'ext:popup', entry: 'apps/extension/src/popup.ts', outfile: 'dist/extension/popup.js', format: 'esm', target: 'chrome116', maxBytes: 16 * 1024 },
  { name: 'ext:replay', entry: 'apps/extension/src/replay.ts', outfile: 'dist/extension/replay.js', format: 'esm', target: 'chrome116', maxBytes: 12 * 1024 },

  // App 2: Sandboxed Cross-Origin Widget
  { name: 'app:widget', entry: 'apps/widget/src/index.ts', outfile: 'dist/widget/wingwalk.js', format: 'iife', globalName: 'WingwalkWidget', target: 'es2022', maxBytes: 24 * 1024 },

  { name: 'app:widget-frame', entry: 'apps/widget/src/frame.ts', outfile: 'dist/widget/frame.js', format: 'esm', target: 'es2022', maxBytes: 6 * 1024 },

  // App 3: WYSIWYS Auth Ceremony Page
  { name: 'app:auth-page', entry: 'apps/auth-page/src/index.ts', outfile: 'dist/auth-page/auth.js', format: 'esm', target: 'es2022', maxBytes: 20 * 1024 },

  // App 4: Privileged Live Studio UI SPA
  { name: 'app:studio-ui', entry: 'apps/studio-ui/src/index.ts', outfile: 'dist/studio-ui/studio-ui.js', format: 'esm', target: 'es2022', maxBytes: 128 * 1024 },
];

for (const t of targets) {
  const outfile = path.join(webRoot, t.outfile);
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [path.join(webRoot, t.entry)],
    outfile,
    bundle: true,
    minify: true,
    sourcemap: false,
    format: t.format,
    ...(t.globalName ? { globalName: t.globalName } : {}),
    target: t.target,
    alias,
    logLevel: 'silent',
  });
  const size = fs.statSync(outfile).size;
  if (size > t.maxBytes) {
    throw new Error(`Bundle ${t.name} exceeded budget: ${size} B > ${t.maxBytes} B`);
  }
  console.log(`Built ${t.outfile}: ${(size / 1024).toFixed(1)} KB (budget ${(t.maxBytes / 1024).toFixed(0)} KB)`);
}

// Copy static HTML/JSON/CSS assets into dist/
const tokensCss = path.join(webRoot, 'packages/design-tokens/src/tokens.css');
const copies = [
  ['apps/widget/widget-frame.html', 'dist/widget/widget-frame.html'],
  ['apps/widget/frame.css', 'dist/widget/frame.css'],
  ['apps/extension/manifest.json', 'dist/extension/manifest.json'],
  ['apps/extension/offscreen.html', 'dist/extension/offscreen.html'],
  ['apps/extension/popup.html', 'dist/extension/popup.html'],
  ['apps/extension/popup.css', 'dist/extension/popup.css'],
  ['apps/extension/replay.html', 'dist/extension/replay.html'],
  ['apps/extension/icons/icon-16.png', 'dist/extension/icons/icon-16.png'],
  ['apps/extension/icons/icon-32.png', 'dist/extension/icons/icon-32.png'],
  ['apps/extension/icons/icon-48.png', 'dist/extension/icons/icon-48.png'],
  ['apps/extension/icons/icon-128.png', 'dist/extension/icons/icon-128.png'],
  [tokensCss, 'dist/extension/tokens.css'],
  ['apps/auth-page/index.html', 'dist/auth-page/index.html'],
  ['apps/auth-page/auth.css', 'dist/auth-page/auth.css'],
  [tokensCss, 'dist/auth-page/tokens.css'],
  ['dist/extension/pcm-worklet.js', 'dist/studio-ui/pcm-worklet.js'],
  ['apps/studio-ui/index.html', 'dist/studio-ui/index.html'],
  ['apps/studio-ui/studio-ui.css', 'dist/studio-ui/studio-ui.css'],
  [tokensCss, 'dist/studio-ui/tokens.css'],
];

for (const [src, dst] of copies) {
  const absSrc = path.isAbsolute(src) ? src : path.join(webRoot, src);
  const absDst = path.join(webRoot, dst);
  fs.mkdirSync(path.dirname(absDst), { recursive: true });
  fs.copyFileSync(absSrc, absDst);
}

// Emit crisp vector favicon into studio-ui & auth-page dist directories
const faviconSvg = [
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">',
  '  <rect width="64" height="64" rx="14" fill="#0B0E14"/>',
  '  <path d="M12 20l9 24h5l6-16 6 16h5l9-24h-6l-5.5 16-6-16h-5l-6 16L18 20z" fill="#60A5FA"/>',
  '</svg>',
  '',
].join('\n');
for (const relFav of ['dist/studio-ui/favicon.svg', 'dist/auth-page/favicon.svg']) {
  const absFav = path.join(webRoot, relFav);
  fs.mkdirSync(path.dirname(absFav), { recursive: true });
  fs.writeFileSync(absFav, faviconSvg, 'utf8');
}

// Verify unpacked MV3 extension and Studio UI completeness
const builtManifest = JSON.parse(
  fs.readFileSync(path.join(distRoot, 'extension/manifest.json'), 'utf8')
);
for (const iconPath of Object.values(builtManifest.icons || {})) {
  const absIcon = path.join(distRoot, 'extension', iconPath);
  if (!fs.existsSync(absIcon)) {
    throw new Error(`Missing unpacked extension icon: ${absIcon}`);
  }
}
for (const authAsset of ['index.html', 'auth.js', 'auth.css', 'tokens.css', 'favicon.svg']) {
  const absAuth = path.join(distRoot, 'auth-page', authAsset);
  if (!fs.existsSync(absAuth)) {
    throw new Error(`Missing auth-page dist asset: ${absAuth}`);
  }
}
for (const file of ['wingwalk.js', 'widget-frame.html', 'frame.js', 'frame.css']) {
  if (!fs.existsSync(path.join(distRoot, 'widget', file))) {
    throw new Error(`Missing widget asset ${file}`);
  }
}
for (const studioAsset of ['index.html', 'studio-ui.js', 'pcm-worklet.js', 'studio-ui.css', 'tokens.css', 'favicon.svg']) {
  const absStudio = path.join(distRoot, 'studio-ui', studioAsset);
  if (!fs.existsSync(absStudio)) {
    throw new Error(`Missing Studio UI dist asset: ${absStudio}`);
  }
}
console.log(`Copied ${copies.length} static app assets + 2 favicons into web/dist/ (MV3 & Studio UI verified)`);
