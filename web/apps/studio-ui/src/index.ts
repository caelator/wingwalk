export * from './studio-shell.ts';
export * from './studio-app.ts';

import { mountStudioApp } from './studio-app.ts';

function autoMountStudio(): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const root =
    document.getElementById('wingwalk-studio-root') ?? document.getElementById('studio-root');
  if (!root || root.dataset['wwMounted'] === '1') return;
  root.dataset['wwMounted'] = '1';
  mountStudioApp({
    doc: document,
    root,
    origin: window.location.origin,
  });
}

if (typeof document !== 'undefined' && typeof window !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoMountStudio, { once: true });
  } else {
    autoMountStudio();
  }
}
