export * from './studio-shell.ts';
export * from './studio-app.ts';

import { mountStudioApp } from './studio-app.ts';

function autoMountStudio(): void {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  const root =
    document.getElementById('wingwalk-studio-root') ?? document.getElementById('studio-root');
  if (!root || root.dataset['wwMounted'] === '1') return;
  root.dataset['wwMounted'] = '1';
  const studio = mountStudioApp({
    doc: document,
    root,
    origin: window.location.origin,
  });
  const draft = new URLSearchParams(window.location.hash.slice(1));
  const site = draft.get('wingwalk-page');
  if (site) {
    history.replaceState(null, '', location.pathname);
    try {
      const url = new URL(site);
      if (['http:', 'https:'].includes(url.protocol) && url.origin === site) {
        studio.shell.prefillWidgetRequest(site, (draft.get('note') ?? '').slice(0, 500));
      }
    } catch { /* Ignore malformed host input. */ }
  }
  window.addEventListener('pagehide', () => studio.dispose(), { once: true });
}

if (typeof document !== 'undefined' && typeof window !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoMountStudio, { once: true });
  } else {
    autoMountStudio();
  }
}
