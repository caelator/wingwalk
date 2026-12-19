// A cross-origin host can suggest its own origin only. Privileged operations stay in Studio.
export function parseWidgetHostOrigin(hash: string, selfOrigin: string): string | null {
  let site: string;
  try {
    site = decodeURIComponent(hash.startsWith('#') ? hash.slice(1) : hash);
  } catch {
    return null;
  }
  if (!/^https?:\/\//.test(site)) return null;
  let parsed: URL;
  try {
    parsed = new URL(site);
  } catch {
    return null;
  }
  if (parsed.origin !== site || site === selfOrigin) return null;
  return site;
}

function mountFrame(): void {
  if (window.parent === window) return;
  const site = parseWidgetHostOrigin(location.hash, location.origin);
  if (!site) return;
  const toggle = document.getElementById('toggle') as HTMLButtonElement;
  const panel = document.getElementById('panel')!;
  const note = document.getElementById('note') as HTMLTextAreaElement;
  const link = document.getElementById('open') as HTMLAnchorElement;
  const resize = (open: boolean) => {
    panel.hidden = !open;
    const panelHeight = open ? Math.min(480, Math.max(420, Math.ceil(panel.scrollHeight) + 86)) : 64;
    window.parent.postMessage({
      channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME',
      width: open ? 348 : 64, height: panelHeight,
    }, site);
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? 'Close Wingwalk' : 'Open Wingwalk');
    toggle.textContent = open ? '×' : 'W';
  };
  window.addEventListener('message', event => {
    if (event.origin !== site || event.source !== window.parent ||
        event.data?.channel !== 'wingwalk-widget-v2' ||
        event.data?.type !== 'PAGE_CONTEXT' || event.data.url !== site) return;
    document.getElementById('site')!.textContent = site;
    toggle.disabled = false;
    resize(false);
  });
  toggle.addEventListener('click', () => resize(panel.hidden));
  const update = () => {
    link.href = '/#' + new URLSearchParams({ 'wingwalk-page': site, note: note.value });
  };
  note.addEventListener('input', update);
  update();
}
if (typeof window !== 'undefined' && typeof document !== 'undefined') mountFrame();
