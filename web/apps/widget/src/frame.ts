// A cross-origin host can suggest its own origin only. Privileged operations stay in Studio.
function mountFrame(): void {
  if (window.parent === window) return;
  const site = decodeURIComponent(location.hash.slice(1));
  if (!/^https?:\/\//.test(site) || new URL(site).origin !== site || site === location.origin) return;
  const toggle = document.getElementById('toggle') as HTMLButtonElement;
  const panel = document.getElementById('panel')!;
  const note = document.getElementById('note') as HTMLTextAreaElement;
  const link = document.getElementById('open') as HTMLAnchorElement;
  const resize = (open: boolean) => {
    window.parent.postMessage({
      channel: 'wingwalk-widget-v2', type: 'RESIZE_FRAME',
      width: open ? 348 : 64, height: open ? 490 : 64,
    }, site);
    panel.hidden = !open;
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
mountFrame();
