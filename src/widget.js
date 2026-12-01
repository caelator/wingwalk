(() => {
  if (window.__wingwalkLoaded) return;
  window.__wingwalkLoaded = true;

  const scriptEl = document.currentScript;
  const scriptSrc = scriptEl ? new URL(scriptEl.src, window.location.href) : null;

  function resolveLoopbackBaseUrl() {
    const rawBridge = scriptEl && scriptEl.dataset ? scriptEl.dataset.bridge : '';
    if (rawBridge) {
      try {
        const u = new URL(rawBridge);
        if (
          (u.protocol === 'http:' || u.protocol === 'https:') &&
          (u.hostname === '127.0.0.1' || u.hostname === 'localhost')
        ) {
          return u.origin;
        }
      } catch (_) {}
      return null;
    }
    if (
      scriptSrc &&
      (scriptSrc.protocol === 'http:' || scriptSrc.protocol === 'https:') &&
      (scriptSrc.hostname === '127.0.0.1' || scriptSrc.hostname === 'localhost')
    ) {
      return scriptSrc.origin;
    }
    return null;
  }

  const baseUrl = resolveLoopbackBaseUrl();
  if (!baseUrl) {
    return;
  }

  const dormant = scriptEl && scriptEl.dataset.dormant === 'true';
  const corner = (scriptEl && scriptEl.dataset.corner) || 'bottom-right';
  const rawAccent = (scriptEl && scriptEl.dataset.accent) || '#3b82f6';
  const accent = /^#[0-9a-fA-F]{3,8}$/.test(rawAccent) ? rawAccent : '#3b82f6';
  const label = (scriptEl && scriptEl.dataset.label) || 'Wingwalk';
  const siteHint = (scriptEl && scriptEl.dataset.site) || null;

  let sessionToken = '';
  const shadowRoots = new WeakMap();

  function ctEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    let diff = a.length ^ b.length;
    const len = Math.max(a.length, b.length);
    for (let i = 0; i < len; i++) {
      const ca = i < a.length ? a.charCodeAt(i) : 0;
      const cb = i < b.length ? b.charCodeAt(i) : 0;
      diff |= ca ^ cb;
    }
    return diff === 0;
  }

  function randomHex(numBytes) {
    const buf = new Uint8Array(numBytes);
    window.crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  const origFetch = window.fetch.bind(window);

  async function verifyBridgeIdentity(tok) {
    if (!tok || !window.crypto || !window.crypto.subtle) {
      throw new Error('WebCrypto subtle API required for bridge verification');
    }
    const clientNonce = randomHex(16);
    const res = await origFetch(
      `${baseUrl}/api/handshake?nonce=${encodeURIComponent(clientNonce)}`,
      { method: 'GET' }
    );
    let data = null;
    try {
      data = await res.json();
    } catch (_) {}
    if (!res.ok || !data || typeof data.proof !== 'string') {
      throw new Error((data && data.error) || `Bridge handshake failed (HTTP ${res.status})`);
    }
    const enc = new TextEncoder();
    const key = await window.crypto.subtle.importKey(
      'raw',
      enc.encode(tok),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const msg = `wingwalk-server-proof:${clientNonce}:${window.location.origin}`;
    const sig = await window.crypto.subtle.sign('HMAC', key, enc.encode(msg));
    const expectedHex = Array.from(new Uint8Array(sig), (b) =>
      b.toString(16).padStart(2, '0')
    ).join('');
    if (!ctEqual(expectedHex, data.proof)) {
      throw new Error('Bridge identity proof mismatch — refusing to send token');
    }
    return data;
  }

  const eventRing = [];
  let interceptorsInstalled = false;

  function pushEvent(level, source, message) {
    eventRing.push({
      timestampMs: Date.now(),
      level,
      source,
      message: String(message).slice(0, 300),
    });
    if (eventRing.length > 50) eventRing.shift();
  }

  function installInterceptors() {
    if (interceptorsInstalled) return;
    interceptorsInstalled = true;
    const origErr = console.error;
    console.error = function (...args) {
      pushEvent('error', 'console.error', args.map(String).join(' '));
      return origErr.apply(this, args);
    };
    window.addEventListener('error', (e) => pushEvent('error', 'window.onerror', e.message));
    window.addEventListener('unhandledrejection', (e) =>
      pushEvent('error', 'unhandledrejection', e.reason)
    );
    window.fetch = async function (...args) {
      const res = await origFetch.apply(this, args);
      if (!res.ok && !String(args[0] || '').startsWith(baseUrl)) {
        pushEvent('warn', 'fetch', `${res.status} ${res.url}`);
      }
      return res;
    };
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null) continue;
        if (k === 'className') node.className = v;
        else if (k === 'textContent') node.textContent = v;
        else if (k === 'onclick') node.onclick = v;
        else if (k === 'type') node.type = v;
        else if (k === 'value') node.value = v;
        else if (k === 'placeholder') node.placeholder = v;
        else if (k === 'title') node.title = v;
        else if (k === 'disabled') node.disabled = Boolean(v);
        else node.setAttribute(k, String(v));
      }
    }
    if (children) {
      for (const ch of Array.isArray(children) ? children : [children]) {
        if (ch == null) continue;
        node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
      }
    }
    return node;
  }

  function buildStyles() {
    const posCss =
      corner === 'bottom-left'
        ? 'bottom:18px;left:18px;'
        : corner === 'top-right'
        ? 'top:18px;right:18px;'
        : corner === 'top-left'
        ? 'top:18px;left:18px;'
        : 'bottom:18px;right:18px;';

    return `
      :host { all: initial; font-family: system-ui, -apple-system, sans-serif; color: #f8fafc; }
      .fab { position:fixed; ${posCss} z-index:2147483646; background:#0f172a; color:#f8fafc;
             border:1.5px solid ${accent}; border-radius:999px; min-height:36px; min-width:36px; padding:8px 16px;
             font-size:12.5px; font-weight:700; cursor:pointer; box-shadow:0 8px 24px rgba(0,0,0,0.35); }
      .drawer { position:fixed; bottom:68px; right:18px; z-index:2147483646; width:430px; max-width:calc(100vw - 32px);
                max-height:78vh; overflow:auto; background:#131721; color:#f8fafc;
                border:1px solid #323d54; border-radius:14px; padding:14px;
                box-shadow:0 16px 40px rgba(0,0,0,0.45); font-size:12px; }
      .row { display:flex; gap:6px; align-items:center; flex-wrap:wrap; margin-bottom:8px; }
      .btn { background:#1e293b; color:#f8fafc; border:1px solid #475569; border-radius:6px;
             min-height:28px; min-width:28px; padding:4px 9px; font-size:11px; cursor:pointer; }
      .btn.primary { background:#1d4ed8; border-color:#3b82f6; color:#ffffff; font-weight:700; }
      .btn.warn { background:#b45309; border-color:#d97706; color:#ffffff; font-weight:700; }
      .btn.danger { background:#991b1b; border-color:#dc2626; color:#ffffff; font-weight:700; }
      .card { background:#1a202e; border:1px solid #323d54; border-radius:8px; padding:9px; margin:8px 0; }
      .card.err { border-color:#ef4444; background:#2a161b; color:#fecaca; }
      .card.warn { border-color:#f59e0b; background:#271e12; color:#fde68a; }
      .diff { font-family:ui-monospace,monospace; font-size:10.5px; white-space:pre-wrap; background:#0b0e15; padding:8px; border-radius:6px; overflow:auto; max-height:220px; }
      input { flex:1; min-width:160px; box-sizing:border-box; background:#0b0e15; color:#f8fafc; border:1px solid #475569; border-radius:6px; padding:6px 8px; min-height:28px; }
      .accent { color:#60a5fa; font-weight:700; }
      .muted { color:#cbd5e1; }
      .spacer { flex:1; }
      .seat-row { display:flex; justify-content:space-between; font-size:11px; margin-top:4px; }
      .summary { color:#93c5fd; font-size:10.5px; font-weight:700; }
      .headline { font-weight:700; margin:4px 0; }
      .gap-top { margin-top:8px; }
      .rec-pill { position:fixed; top:14px; left:50%; transform:translateX(-50%); z-index:2147483647;
                  display:flex; align-items:center; gap:8px; background:#131721; color:#f8fafc;
                  border:1.5px solid #ef4444; border-radius:999px; padding:6px 14px;
                  box-shadow:0 10px 28px rgba(0,0,0,0.45); font-size:12px; max-width:92vw; }
      .rec-dot { width:9px; height:9px; border-radius:50%; background:#ef4444; display:inline-block; }
      .rec-caption { color:#cbd5e1; max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-size:11px; }
      .vu-wrap { width:56px; height:8px; background:#1e293b; border-radius:4px; overflow:hidden; }
      .vu-fill { height:100%; background:#ef4444; transition:width 60ms linear; }
    `;
  }

  function selectorFor(target) {
    if (!target || target.nodeType !== 1) return null;
    if (target.id) return `#${target.id}`;
    const tag = (target.tagName || 'el').toLowerCase();
    const cls = typeof target.className === 'string'
      ? target.className.trim().split(/\s+/).filter(Boolean).slice(0, 2).join('.')
      : '';
    return cls ? `${tag}.${cls}` : tag;
  }

  function textFor(target) {
    if (!target || target.nodeType !== 1) return null;
    const raw =
      target.getAttribute?.('aria-label') ||
      target.innerText ||
      target.value ||
      target.placeholder ||
      '';
    const trimmed = String(raw).trim().replace(/\s+/g, ' ');
    return trimmed ? trimmed.slice(0, 80) : null;
  }

  function modList(e) {
    const out = [];
    if (e.metaKey) out.push('cmd');
    if (e.ctrlKey && !e.metaKey) out.push('ctrl');
    if (e.altKey) out.push('alt');
    if (e.shiftKey) out.push('shift');
    return out;
  }

  function defineBubbleElement() {
    if (customElements.get('wingwalk-bubble')) return;

    class WingwalkBubble extends HTMLElement {
      constructor() {
        super();
        const shadow = this.attachShadow({ mode: 'closed' });
        shadowRoots.set(this, shadow);
        this.open = false;
        this.seats = [];
        this.selectedSeats = [];
        this.deliberation = 'parallel';
        this.canonicalId = null;
        this.session = null;
        this.repair = null;
        this.streamAbort = null;
        this.verified = false;
        this.mutationsEnabled = false;
        this.bridgeStatus = 'Token required';
        this.statusMessage = null;
        this.lastError = null;
        this.pendingAreaCapture = null;
        this.pendingChallenge = null;
        this.watchState = null;
        this.dictatingTarget = null;
        this.speechRec = null;
        this.askDraft = '';
        this.areaDescDraft = '';
        this.render();
      }

      disconnectedCallback() {
        if (this.watchState) {
          this.cleanupWatchHooks();
          this.watchState = null;
        }
        this.stopDictation();
        if (this.streamAbort) {
          this.streamAbort.abort();
          this.streamAbort = null;
        }
      }

      async connectWithToken(tok) {
        const cleaned = (tok || '').trim();
        if (!cleaned) {
          this.lastError = 'Session token cannot be empty.';
          this.render();
          return;
        }
        try {
          this.lastError = null;
          this.bridgeStatus = 'Verifying bridge…';
          this.render();
          await verifyBridgeIdentity(cleaned);
          sessionToken = cleaned;
          this.verified = true;
          await this.loadHealth();
        } catch (err) {
          sessionToken = '';
          this.verified = false;
          this.bridgeStatus = 'Verification failed';
          this.lastError = err && err.message ? err.message : String(err);
          this.render();
        }
      }

      async api(path, opts = {}) {
        if (!sessionToken || !this.verified) {
          throw new Error('Enter and verify your Wingwalk session token first.');
        }
        const headers = Object.assign(
          { 'Content-Type': 'application/json', Authorization: `Bearer ${sessionToken}` },
          opts.headers || {}
        );
        const res = await origFetch(`${baseUrl}${path}`, Object.assign({}, opts, { headers }));
        let data = null;
        try {
          data = await res.json();
        } catch (_) {}
        if (!res.ok && res.status !== 202) {
          const msg = (data && data.error) || `HTTP ${res.status}`;
          throw new Error(msg);
        }
        return { status: res.status, data };
      }

      async loadHealth() {
        try {
          const { data } = await this.api('/api/health');
          this.seats = data.seats || [];
          this.mutationsEnabled = Boolean(data.mutationsEnabled);
          this.selectedSeats = this.seats.filter((s) => s.enabled).map((s) => s.id);
          this.bridgeStatus = 'Bridge connected';
          this.lastError = null;
          this.render();
        } catch (err) {
          this.bridgeStatus = 'Bridge offline / unauthorized';
          this.lastError =
            err && err.message
              ? `${err.message} (check wingwalk serve at ${baseUrl})`
              : `Cannot reach ${baseUrl}`;
          this.render();
        }
      }

      async connectEvents(id) {
        if (this.streamAbort) {
          this.streamAbort.abort();
        }
        if (!sessionToken || !this.verified) return;

        const ctrl = new AbortController();
        this.streamAbort = ctrl;
        const siteQ = siteHint ? `&site=${encodeURIComponent(siteHint)}` : '';
        try {
          const res = await origFetch(
            `${baseUrl}/api/events?id=${encodeURIComponent(id)}${siteQ}`,
            {
              method: 'GET',
              headers: { Authorization: `Bearer ${sessionToken}` },
              signal: ctrl.signal,
            }
          );
          if (!res.ok || !res.body) return;
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buf = '';
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf('\n\n')) !== -1) {
              const frame = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              for (const line of frame.split('\n')) {
                if (!line.startsWith('data: ')) continue;
                try {
                  const data = JSON.parse(line.slice(6));
                  this.session = data.session || null;
                  this.repair = data.repair || null;
                  this.render();
                  if (
                    this.session &&
                    !this.session.loading &&
                    (!this.repair ||
                      ![
                        'DELIBERATING_FIX_PLAN',
                        'PATCHING_SOURCE',
                        'TESTING_AND_BUILDING',
                        'SIGNING_AND_INSTALLING',
                      ].includes(this.repair.phase))
                  ) {
                    ctrl.abort();
                    return;
                  }
                } catch (_) {}
              }
            }
          }
        } catch (_) {}
      }

      async startExplain(payload) {
        try {
          this.lastError = null;
          this.statusMessage = null;
          this.pendingChallenge = null;
          if (siteHint) payload.site = siteHint;
          const { data } = await this.api('/api/explain', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
          this.canonicalId = data.canonicalId;
          this.open = true;
          this.connectEvents(data.canonicalId);
          this.render();
        } catch (err) {
          this.lastError = err && err.message ? err.message : String(err);
          this.render();
        }
      }

      async submitProtectedMutation(endpoint, payload, actionLabel) {
        try {
          this.lastError = null;
          this.statusMessage = null;
          const body = Object.assign({}, payload, { site: siteHint });
          const { status, data } = await this.api(endpoint, {
            method: 'POST',
            body: JSON.stringify(body),
          });
          if (status === 202 && data && data.approvalRequired) {
            this.pendingChallenge = {
              endpoint,
              payload,
              challengeId: data.challengeId,
              actionLabel,
              message: data.message,
            };
            this.render();
            return null;
          }
          this.pendingChallenge = null;
          return data;
        } catch (err) {
          this.lastError = err && err.message ? err.message : String(err);
          this.render();
          return null;
        }
      }

      startSelectArea(attachToWatch = false) {
        const intoWatch = attachToWatch || Boolean(this.watchState);
        this.open = false;
        this.render();
        const overlay = document.createElement('div');
        overlay.dataset.wingwalkOverlay = '1';
        overlay.style.cssText =
          'position:fixed;inset:0;z-index:2147483647;background:rgba(8,11,18,0.45);cursor:crosshair;';
        const box = document.createElement('div');
        box.style.cssText =
          'position:fixed;border:2px solid #fbbf24;background:rgba(251,191,36,0.12);display:none;pointer-events:none;';
        overlay.appendChild(box);
        document.body.appendChild(overlay);

        let sx = 0,
          sy = 0,
          dragging = false;
        overlay.addEventListener('mousedown', (e) => {
          dragging = true;
          sx = e.clientX;
          sy = e.clientY;
          box.style.display = 'block';
          box.style.left = `${sx}px`;
          box.style.top = `${sy}px`;
          box.style.width = '0px';
          box.style.height = '0px';
        });
        overlay.addEventListener('mousemove', (e) => {
          if (!dragging) return;
          const x = Math.min(sx, e.clientX);
          const y = Math.min(sy, e.clientY);
          const w = Math.abs(e.clientX - sx);
          const h = Math.abs(e.clientY - sy);
          box.style.left = `${x}px`;
          box.style.top = `${y}px`;
          box.style.width = `${w}px`;
          box.style.height = `${h}px`;
        });
        overlay.addEventListener('mouseup', (e) => {
          overlay.remove();
          const x = Math.min(sx, e.clientX);
          const y = Math.min(sy, e.clientY);
          const w = Math.abs(e.clientX - sx);
          const h = Math.abs(e.clientY - sy);
          if (w < 12 || h < 12) {
            if (!intoWatch) {
              this.open = true;
              this.render();
            }
            return;
          }
          const targetEl = document.elementFromPoint(x + w / 2, y + h / 2);
          if (intoWatch && this.watchState) {
            const ws = this.watchState;
            const tMs = Math.max(0, Math.round(performance.now() - ws.startTime));
            const sel = selectorFor(targetEl);
            const txt = textFor(targetEl);
            ws.events.push({
              tMs,
              type: 'region_highlight',
              x: Math.round(x),
              y: Math.round(y),
              width: Math.round(w),
              height: Math.round(h),
              regionSummary: `${Math.round(w)}x${Math.round(h)} at (${Math.round(x)},${Math.round(y)})`,
              targetSelector: sel,
              targetText: txt,
            });
            ws.boxCount++;
            this.renderWatchPill();
            return;
          }
          this.areaDescDraft = '';
          this.pendingAreaCapture = {
            x: Math.round(x),
            y: Math.round(y),
            w: Math.round(w),
            h: Math.round(h),
            appContext: {
              url: window.location.href,
              tag: targetEl ? targetEl.tagName : null,
              id: targetEl ? targetEl.id : null,
              className: targetEl ? String(targetEl.className || '') : null,
              textSnippet: targetEl ? (targetEl.innerText || '').slice(0, 200) : null,
            },
          };
          this.open = true;
          this.render();
        });
      }

      render() {
        const shadow = shadowRoots.get(this);
        if (!shadow) return;
        shadow.replaceChildren();

        shadow.appendChild(el('style', { textContent: buildStyles() }));

        const fab = el('button', {
          className: 'fab',
          textContent: this.open ? `× ${label}` : `✦ ${label}`,
          onclick: () => {
            this.open = !this.open;
            this.render();
          },
        });
        shadow.appendChild(fab);

        if (!this.open) return;

        const drawer = el('div', { className: 'drawer' });

        // Header row
        drawer.appendChild(
          el('div', { className: 'row' }, [
            el('strong', { className: 'accent', textContent: 'WINGWALK' }),
            el('span', {
              className: 'muted',
              textContent: `${this.bridgeStatus} · ${this.seats.length} CLI(s)`,
            }),
            el('span', { className: 'spacer' }),
            this.verified
              ? el('button', {
                  className: `btn ${this.watchState ? 'danger' : ''}`,
                  textContent: this.watchState ? '■ Stop Watch' : '● Watch Me',
                  onclick: () => (this.watchState ? this.stopWatch() : this.startWatch(true)),
                })
              : null,
            this.verified
              ? el('button', {
                  className: 'btn',
                  textContent: 'Select Area',
                  onclick: () => this.startSelectArea(),
                })
              : null,
            el('button', {
              className: 'btn',
              title: 'Clear in-memory token and hide bubble',
              textContent: 'Lock',
              onclick: () => {
                sessionToken = '';
                this.verified = false;
                if (this.streamAbort) {
                  this.streamAbort.abort();
                  this.streamAbort = null;
                }
                this.remove();
              },
            }),
            el('button', {
              className: 'btn',
              textContent: '×',
              onclick: () => {
                this.open = false;
                this.render();
              },
            }),
          ])
        );

        // Token entry form when not verified
        if (!this.verified) {
          const tokInput = el('input', {
            type: 'password',
            placeholder: 'Paste Wingwalk session token from terminal…',
          });
          const connectBtn = el('button', {
            className: 'btn primary',
            textContent: 'Verify & Connect',
            onclick: () => this.connectWithToken(tokInput.value),
          });
          drawer.appendChild(
            el('div', { className: 'card' }, [
              el('div', {
                className: 'headline',
                textContent: 'Authenticate to Local Wingwalk Bridge',
              }),
              el('div', {
                className: 'muted',
                textContent:
                  'Token stays strictly in closure memory (never persisted to browser storage) and verifies bridge HMAC identity before sending.',
              }),
              el('div', { className: 'row gap-top' }, [tokInput, connectBtn]),
            ])
          );
        }

        // Inline area capture description form
        if (this.pendingAreaCapture) {
          const cap = this.pendingAreaCapture;
          const descInput = el('input', {
            type: 'text',
            value: this.areaDescDraft,
            placeholder: 'Describe or speak what looks wrong in this selected area…',
          });
          descInput.addEventListener('input', () => {
            this.areaDescDraft = descInput.value;
          });
          const areaMicActive = this.dictatingTarget === 'area';
          drawer.appendChild(
            el('div', { className: 'card' }, [
              el('div', {
                className: 'headline',
                textContent: `Selected Area (${cap.w}×${cap.h} at ${cap.x},${cap.y})`,
              }),
              el('div', { className: 'row gap-top' }, [
                descInput,
                el('button', {
                  className: `btn ${areaMicActive ? 'danger' : ''}`,
                  title: 'Explain this boxed region in your own words via microphone',
                  textContent: areaMicActive ? '■' : '🎙',
                  onclick: () => this.toggleDictation('area'),
                }),
                el('button', {
                  className: 'btn primary',
                  textContent: 'Inspect Area',
                  onclick: async () => {
                    const desc = (descInput.value || this.areaDescDraft).trim();
                    this.pendingAreaCapture = null;
                    this.areaDescDraft = '';
                    await this.startExplain({
                      title: 'Web Selection',
                      category: 'DOM Selection',
                      currentValue: `${cap.w}x${cap.h} at (${cap.x},${cap.y})`,
                      uiHint: desc || 'Inspect boxed webpage region',
                      userPrompt: desc || 'Inspect this webpage area and propose a fix.',
                      deliberation: this.deliberation,
                      selectedSeats: this.selectedSeats,
                      events: eventRing.slice(),
                      appContext: cap.appContext,
                    });
                  },
                }),
                el('button', {
                  className: 'btn',
                  textContent: 'Cancel',
                  onclick: () => {
                    this.pendingAreaCapture = null;
                    this.areaDescDraft = '';
                    this.render();
                  },
                }),
              ]),
            ])
          );
        }

        if (this.verified) {
          if (this.seats.length > 0) {
            const activeIds =
              this.selectedSeats.length > 0
                ? this.selectedSeats
                : this.seats.filter((s) => s.enabled).map((s) => s.id);
            drawer.appendChild(
              el(
                'div',
                { className: 'row' },
                this.seats.map((s) => {
                  const active = activeIds.includes(s.id);
                  return el('button', {
                    className: `btn ${active ? 'primary' : ''}`,
                    title: s.label || s.id,
                    textContent: s.id,
                    onclick: () => {
                      if (this.selectedSeats.includes(s.id)) {
                        if (this.selectedSeats.length > 1) {
                          this.selectedSeats = this.selectedSeats.filter((x) => x !== s.id);
                        }
                      } else {
                        this.selectedSeats = this.selectedSeats.concat([s.id]);
                      }
                      this.render();
                    },
                  });
                })
              )
            );
          }

          drawer.appendChild(
            el('div', { className: 'row' }, [
              ...['parallel', 'collaborate', 'murderboard'].map((mode) =>
                el('button', {
                  className: `btn ${this.deliberation === mode ? 'primary' : ''}`,
                  textContent: mode.charAt(0).toUpperCase() + mode.slice(1),
                  onclick: () => {
                    this.deliberation = mode;
                    this.render();
                  },
                })
              ),
            ])
          );

          const askInput = el('input', {
            type: 'text',
            value: this.askDraft,
            placeholder: 'Ask or speak a bug on this page…',
          });
          askInput.addEventListener('input', () => {
            this.askDraft = askInput.value;
          });
          const dictActive = this.dictatingTarget === 'ask';
          drawer.appendChild(
            el('div', { className: 'row' }, [
              askInput,
              el('button', {
                className: `btn ${dictActive ? 'danger' : ''}`,
                title: 'Explain it in your own words via microphone',
                textContent: dictActive ? '■' : '🎙',
                onclick: () => this.toggleDictation('ask'),
              }),
              el('button', {
                className: 'btn primary',
                textContent: 'Ask',
                onclick: async () => {
                  const text = (askInput.value || this.askDraft).trim();
                  if (!text) return;
                  this.askDraft = '';
                  await this.startExplain({
                    title: document.title || 'Web App',
                    category: 'Web',
                    currentValue: window.location.pathname,
                    uiHint: text,
                    userPrompt: text,
                    deliberation: this.deliberation,
                    selectedSeats: this.selectedSeats,
                    events: eventRing.slice(),
                    appContext: { url: window.location.href },
                  });
                },
              }),
            ])
          );
        }

        if (this.lastError) {
          drawer.appendChild(
            el('div', { className: 'card err' }, [
              document.createTextNode(this.lastError + ' '),
              this.verified
                ? el('button', {
                    className: 'btn',
                    textContent: 'Reconnect',
                    onclick: () => this.loadHealth(),
                  })
                : null,
            ])
          );
        }

        if (this.statusMessage) {
          drawer.appendChild(el('div', { className: 'card', textContent: this.statusMessage }));
        }

        if (this.pendingChallenge) {
          const ch = this.pendingChallenge;
          const codeInput = el('input', {
            type: 'text',
            placeholder: 'One-time code from wingwalk terminal…',
          });
          drawer.appendChild(
            el('div', { className: 'card warn' }, [
              el('div', {
                className: 'headline',
                textContent: `Terminal Approval Required (${ch.actionLabel})`,
              }),
              el('div', { className: 'muted', textContent: ch.message }),
              el('div', { className: 'row gap-top' }, [
                codeInput,
                el('button', {
                  className: 'btn warn',
                  textContent: 'Confirm Code',
                  onclick: async () => {
                    const code = codeInput.value.trim();
                    if (!code) return;
                    const res = await this.submitProtectedMutation(
                      ch.endpoint,
                      Object.assign({}, ch.payload, {
                        challengeId: ch.challengeId,
                        approvalCode: code,
                      }),
                      ch.actionLabel
                    );
                    if (res) {
                      if (ch.endpoint === '/api/deploy') {
                        this.statusMessage = res.deployed
                          ? 'Deploy command completed.'
                          : 'Deploy finished.';
                        this.render();
                      } else {
                        this.connectEvents(this.canonicalId);
                      }
                    }
                  },
                }),
                el('button', {
                  className: 'btn',
                  textContent: 'Cancel',
                  onclick: () => {
                    this.pendingChallenge = null;
                    this.render();
                  },
                }),
              ]),
            ])
          );
        }

        const sendCheckin = async (action, extraSecs) => {
          try {
            await this.api('/api/checkin', {
              method: 'POST',
              body: JSON.stringify({
                canonicalId: this.canonicalId,
                action,
                extraSecs,
                site: siteHint,
              }),
            });
          } catch (err) {
            this.lastError = err && err.message ? err.message : String(err);
            this.render();
          }
        };

        if (this.session && this.session.loading) {
          const liveRows = (this.session.liveSeats || []).map((st) =>
            el('div', { className: 'seat-row' }, [
              el('span', { textContent: `${st.office} (${st.seatId})` }),
              el('span', { className: 'muted', textContent: `${st.phase} · ${st.elapsedSecs}s` }),
            ])
          );
          drawer.appendChild(
            el('div', { className: 'card' }, [
              el('div', {}, [
                el('strong', {
                  textContent: `Convening ${this.deliberation} (Round ${this.session.currentRound}/${this.session.totalRounds})`,
                }),
              ]),
              this.session.idleWarning
                ? el('div', { className: 'muted gap-top', textContent: this.session.idleWarning })
                : null,
              ...liveRows,
              el('div', { className: 'row gap-top' }, [
                el('button', {
                  className: 'btn',
                  textContent: 'Keep Waiting (+3m)',
                  onclick: () => sendCheckin('extend', 180),
                }),
                el('button', {
                  className: 'btn',
                  textContent: 'Proceed',
                  onclick: () => sendCheckin('proceed'),
                }),
                el('button', {
                  className: 'btn',
                  textContent: 'Cancel',
                  onclick: () => sendCheckin('cancel'),
                }),
              ]),
            ])
          );
        }

        const diag = this.session && this.session.diagnosis;
        if (diag) {
          drawer.appendChild(
            el('div', { className: 'card' }, [
              el('div', { className: 'summary', textContent: diag.seatSummary }),
              el('div', { className: 'headline', textContent: diag.headline }),
              el('div', { className: 'muted', textContent: diag.whatHappened }),
              diag.canFix && this.mutationsEnabled && !diag.murderboardBlocked
                ? el('div', { className: 'gap-top' }, [
                    el('button', {
                      className: 'btn warn',
                      textContent: 'Approve Fix & Wingwalk',
                      onclick: () =>
                        this.submitProtectedMutation(
                          '/api/repair',
                          { canonicalId: this.canonicalId },
                          'Start Repair'
                        ),
                    }),
                  ])
                : null,
            ])
          );
        }

        const rep = this.repair;
        if (rep) {
          const warnNodes = (rep.securityWarnings || []).map((w) =>
            el('div', { className: 'card warn', textContent: `Security notice: ${w}` })
          );
          const actionRow = [];
          if (rep.phase === 'AWAITING_DIFF_APPROVAL' && this.mutationsEnabled) {
            actionRow.push(
              el('button', {
                className: 'btn warn',
                textContent: 'Approve Diff & Run Tests',
                onclick: () =>
                  this.submitProtectedMutation(
                    '/api/repair/approve',
                    {
                      canonicalId: this.canonicalId,
                      patchSha256: rep.patchSha256 || '',
                    },
                    'Approve Diff & Run Tests'
                  ),
              })
            );
            actionRow.push(
              el('button', {
                className: 'btn danger',
                textContent: 'Reject Patch',
                onclick: async () => {
                  try {
                    await this.api('/api/repair/reject', {
                      method: 'POST',
                      body: JSON.stringify({ canonicalId: this.canonicalId, site: siteHint }),
                    });
                    const siteQ = siteHint ? `&site=${encodeURIComponent(siteHint)}` : '';
                    const { data } = await this.api(
                      `/api/session?id=${encodeURIComponent(this.canonicalId)}${siteQ}`
                    );
                    this.repair = data.repair;
                    this.render();
                  } catch (err) {
                    this.lastError = err && err.message ? err.message : String(err);
                    this.render();
                  }
                },
              })
            );
          }
          if (rep.canRevert && !rep.reverted && this.mutationsEnabled) {
            actionRow.push(
              el('button', {
                className: 'btn',
                textContent: 'Undo',
                onclick: () =>
                  this.submitProtectedMutation(
                    '/api/revert',
                    { canonicalId: this.canonicalId },
                    'Undo Patch'
                  ),
              })
            );
          }
          if (rep.phase === 'COMPLETED' && this.mutationsEnabled) {
            actionRow.push(
              el('button', {
                className: 'btn primary',
                textContent: 'Deploy',
                onclick: () =>
                  this.submitProtectedMutation(
                    '/api/deploy',
                    { canonicalId: this.canonicalId },
                    'Deploy'
                  ),
              })
            );
          }

          drawer.appendChild(
            el('div', { className: 'card' }, [
              el('div', {}, [
                el('strong', { textContent: rep.phase }),
                document.createTextNode(`: ${rep.statusLine || ''}`),
              ]),
              ...warnNodes,
              rep.patchDiff ? el('pre', { className: 'diff', textContent: rep.patchDiff }) : null,
              actionRow.length > 0 ? el('div', { className: 'row gap-top' }, actionRow) : null,
            ])
          );
        }

        shadow.appendChild(drawer);
      }

      toggleDictation(target) {
        if (this.dictatingTarget === target) {
          this.stopDictation();
          this.render();
          return;
        }
        this.stopDictation();
        const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (!SR) {
          this.lastError =
            'Browser SpeechRecognition is unavailable; use Chrome/Safari or Watch Me.';
          this.render();
          return;
        }
        const rec = new SR();
        rec.continuous = true;
        rec.interimResults = true;
        rec.lang = navigator.language || 'en-US';
        rec.onresult = (ev) => {
          let finalAdd = '';
          let interim = '';
          for (let i = ev.resultIndex; i < ev.results.length; i++) {
            const r = ev.results[i];
            if (r.isFinal) {
              finalAdd += r[0].transcript + ' ';
            } else {
              interim += r[0].transcript;
            }
          }
          if (finalAdd.trim()) {
            const added = finalAdd.trim();
            if (target === 'area') {
              this.areaDescDraft = (this.areaDescDraft ? this.areaDescDraft.trim() + ' ' : '') + added;
            } else {
              this.askDraft = (this.askDraft ? this.askDraft.trim() + ' ' : '') + added;
            }
            this.statusMessage = null;
            this.render();
          } else if (interim) {
            this.statusMessage = `Listening: "${interim}"`;
            this.render();
          }
        };
        rec.onerror = (ev) => {
          this.lastError = `Speech recognition error: ${ev.error}`;
          this.dictatingTarget = null;
          this.speechRec = null;
          this.render();
        };
        rec.onend = () => {
          if (this.dictatingTarget === target) {
            this.dictatingTarget = null;
            this.speechRec = null;
            this.render();
          }
        };
        try {
          rec.start();
          this.speechRec = rec;
          this.dictatingTarget = target;
          this.statusMessage = 'Listening… click ■ when done.';
        } catch (err) {
          this.lastError = err && err.message ? err.message : String(err);
        }
        this.render();
      }

      stopDictation() {
        if (this.speechRec) {
          try {
            this.speechRec.stop();
          } catch (_) {}
          this.speechRec = null;
        }
        this.dictatingTarget = null;
      }

      startWatch(withMic) {
        if (this.watchState) return;
        this.stopDictation();
        this.open = false;
        this.lastError = null;
        this.statusMessage = null;

        const host = this;
        const startTime = performance.now();
        const ws = {
          startTime,
          events: [],
          frameDtsMs: [],
          voiceSegments: [],
          interimCaption: '',
          micActive: false,
          vuLevel: 0,
          actionCount: 0,
          responseCount: 0,
          boxCount: 0,
          pathSamples: [],
          lastMoveTime: 0,
          lastPos: null,
          dwellTimer: null,
          dragStart: null,
          lastRoute: window.location.pathname + window.location.search + window.location.hash,
          cleanups: [],
          rafId: null,
          pillTimer: null,
          speechRec: null,
          audioCtx: null,
          mediaStream: null,
        };

        const tNow = () => Math.max(0, Math.round(performance.now() - ws.startTime));
        const pushEv = (kind) => {
          const tMs = tNow();
          ws.events.push(Object.assign({ tMs }, kind));
          if (
            ['pointer_click', 'pointer_drag', 'key_press', 'text_input', 'scroll'].includes(
              kind.type
            )
          ) {
            ws.actionCount++;
          } else if (
            [
              'dom_mutation',
              'network_call',
              'app_log',
              'layout_shift',
              'long_task',
              'route_change',
              'frame_spike',
            ].includes(kind.type)
          ) {
            ws.responseCount++;
          }
        };
        const isOwnEvent = (e) =>
          typeof e.composedPath === 'function' &&
          e.composedPath().some(
            (n) => n === host || (n && n.dataset && n.dataset.wingwalkOverlay === '1')
          );

        const flushPath = () => {
          if (ws.pathSamples.length < 2) return;
          const samples = ws.pathSamples.splice(0);
          let dist = 0;
          let maxVel = 0;
          for (let i = 1; i < samples.length; i++) {
            const dt = Math.max(0.001, (samples[i][0] - samples[i - 1][0]) / 1000);
            const d = Math.hypot(samples[i][1] - samples[i - 1][1], samples[i][2] - samples[i - 1][2]);
            dist += d;
            maxVel = Math.max(maxVel, d / dt);
          }
          const totalDt = Math.max(
            0.001,
            (samples[samples.length - 1][0] - samples[0][0]) / 1000
          );
          pushEv({
            type: 'pointer_path',
            samples,
            totalDistancePx: dist,
            avgVelocityPxS: dist / totalDt,
            maxVelocityPxS: maxVel,
          });
        };

        const addListener = (target, name, fn, opts) => {
          target.addEventListener(name, fn, opts);
          ws.cleanups.push(() => target.removeEventListener(name, fn, opts));
        };

        addListener(
          document,
          'mousedown',
          (e) => {
            if (isOwnEvent(e)) return;
            ws.dragStart = { t: tNow(), x: e.clientX, y: e.clientY, target: e.target };
          },
          true
        );

        addListener(
          document,
          'mouseup',
          (e) => {
            if (isOwnEvent(e) || !ws.dragStart) return;
            const d = ws.dragStart;
            ws.dragStart = null;
            const dist = Math.hypot(e.clientX - d.x, e.clientY - d.y);
            if (dist >= 10) {
              pushEv({
                type: 'pointer_drag',
                x0: d.x,
                y0: d.y,
                x1: e.clientX,
                y1: e.clientY,
                distancePx: dist,
                durationMs: Math.max(1, tNow() - d.t),
                targetText: textFor(d.target),
              });
            }
          },
          true
        );

        addListener(
          document,
          'click',
          (e) => {
            if (isOwnEvent(e)) return;
            flushPath();
            pushEv({
              type: 'pointer_click',
              x: e.clientX,
              y: e.clientY,
              button: e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left',
              modifiers: modList(e),
              targetText: textFor(e.target),
              targetSelector: selectorFor(e.target),
              doubleClick: e.detail >= 2,
            });
          },
          true
        );

        addListener(
          document,
          'mousemove',
          (e) => {
            if (isOwnEvent(e)) return;
            const t = tNow();
            if (
              !ws.lastPos ||
              Math.hypot(e.clientX - ws.lastPos.x, e.clientY - ws.lastPos.y) >= 14 ||
              t - ws.lastMoveTime >= 120
            ) {
              ws.lastPos = { x: e.clientX, y: e.clientY, target: e.target };
              ws.lastMoveTime = t;
              ws.pathSamples.push([t, e.clientX, e.clientY]);
              if (ws.pathSamples.length >= 18) flushPath();
              clearTimeout(ws.dwellTimer);
              ws.dwellTimer = setTimeout(() => {
                if (this.watchState === ws && ws.lastPos) {
                  pushEv({
                    type: 'pointer_dwell',
                    x: ws.lastPos.x,
                    y: ws.lastPos.y,
                    dwellMs: 450,
                    targetText: textFor(ws.lastPos.target),
                  });
                }
              }, 450);
            }
          },
          true
        );

        addListener(
          document,
          'keydown',
          (e) => {
            if (isOwnEvent(e)) return;
            pushEv({
              type: 'key_press',
              key: e.key,
              modifiers: modList(e),
              repeat: Boolean(e.repeat),
            });
          },
          true
        );

        addListener(
          document,
          'input',
          (e) => {
            if (isOwnEvent(e)) return;
            const val = e.target && e.target.type === 'password' ? '***' : e.target?.value || '';
            pushEv({
              type: 'text_input',
              text: String(val).slice(-80),
              targetHint: selectorFor(e.target),
            });
          },
          true
        );

        let lastScrollT = 0;
        addListener(
          window,
          'scroll',
          () => {
            const t = tNow();
            if (t - lastScrollT < 120) return;
            lastScrollT = t;
            pushEv({ type: 'scroll', dx: window.scrollX, dy: window.scrollY, x: 0, y: 0 });
          },
          true
        );

        addListener(window, 'resize', () => {
          pushEv({
            type: 'viewport_resize',
            width: window.innerWidth,
            height: window.innerHeight,
            scaleFactor: window.devicePixelRatio || 1,
          });
        });

        // DOM MutationObserver batched per rAF
        let mutAcc = { added: 0, removed: 0, attr: 0, text: 0 };
        let mutScheduled = false;
        const mutObs = new MutationObserver((records) => {
          for (const m of records) {
            if (host.contains(m.target)) continue;
            mutAcc.added += m.addedNodes.length;
            mutAcc.removed += m.removedNodes.length;
            if (m.type === 'attributes') mutAcc.attr++;
            if (m.type === 'characterData') mutAcc.text++;
          }
          if (!mutScheduled) {
            mutScheduled = true;
            requestAnimationFrame(() => {
              mutScheduled = false;
              if (mutAcc.added + mutAcc.removed + mutAcc.attr + mutAcc.text > 0) {
                pushEv({
                  type: 'dom_mutation',
                  addedNodes: mutAcc.added,
                  removedNodes: mutAcc.removed,
                  attrChanges: mutAcc.attr,
                  textChanges: mutAcc.text,
                  summary: `+${mutAcc.added}/-${mutAcc.removed} nodes`,
                });
                mutAcc = { added: 0, removed: 0, attr: 0, text: 0 };
              }
            });
          }
        });
        if (document.body) {
          mutObs.observe(document.body, {
            childList: true,
            subtree: true,
            attributes: true,
            characterData: true,
          });
          ws.cleanups.push(() => mutObs.disconnect());
        }

        // Network (fetch + XHR) instrumentation during Watch Me
        const prevFetch = window.fetch;
        window.fetch = async function (...args) {
          const url = String(args[0] && args[0].url ? args[0].url : args[0] || '');
          if (url.startsWith(baseUrl)) return prevFetch.apply(this, args);
          const method = (args[1] && args[1].method) || 'GET';
          const t0 = performance.now();
          try {
            const res = await prevFetch.apply(this, args);
            pushEv({
              type: 'network_call',
              method: method.toUpperCase(),
              url: url.slice(0, 200),
              status: res.status,
              durationMs: Math.round(performance.now() - t0),
              ok: res.ok,
              reqBytes: 0,
              respBytes: Number(res.headers.get('content-length') || 0),
              errorSnippet: res.ok ? null : res.statusText || null,
            });
            return res;
          } catch (err) {
            pushEv({
              type: 'network_call',
              method: method.toUpperCase(),
              url: url.slice(0, 200),
              status: 0,
              durationMs: Math.round(performance.now() - t0),
              ok: false,
              reqBytes: 0,
              respBytes: 0,
              errorSnippet: String(err).slice(0, 120),
            });
            throw err;
          }
        };
        ws.cleanups.push(() => {
          window.fetch = prevFetch;
        });

        const origOpen = XMLHttpRequest.prototype.open;
        const origSend = XMLHttpRequest.prototype.send;
        XMLHttpRequest.prototype.open = function (method, url) {
          this.__wwMethod = String(method || 'GET').toUpperCase();
          this.__wwUrl = String(url || '');
          return origOpen.apply(this, arguments);
        };
        XMLHttpRequest.prototype.send = function () {
          if (this.__wwUrl && !this.__wwUrl.startsWith(baseUrl)) {
            const t0 = performance.now();
            this.addEventListener('loadend', () => {
              pushEv({
                type: 'network_call',
                method: this.__wwMethod || 'GET',
                url: this.__wwUrl.slice(0, 200),
                status: this.status || 0,
                durationMs: Math.round(performance.now() - t0),
                ok: this.status >= 200 && this.status < 400,
                reqBytes: 0,
                respBytes: (this.responseText || '').length,
                errorSnippet: this.status >= 400 ? this.statusText || null : null,
              });
            });
          }
          return origSend.apply(this, arguments);
        };
        ws.cleanups.push(() => {
          XMLHttpRequest.prototype.open = origOpen;
          XMLHttpRequest.prototype.send = origSend;
        });

        // Console / error logs
        const prevWarn = console.warn;
        const prevErr = console.error;
        console.warn = function (...args) {
          pushEv({ type: 'app_log', level: 'warn', source: 'console.warn', message: args.map(String).join(' ').slice(0, 240) });
          return prevWarn.apply(this, args);
        };
        console.error = function (...args) {
          pushEv({ type: 'app_log', level: 'error', source: 'console.error', message: args.map(String).join(' ').slice(0, 240) });
          return prevErr.apply(this, args);
        };
        ws.cleanups.push(() => {
          console.warn = prevWarn;
          console.error = prevErr;
        });
        addListener(window, 'error', (e) => {
          pushEv({ type: 'app_log', level: 'error', source: 'window.onerror', message: String(e.message || e).slice(0, 240) });
        });
        addListener(window, 'unhandledrejection', (e) => {
          pushEv({ type: 'app_log', level: 'error', source: 'unhandledrejection', message: String(e.reason || e).slice(0, 240) });
        });

        // PerformanceObserver (longtask + layout-shift)
        if (typeof PerformanceObserver === 'function') {
          try {
            const po = new PerformanceObserver((list) => {
              for (const entry of list.getEntries()) {
                if (entry.entryType === 'layout-shift' && !entry.hadRecentInput) {
                  pushEv({ type: 'layout_shift', value: entry.value, sources: [] });
                } else if (entry.entryType === 'longtask') {
                  pushEv({ type: 'long_task', durationMs: entry.duration, name: entry.name || 'longtask' });
                }
              }
            });
            try { po.observe({ type: 'layout-shift', buffered: false }); } catch (_) {}
            try { po.observe({ type: 'longtask', buffered: false }); } catch (_) {}
            ws.cleanups.push(() => po.disconnect());
          } catch (_) {}
        }

        // Route change tracking
        const checkRoute = () => {
          const next = window.location.pathname + window.location.search + window.location.hash;
          if (next !== ws.lastRoute) {
            pushEv({ type: 'route_change', from: ws.lastRoute, to: next });
            ws.lastRoute = next;
          }
        };
        const origPush = history.pushState;
        const origReplace = history.replaceState;
        history.pushState = function () {
          const r = origPush.apply(this, arguments);
          checkRoute();
          return r;
        };
        history.replaceState = function () {
          const r = origReplace.apply(this, arguments);
          checkRoute();
          return r;
        };
        ws.cleanups.push(() => {
          history.pushState = origPush;
          history.replaceState = origReplace;
        });
        addListener(window, 'popstate', checkRoute);
        addListener(window, 'hashchange', checkRoute);

        // rAF frame timing loop
        let lastFrame = performance.now();
        const tickFrame = (now) => {
          if (this.watchState !== ws) return;
          const dt = now - lastFrame;
          lastFrame = now;
          if (dt > 0 && dt < 2000) {
            ws.frameDtsMs.push(dt);
            if (dt >= 33.3) {
              pushEv({
                type: 'frame_spike',
                dtMs: dt,
                fps: Math.min(240, 1000 / dt),
                severity: dt >= 100 ? 'freeze' : 'jank',
              });
            }
          }
          ws.rafId = requestAnimationFrame(tickFrame);
        };
        ws.rafId = requestAnimationFrame(tickFrame);

        this.watchState = ws;
        if (withMic) {
          this.startWatchMic(ws);
        }
        ws.pillTimer = setInterval(() => this.renderWatchPill(), 120);
        this.render();
        this.renderWatchPill();
      }

      startWatchMic(ws) {
        const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (SR) {
          const rec = new SR();
          rec.continuous = true;
          rec.interimResults = true;
          rec.lang = navigator.language || 'en-US';
          let segStartMs = Math.max(0, Math.round(performance.now() - ws.startTime));
          rec.onresult = (ev) => {
            const nowMs = Math.max(0, Math.round(performance.now() - ws.startTime));
            let interim = '';
            for (let i = ev.resultIndex; i < ev.results.length; i++) {
              const r = ev.results[i];
              const txt = String(r[0].transcript || '').trim();
              if (!txt) continue;
              if (r.isFinal) {
                ws.voiceSegments.push({
                  startMs: segStartMs,
                  endMs: Math.max(segStartMs, nowMs),
                  text: txt,
                  confidence: typeof r[0].confidence === 'number' ? r[0].confidence : null,
                  isFinal: true,
                });
                segStartMs = nowMs;
                ws.interimCaption = txt;
              } else {
                interim += txt + ' ';
              }
            }
            if (interim.trim()) ws.interimCaption = interim.trim();
            this.renderWatchPill();
          };
          rec.onend = () => {
            if (this.watchState === ws && ws.micActive) {
              try { rec.start(); } catch (_) {}
            }
          };
          try {
            rec.start();
            ws.speechRec = rec;
            ws.micActive = true;
          } catch (_) {}
        }

        if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
          navigator.mediaDevices
            .getUserMedia({ audio: true })
            .then((stream) => {
              if (this.watchState !== ws) {
                stream.getTracks().forEach((t) => t.stop());
                return;
              }
              ws.mediaStream = stream;
              ws.micActive = true;
              const AC = window.AudioContext || window.webkitAudioContext;
              if (AC) {
                const ac = new AC();
                ws.audioCtx = ac;
                const src = ac.createMediaStreamSource(stream);
                const analyser = ac.createAnalyser();
                analyser.fftSize = 64;
                src.connect(analyser);
                const data = new Uint8Array(analyser.frequencyBinCount);
                const sampleVu = () => {
                  if (this.watchState !== ws || !ws.micActive) return;
                  analyser.getByteFrequencyData(data);
                  let sum = 0;
                  for (let i = 0; i < data.length; i++) sum += data[i];
                  ws.vuLevel = Math.min(100, Math.round((sum / Math.max(1, data.length)) / 1.4));
                  requestAnimationFrame(sampleVu);
                };
                sampleVu();
              }
            })
            .catch(() => {});
        }
      }

      stopWatchMic(ws) {
        ws.micActive = false;
        ws.vuLevel = 0;
        if (ws.speechRec) {
          try { ws.speechRec.stop(); } catch (_) {}
          ws.speechRec = null;
        }
        if (ws.mediaStream) {
          ws.mediaStream.getTracks().forEach((t) => t.stop());
          ws.mediaStream = null;
        }
        if (ws.audioCtx) {
          try { ws.audioCtx.close(); } catch (_) {}
          ws.audioCtx = null;
        }
      }

      cleanupWatchHooks() {
        const ws = this.watchState;
        if (!ws) return;
        clearTimeout(ws.dwellTimer);
        clearInterval(ws.pillTimer);
        if (ws.rafId) cancelAnimationFrame(ws.rafId);
        this.stopWatchMic(ws);
        for (const fn of ws.cleanups) {
          try { fn(); } catch (_) {}
        }
        ws.cleanups = [];
      }

      renderWatchPill() {
        const shadow = shadowRoots.get(this);
        if (!shadow) return;
        const old = shadow.getElementById('ww-rec-pill');
        if (old) old.remove();
        const ws = this.watchState;
        if (!ws) return;

        const sec = ((performance.now() - ws.startTime) / 1000).toFixed(1);
        const pill = el('div', { id: 'ww-rec-pill', className: 'rec-pill' }, [
          el('span', { className: 'rec-dot' }),
          el('strong', { textContent: `REC ${sec}s` }),
          el('span', {
            className: 'muted',
            textContent: `${ws.actionCount} act · ${ws.responseCount} resp${ws.boxCount > 0 ? ` · ${ws.boxCount} box` : ''}`,
          }),
          ws.micActive
            ? el('div', { className: 'vu-wrap' }, [
                (() => {
                  const fill = el('div', { className: 'vu-fill' });
                  fill.style.width = `${Math.max(8, ws.vuLevel)}%`;
                  return fill;
                })(),
              ])
            : null,
          ws.interimCaption
            ? el('span', { className: 'rec-caption', textContent: `"${ws.interimCaption}"` })
            : null,
          el('button', {
            className: 'btn',
            textContent: ws.micActive ? '🎙 Mute' : '🎙 Mic',
            onclick: () => (ws.micActive ? this.stopWatchMic(ws) : this.startWatchMic(ws)),
          }),
          el('button', {
            className: 'btn',
            title: 'Draw a bounded box around a UI bug while keeping Watch Me & Mic running',
            textContent: 'Box',
            onclick: () => this.startSelectArea(true),
          }),
          el('button', {
            className: 'btn danger',
            textContent: '■ Stop & Analyze',
            onclick: () => this.stopWatch(),
          }),
        ]);
        shadow.appendChild(pill);
      }

      async stopWatch() {
        const ws = this.watchState;
        if (!ws) return;
        this.cleanupWatchHooks();
        this.watchState = null;

        const shadow = shadowRoots.get(this);
        if (shadow) {
          const old = shadow.getElementById('ww-rec-pill');
          if (old) old.remove();
        }

        const durationMs = Math.max(1, Math.round(performance.now() - ws.startTime));
        const transcript = ws.voiceSegments.map((s) => s.text).join(' ').trim();
        this.open = true;
        this.statusMessage = 'Uploading Watch Me recording to AI Council…';
        this.render();

        try {
          const { data } = await this.api('/api/watch', {
            method: 'POST',
            body: JSON.stringify({
              title: `Watch Me · ${document.title || window.location.pathname}`,
              surface: 'web',
              target: window.location.href,
              viewportW: window.innerWidth,
              viewportH: window.innerHeight,
              scaleFactor: window.devicePixelRatio || 1,
              durationMs,
              events: ws.events,
              frameDtsMs: ws.frameDtsMs,
              voiceSegments: ws.voiceSegments,
              transcript: transcript || null,
              deliberation: this.deliberation,
              selectedSeats: this.selectedSeats,
              appContext: { url: window.location.href, title: document.title },
              site: siteHint,
            }),
          });
          this.canonicalId = data.canonicalId;
          this.statusMessage = `Recorded ${data.summary}`;
          this.connectEvents(data.canonicalId);
          this.render();
        } catch (err) {
          this.statusMessage = null;
          this.lastError = err && err.message ? err.message : String(err);
          this.render();
        }
      }
    }

    customElements.define('wingwalk-bubble', WingwalkBubble);
  }

  function mountWidget() {
    if (document.querySelector('wingwalk-bubble')) return;
    const host = document.createElement('wingwalk-bubble');
    document.body.appendChild(host);
  }

  function activate() {
    installInterceptors();
    defineBubbleElement();
    if (document.body) {
      mountWidget();
    } else if (document.readyState === 'loading') {
      window.addEventListener('DOMContentLoaded', mountWidget);
    } else {
      mountWidget();
    }
  }

  window.addEventListener('keydown', (e) => {
    if (e.altKey && e.shiftKey && e.key.toLowerCase() === 'w') {
      const existing = document.querySelector('wingwalk-bubble');
      if (existing) {
        existing.open = !existing.open;
        existing.render();
        return;
      }
      activate();
      const created = document.querySelector('wingwalk-bubble');
      if (created) {
        created.open = true;
        created.render();
      }
    }
  });

  if (!dormant) {
    activate();
  }
})();
