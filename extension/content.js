(() => {
  if (window.__wingwalkExtToggle) {
    window.__wingwalkExtToggle();
    return;
  }

  function bgCall(type, payload) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type, payload }, (resp) => {
        if (chrome.runtime.lastError) {
          reject(new Error(chrome.runtime.lastError.message));
          return;
        }
        if (!resp || !resp.ok) {
          reject(new Error((resp && resp.error) || 'Could not reach Wingwalk desktop app.'));
          return;
        }
        resolve(resp.result);
      });
    });
  }

  const eventRing = [];
  function pushEvent(level, source, message) {
    eventRing.push({
      timestampMs: Date.now(),
      level,
      source,
      message: String(message).slice(0, 300),
    });
    if (eventRing.length > 50) eventRing.shift();
  }

  const origErr = console.error;
  console.error = function (...args) {
    pushEvent('error', 'console.error', args.map(String).join(' '));
    return origErr.apply(this, args);
  };
  window.addEventListener('error', (e) => pushEvent('error', 'window.onerror', e.message));
  window.addEventListener('unhandledrejection', (e) =>
    pushEvent('error', 'unhandledrejection', e.reason)
  );

  const host = document.createElement('div');
  host.setAttribute('data-wingwalk-ext', '1');
  const shadow = host.attachShadow({ mode: 'closed' });
  document.documentElement.appendChild(host);

  const state = {
    open: true,
    unlocked: false,
    seats: [],
    selectedSeats: [],
    deliberation: 'parallel',
    site: null,
    canonicalId: null,
    session: null,
    repair: null,
    statusMessage: null,
    lastError: null,
    pendingAreaCapture: null,
    port: null,
    pingTimer: null,
  };

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null) continue;
        if (k === 'className') node.className = v;
        else if (k === 'textContent') node.textContent = v;
        else if (k === 'onclick') node.onclick = v;
        else if (k === 'id') node.id = v;
        else if (k === 'type') node.type = v;
        else if (k === 'value') node.value = v;
        else if (k === 'placeholder') node.placeholder = v;
        else if (k === 'style') node.setAttribute('style', v);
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

  function connectPort(canonicalId) {
    if (state.pingTimer) {
      clearInterval(state.pingTimer);
      state.pingTimer = null;
    }
    if (state.port) {
      try {
        state.port.disconnect();
      } catch (_) {}
      state.port = null;
    }
    const port = chrome.runtime.connect({ name: 'wingwalk-sse' });
    state.port = port;
    port.onMessage.addListener((msg) => {
      if (!msg) return;
      if (msg.type === 'SSE_UPDATE' && msg.data) {
        state.session = msg.data.session || null;
        state.repair = msg.data.repair || null;
        render();
      } else if (msg.type === 'SSE_ERROR') {
        state.lastError = msg.error;
        render();
      }
    });
    port.postMessage({ action: 'SUBSCRIBE', canonicalId });
    state.pingTimer = setInterval(() => {
      bgCall('PING', {}).catch(() => {});
    }, 15_000);
  }

  async function refreshStatus() {
    try {
      const info = await bgCall('GET_STATUS', {});
      state.unlocked = !!info.unlocked;
      state.seats = info.seats || [];
      if (state.selectedSeats.length === 0) {
        state.selectedSeats = state.seats.filter((s) => s.enabled).map((s) => s.id);
      }
      state.site = info.site || null;
      state.lastError = info.unlocked ? null : info.error || null;
    } catch (err) {
      state.lastError = err.message;
    }
    render();
  }

  function startSelectArea() {
    state.open = false;
    render();

    const overlay = document.createElement('div');
    overlay.style.cssText =
      'position:fixed;inset:0;z-index:2147483647;background:rgba(8,11,18,0.45);cursor:crosshair;';
    const banner = document.createElement('div');
    banner.textContent = 'Drag a box around what looks wrong (press Esc to cancel)';
    banner.style.cssText =
      'position:fixed;top:16px;left:50%;transform:translateX(-50%);background:#0f172a;color:#f8fafc;padding:8px 14px;border-radius:999px;border:1px solid #3b82f6;font:600 13px system-ui,sans-serif;pointer-events:none;';
    const box = document.createElement('div');
    box.style.cssText =
      'position:fixed;border:2px solid #fbbf24;background:rgba(251,191,36,0.12);display:none;pointer-events:none;';
    overlay.appendChild(box);
    overlay.appendChild(banner);
    document.body.appendChild(overlay);

    let sx = 0;
    let sy = 0;
    let dragging = false;

    const cleanup = () => {
      window.removeEventListener('keydown', onKey);
      overlay.remove();
    };
    const onKey = (e) => {
      if (e.key === 'Escape') {
        cleanup();
        state.open = true;
        render();
      }
    };
    window.addEventListener('keydown', onKey);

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
      box.style.left = `${Math.min(sx, e.clientX)}px`;
      box.style.top = `${Math.min(sy, e.clientY)}px`;
      box.style.width = `${Math.abs(e.clientX - sx)}px`;
      box.style.height = `${Math.abs(e.clientY - sy)}px`;
    });
    overlay.addEventListener('mouseup', (e) => {
      const x = Math.min(sx, e.clientX);
      const y = Math.min(sy, e.clientY);
      const w = Math.abs(e.clientX - sx);
      const h = Math.abs(e.clientY - sy);
      cleanup();
      if (w < 12 || h < 12) {
        state.open = true;
        render();
        return;
      }
      const targetEl = document.elementFromPoint(x + w / 2, y + h / 2);
      state.pendingAreaCapture = {
        x,
        y,
        w,
        h,
        scaleFactor: window.devicePixelRatio || 1,
        appContext: {
          url: window.location.href,
          tag: targetEl ? targetEl.tagName : null,
          id: targetEl ? targetEl.id : null,
          className: targetEl ? String(targetEl.className || '') : null,
          textSnippet: targetEl ? (targetEl.innerText || '').slice(0, 200) : null,
        },
      };
      state.open = true;
      render();
    });
  }

  async function submitPendingAreaCapture(desc) {
    const cap = state.pendingAreaCapture;
    if (!cap) return;
    state.pendingAreaCapture = null;
    host.style.display = 'none';
    await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 60)));
    try {
      state.lastError = null;
      const res = await bgCall('CAPTURE_AND_EXPLAIN', {
        title: 'Visual Problem Report',
        uiHint: desc || 'Inspect boxed webpage region',
        userPrompt: desc || 'Inspect this boxed region and propose a fix.',
        deliberation: state.deliberation,
        selectedSeats: state.selectedSeats,
        events: eventRing.slice(),
        selectionRect: {
          xPt: cap.x,
          yPt: cap.y,
          widthPt: cap.w,
          heightPt: cap.h,
          scaleFactor: cap.scaleFactor,
        },
        appContext: cap.appContext,
      });
      state.canonicalId = res.canonicalId;
      state.repair = null;
      state.open = true;
      connectPort(res.canonicalId);
    } catch (err) {
      state.lastError = err.message;
      state.open = true;
    } finally {
      host.style.display = '';
      render();
    }
  }

  function stepBannerNode(diag, rep) {
    const step = rep ? (rep.phase === 'COMPLETED' ? 3 : 2) : diag ? 2 : 1;
    const items = [
      [1, 'Understand'],
      [2, 'Review Fix'],
      [3, 'Done'],
    ].map(([n, text]) =>
      el('span', {
        className: `step ${step >= n ? 'active' : ''}`,
        textContent: `${n}. ${text}`,
      })
    );
    return el('div', { className: 'steps' }, items);
  }

  const EXT_CSS = `
    :host { all: initial; font-family: system-ui, -apple-system, sans-serif; color: #f8fafc; }
    .fab { position:fixed; bottom:18px; right:18px; z-index:2147483646; background:#0f172a; color:#f8fafc;
           border:1.5px solid #3b82f6; border-radius:999px; min-height:38px; min-width:38px; padding:8px 16px;
           font-size:13px; font-weight:700; cursor:pointer; box-shadow:0 8px 24px rgba(0,0,0,0.35); }
    .drawer { position:fixed; bottom:70px; right:18px; z-index:2147483646; width:430px; max-width:calc(100vw - 32px);
              max-height:78vh; overflow:auto; background:#131721; color:#f8fafc;
              border:1px solid #323d54; border-radius:14px; padding:14px;
              box-shadow:0 16px 40px rgba(0,0,0,0.45); font-size:12.5px; line-height:1.45; }
    .row { display:flex; gap:6px; align-items:center; flex-wrap:wrap; margin-bottom:8px; }
    .btn { background:#1e293b; color:#f8fafc; border:1px solid #475569; border-radius:7px;
           min-height:30px; min-width:30px; padding:5px 10px; font-size:11.5px; cursor:pointer; }
    .btn.primary { background:#2563eb; border-color:#3b82f6; color:#ffffff; font-weight:700; }
    .btn.warn { background:#b45309; border-color:#d97706; color:#ffffff; font-weight:700; }
    .card { background:#1a202e; border:1px solid #323d54; border-radius:9px; padding:10px; margin:8px 0; }
    .card.err { border-color:#ef4444; background:#2a161b; color:#fecaca; }
    .diff { font-family:ui-monospace,monospace; font-size:10.5px; white-space:pre-wrap; background:#0b0e15; padding:8px; border-radius:6px; overflow:auto; max-height:200px; }
    input { flex:1; min-width:160px; box-sizing:border-box; background:#0b0e15; color:#f8fafc; border:1px solid #475569; border-radius:7px; padding:7px 9px; min-height:30px; }
    .accent { color:#60a5fa; font-weight:700; }
    .muted { color:#cbd5e1; font-size:11.5px; }
    .spacer { flex:1; }
    .seat-row { display:flex; justify-content:space-between; font-size:11.5px; margin-top:4px; }
    .gap-top { margin-top:8px; }
    .steps { display:flex; gap:6px; margin-bottom:8px; font-size:11px; }
    .step { padding:2px 8px; border-radius:999px; background:#0f172a; border:1px solid #334155; color:#94a3b8; }
    .step.active { border-color:#3b82f6; color:#f8fafc; background:#1e3a8a; font-weight:700; }
    details summary { cursor:pointer; color:#93c5fd; font-size:11.5px; margin-top:8px; }
  `;

  function render() {
    shadow.replaceChildren();
    shadow.appendChild(el('style', { textContent: EXT_CSS }));

    shadow.appendChild(
      el('button', {
        id: 'fab',
        className: 'fab',
        textContent: state.open ? '× Close' : '✦ Help & Fix',
        onclick: () => {
          state.open = !state.open;
          render();
        },
      })
    );

    if (!state.open) return;

    const diag = state.session && state.session.diagnosis;
    const rep = state.repair;
    const liveSeats = (state.session && state.session.liveSeats) || [];

    const modeHint =
      state.deliberation === 'parallel'
        ? 'Fast — quick answer from your selected helpers.'
        : state.deliberation === 'collaborate'
        ? 'Team Review — helpers compare notes and refine a shared fix.'
        : 'Deep Check — helpers stress-test edge cases before allowing changes.';

    const drawer = el('div', { className: 'drawer' });

    // Header
    drawer.appendChild(
      el('div', { className: 'row' }, [
        el('strong', { className: 'accent', textContent: 'WINGWALK' }),
        el('span', { className: 'muted', textContent: state.unlocked ? 'Unlocked' : 'Locked' }),
        el('span', { className: 'spacer' }),
        el('button', {
          id: 'selArea',
          className: 'btn primary',
          textContent: 'Point at Problem',
          onclick: startSelectArea,
        }),
        el('button', {
          id: 'lockBtn',
          className: 'btn',
          textContent: state.unlocked ? 'Lock' : 'Unlock',
          onclick: async () => {
            try {
              if (state.unlocked) {
                await bgCall('LOCK', {});
                state.unlocked = false;
                state.seats = [];
              } else {
                await bgCall('UNLOCK', {});
                await refreshStatus();
              }
            } catch (err) {
              state.lastError = err.message;
            }
            render();
          },
        }),
        el('button', {
          id: 'closeBtn',
          className: 'btn',
          textContent: '×',
          onclick: () => {
            state.open = false;
            render();
          },
        }),
      ])
    );

    if (state.session || rep) {
      drawer.appendChild(stepBannerNode(diag, rep));
    }

    // Inline area capture description form (replaces blocking window.prompt)
    if (state.pendingAreaCapture) {
      const cap = state.pendingAreaCapture;
      const areaInput = el('input', {
        id: 'areaDescInput',
        type: 'text',
        placeholder: 'Briefly describe what looks wrong here (optional)…',
      });
      drawer.appendChild(
        el('div', { className: 'card' }, [
          el('div', {
            style: 'font-weight:700;margin-bottom:4px',
            textContent: `Selected Area (${Math.round(cap.w)}×${Math.round(cap.h)})`,
          }),
          el('div', { className: 'row gap-top' }, [
            areaInput,
            el('button', {
              className: 'btn primary',
              textContent: 'Inspect Area',
              onclick: () => submitPendingAreaCapture(areaInput.value.trim()),
            }),
            el('button', {
              className: 'btn',
              textContent: 'Cancel',
              onclick: () => {
                state.pendingAreaCapture = null;
                render();
              },
            }),
          ]),
        ])
      );
    }

    // Mode buttons
    const modeDefs = [
      ['parallel', 'Fast'],
      ['collaborate', 'Team Review'],
      ['murderboard', 'Deep Check'],
    ];
    drawer.appendChild(
      el(
        'div',
        { className: 'row' },
        modeDefs.map(([mode, label]) =>
          el('button', {
            className: `btn ${state.deliberation === mode ? 'primary' : ''}`,
            textContent: label,
            onclick: () => {
              state.deliberation = mode;
              render();
            },
          })
        )
      )
    );
    drawer.appendChild(
      el('div', {
        className: 'muted',
        style: 'margin-bottom:8px;',
        textContent: modeHint,
      })
    );

    if (state.seats.length > 0) {
      drawer.appendChild(
        el(
          'div',
          { className: 'row' },
          state.seats.map((s) => {
            const active = state.selectedSeats.includes(s.id);
            return el('button', {
              className: `btn ${active ? 'primary' : ''}`,
              textContent: s.id,
              onclick: () => {
                if (state.selectedSeats.includes(s.id)) {
                  if (state.selectedSeats.length > 1) {
                    state.selectedSeats = state.selectedSeats.filter((x) => x !== s.id);
                  }
                } else {
                  state.selectedSeats = state.selectedSeats.concat([s.id]);
                }
                render();
              },
            });
          })
        )
      );
    }

    const askInput = el('input', {
      id: 'askInput',
      type: 'text',
      placeholder: 'Or type what you want fixed or explained…',
    });
    drawer.appendChild(
      el('div', { className: 'row' }, [
        askInput,
        el('button', {
          id: 'askBtn',
          className: 'btn primary',
          textContent: 'Ask',
          onclick: async () => {
            const text = askInput.value.trim();
            if (!text) return;
            try {
              state.lastError = null;
              const out = await bgCall('EXPLAIN', {
                title: document.title || 'Web App',
                category: 'Web',
                currentValue: window.location.pathname,
                uiHint: text,
                userPrompt: text,
                deliberation: state.deliberation,
                selectedSeats: state.selectedSeats,
                events: eventRing.slice(),
                appContext: { url: window.location.href },
              });
              state.canonicalId = out.canonicalId;
              state.repair = null;
              connectPort(out.canonicalId);
            } catch (err) {
              state.lastError = err.message;
            }
            render();
          },
        }),
      ])
    );

    if (state.lastError) {
      drawer.appendChild(el('div', { className: 'card err', textContent: state.lastError }));
    }
    if (state.statusMessage) {
      drawer.appendChild(el('div', { className: 'card', textContent: state.statusMessage }));
    }

    if (state.session && state.session.loading) {
      const liveRows = liveSeats.map((st) =>
        el('div', { className: 'seat-row' }, [
          el('span', { textContent: st.seatId }),
          el('span', { className: 'muted', textContent: `${st.phase} · ${st.elapsedSecs}s` }),
        ])
      );
      drawer.appendChild(
        el('div', { className: 'card' }, [
          el('div', {}, [
            el('strong', { textContent: 'Checking your request…' }),
            document.createTextNode(
              ` (step ${state.session.currentRound} of ${state.session.totalRounds})`
            ),
          ]),
          state.session.idleWarning
            ? el('div', { className: 'muted gap-top', textContent: state.session.idleWarning })
            : null,
          ...liveRows,
          el('div', { className: 'row gap-top' }, [
            el('button', {
              id: 'extendBtn',
              className: 'btn',
              textContent: 'Keep Waiting',
              onclick: () =>
                bgCall('CHECKIN', {
                  canonicalId: state.canonicalId,
                  action: 'extend',
                  extraSecs: 180,
                }),
            }),
            el('button', {
              id: 'proceedBtn',
              className: 'btn',
              textContent: 'Continue Now',
              onclick: () =>
                bgCall('CHECKIN', { canonicalId: state.canonicalId, action: 'proceed' }),
            }),
            el('button', {
              id: 'cancelBtn',
              className: 'btn',
              textContent: 'Cancel',
              onclick: () =>
                bgCall('CHECKIN', { canonicalId: state.canonicalId, action: 'cancel' }),
            }),
          ]),
        ])
      );
    }

    if (diag) {
      drawer.appendChild(
        el('div', { className: 'card' }, [
          el('div', {
            style: 'font-weight:700;margin-bottom:4px',
            textContent: diag.headline,
          }),
          el('div', { className: 'muted', textContent: diag.whatHappened }),
          diag.fixPlan
            ? el('div', { className: 'gap-top' }, [
                el('strong', { textContent: 'Plan: ' }),
                document.createTextNode(diag.fixPlan),
              ])
            : null,
          diag.canFix && !rep
            ? el('div', { className: 'gap-top' }, [
                el('button', {
                  id: 'stageBtn',
                  className: 'btn warn',
                  textContent: 'Preview Fix Safely',
                  onclick: async () => {
                    try {
                      state.lastError = null;
                      await bgCall('STAGE_REPAIR', { canonicalId: state.canonicalId });
                      connectPort(state.canonicalId);
                    } catch (err) {
                      state.lastError = err.message;
                      render();
                    }
                  },
                }),
              ])
            : null,
        ])
      );
    }

    if (rep) {
      let diffDetails = null;
      if (rep.patchDiff) {
        diffDetails = el('details', {}, [
          el('summary', { textContent: 'View code changes (technical)' }),
          rep.patchSha256
            ? el('div', {
                className: 'muted gap-top',
                textContent: `Signature check: ${rep.patchSha256}`,
              })
            : null,
          el('pre', { className: 'diff', textContent: rep.patchDiff }),
        ]);
      }

      const actionButtons = [];
      if (rep.phase === 'AWAITING_DIFF_APPROVAL') {
        actionButtons.push(
          el('button', {
            id: 'approveBtn',
            className: 'btn warn',
            textContent: 'Apply Fix (Tap Security Key)',
            onclick: async () => {
              try {
                state.lastError = null;
                await bgCall('APPROVE_DIFF', {
                  canonicalId: state.canonicalId,
                  patchSha256: state.repair && state.repair.patchSha256,
                });
                connectPort(state.canonicalId);
              } catch (err) {
                state.lastError = err.message;
                render();
              }
            },
          }),
          el('button', {
            id: 'rejectBtn',
            className: 'btn',
            textContent: 'Discard',
            onclick: async () => {
              try {
                await bgCall('REJECT_DIFF', { canonicalId: state.canonicalId });
              } catch (err) {
                state.lastError = err.message;
                render();
              }
            },
          })
        );
      }
      if (rep.canRevert && !rep.reverted) {
        actionButtons.push(
          el('button', {
            id: 'undoBtn',
            className: 'btn',
            textContent: 'Undo Fix',
            onclick: async () => {
              try {
                await bgCall('REVERT', { canonicalId: state.canonicalId });
                state.statusMessage = 'Restored original files.';
                render();
              } catch (err) {
                state.lastError = err.message;
                render();
              }
            },
          })
        );
      }
      if (rep.phase === 'COMPLETED') {
        actionButtons.push(
          el('button', {
            id: 'deployBtn',
            className: 'btn primary',
            textContent: 'Publish Live (Tap Security Key)',
            onclick: async () => {
              try {
                state.lastError = null;
                const res = await bgCall('DEPLOY', { canonicalId: state.canonicalId });
                state.statusMessage = res.deployed
                  ? 'Published live!'
                  : 'Publish step finished.';
                render();
              } catch (err) {
                state.lastError = err.message;
                render();
              }
            },
          })
        );
      }

      drawer.appendChild(
        el('div', { className: 'card' }, [
          el('div', {}, [
            el('strong', { textContent: 'Status: ' }),
            document.createTextNode(rep.statusLine || ''),
          ]),
          diffDetails,
          el('div', { className: 'row gap-top' }, actionButtons),
        ])
      );
    }

    shadow.appendChild(drawer);
  }

  window.__wingwalkExtToggle = () => {
    state.open = !state.open;
    render();
  };

  refreshStatus();
})();
