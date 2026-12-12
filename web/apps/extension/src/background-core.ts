import { PROTOCOL_VERSION, validateLoopbackOrigin, validateWatchEvent } from '@wingwalk/protocol';
import { DurableSwSessionStore } from '@wingwalk/bridge-client';

export const ADMIN_ONLY_VERBS: ReadonlySet<string> = new Set([
  'UNLOCK',
  'LOCK',
  'SET_BRIDGE_URL',
  'PIN_ORIGIN',
  'STAGE_REPAIR',
  'APPROVE_DIFF',
  'REJECT_DIFF',
  'REVERT',
  'DEPLOY',
  'DELETE_SESSION',
]);

export interface MessageSenderLike {
  readonly id?: string;
  readonly url?: string;
  readonly tab?: { readonly id?: number; readonly url?: string; readonly windowId?: number };
}

export interface DispatchContext {
  readonly extensionId: string;
  readonly store: DurableSwSessionStore;
  readonly getBridgeUrl: () => Promise<string>;
  readonly setBridgeUrl: (url: string) => Promise<void>;
  readonly callBridge: (
    path: string,
    payload: Record<string, unknown>,
    token: string
  ) => Promise<{ status: number; ok: boolean; data: unknown }>;
  readonly runUnlock: (pageOrigin?: string) => Promise<{ token: string; keyLabel: string; site?: string; bridgeId?: string }>;
  readonly stopContent?: (tabId: number) => Promise<void>;
  readonly captureRegion?: (tabId: number, windowId: number, rect: Record<string, unknown>) => Promise<string>;
  readonly closeOffscreenIfIdle: () => Promise<void>;
  readonly stopOffscreenRecording?: (recordingId: string, discard: boolean) => Promise<void>;
  readonly probeBridge?: () => Promise<boolean>;
}

export function extractAuthoritativeOrigin(
  sender: MessageSenderLike,
  fallbackPopupOrigin?: string
): string {
  // Content script senders MUST use browser-verified sender.tab.url (NEVER untrusted msg.pageOrigin).
  if (sender.tab) {
    const raw = sender.tab.url ?? '';
    try {
      return raw ? new URL(raw).origin : '';
    } catch {
      return '';
    }
  }
  // Trusted extension UI (popup/options) has sender.tab == null and may pass active tab origin.
  if (fallbackPopupOrigin) {
    try {
      return new URL(fallbackPopupOrigin).origin;
    } catch {
      return '';
    }
  }
  return '';
}

/**
 * Fail-closed sender verification:
 * 1. Rejects messages from any other extension (`sender.id !== extensionId`).
 * 2. Restricts privileged admin verbs (`UNLOCK`, `LOCK`, `SET_BRIDGE_URL`, `PIN_ORIGIN`)
 *    strictly to trusted extension pages (`sender.tab == null`, e.g., popup/options).
 */
export function assertAuthorizedSender(
  msgType: string,
  sender: MessageSenderLike,
  extensionId: string
): void {
  if (sender.id !== extensionId) {
    throw new Error('Rejected message from unauthorized extension origin.');
  }
  if (ADMIN_ONLY_VERBS.has(msgType) && sender.tab != null) {
    throw new Error(`Admin verb "${msgType}" is forbidden from content scripts (sender.tab != null).`);
  }
}

export async function dispatchExtensionMessage(
  msg: Record<string, unknown>,
  sender: MessageSenderLike,
  ctx: DispatchContext
): Promise<unknown> {
  const type = typeof msg['type'] === 'string' ? msg['type'] : '';
  if (!type) throw new Error('Missing message type.');
  assertAuthorizedSender(type, sender, ctx.extensionId);

  const pageOrigin = extractAuthoritativeOrigin(
    sender,
    typeof msg['pageOrigin'] === 'string' ? msg['pageOrigin'] : undefined
  );

  const tabId = sender.tab ? sender.tab.id ?? null : (typeof msg['tabId'] === 'number' ? msg['tabId'] : null);
  const state = await ctx.store.load();
  const url = await ctx.getBridgeUrl();
  const reset = async () => {
    const active = Object.values(state.activeRecordings);
    await Promise.allSettled(active.map(rec => ctx.stopContent?.(rec.tabId)));
    for (const rec of active) {
      await ctx.stopOffscreenRecording?.(rec.recordingId, true).catch(() => {});
      if (state.sessionToken && state.bridgeUrl === url) {
        await ctx.callBridge('/api/watch/panic-discard', { watchId: rec.recordingId }, state.sessionToken).catch(() => {});
      }
    }
    await ctx.store.setSessionToken('');
    await ctx.closeOffscreenIfIdle();
  };
  const ensurePage = () => {
    if (!state.sessionToken || !pageOrigin || !state.allowedSiteOrigins.includes(pageOrigin)) {
      throw new Error('Origin is not authorized. Unlock and grant this site in the popup.');
    }
  };
  const health = async (token: string) => {
    const res = await ctx.callBridge('/api/health', pageOrigin ? { pageOrigin } : {}, token);
    const data = (res.data ?? {}) as Record<string, unknown>;
    if (!res.ok || data['protocolVersion'] !== PROTOCOL_VERSION || !data['bridgeId']) {
      throw new Error('Invalid or expired bridge session. Unlock again.');
    }
    return data;
  };
  if (state.sessionToken && state.bridgeUrl !== url) {
    await reset();
    throw new Error('Bridge changed. Unlock again.');
  }
  switch (type) {
    case 'SET_BRIDGE_URL': {
      const raw = String(msg['bridgeUrl'] ?? '').trim();
      const clean = raw ? validateLoopbackOrigin(raw) : '';
      if (clean !== url) {
        await reset();
        await ctx.setBridgeUrl(clean);
      }
      return { bridgeUrl: clean };
    }
    case 'PIN_ORIGIN': {
      if (!state.sessionToken || !/^https?:\/\//i.test(pageOrigin)) throw new Error('Unlock this page first.');
      const data = await health(state.sessionToken);
      if (data['siteAllowed'] !== true || data['bridgeId'] !== state.bridgeId) {
        throw new Error('Site not permitted by this workspace.');
      }
      await ctx.store.allowOrigin(pageOrigin);
      return { pinned: pageOrigin };
    }
    case 'GET_STATUS': {
      if (!state.sessionToken) {
        const reachable = await ctx.probeBridge?.().catch(() => false) ?? false;
        return { configured: Boolean(url || reachable), reachable, unlocked: false, bridgeUrl: url, seats: [] };
      }
      try {
        const data = await health(state.sessionToken);
        if (data['bridgeId'] !== state.bridgeId) throw new Error('Bridge identity changed.');
        const allowed = data['siteAllowed'] === true && state.allowedSiteOrigins.includes(pageOrigin);
        return { configured: true, reachable: true, unlocked: true, siteAllowed: allowed, bridgeUrl: url };
      } catch (err) {
        await reset();
        throw err;
      }
    }
    case 'UNLOCK': {
      if (state.sessionToken) throw new Error('Lock first before creating a new session.');
      const res = await ctx.runUnlock(pageOrigin || undefined);
      if (!res.site || !res.bridgeId || !res.token || await ctx.getBridgeUrl() !== url) {
        throw new Error('Missing or changed session destination.');
      }
      const data = await health(res.token);
      if (data['bridgeId'] !== res.bridgeId || await ctx.getBridgeUrl() !== url) {
        throw new Error('Bridge identity changed.');
      }
      await ctx.store.setSessionToken(res.token, res.site, res.bridgeId, url);
      if (data['siteAllowed'] === true && pageOrigin) await ctx.store.allowOrigin(pageOrigin);
      return { ok: true, keyLabel: res.keyLabel };
    }
    case 'LOCK': {
      await reset();
      if (state.sessionToken) await ctx.callBridge('/api/auth/logout', {}, state.sessionToken).catch(() => {});
      return { ok: true };
    }
    case 'GET_LIVE_RECORDING': {
      if (sender.tab) ensurePage();
      const active = tabId === null ? null : await ctx.store.getRecording(tabId);
      return sender.tab && active?.origin !== pageOrigin ? null : active;
    }
    case 'START_WATCH': {
      ensurePage();
      if (!sender.tab?.id) throw new Error('No active tab.');
      // The server owns the lease. A previous worker or closed tab can leave
      // an expired entry in storage, which must not block a fresh start.
      const res = await ctx.callBridge('/api/watch/start', { enableMic: false, pageOrigin, sequenced: true }, state.sessionToken);
      const watchId = (res.data as Record<string, unknown>)?.['watchId'];
      if (!res.ok || typeof watchId !== 'string' || !watchId) throw new Error('Watch did not start.');
      if ((await ctx.store.load()).sessionToken !== state.sessionToken) throw new Error('Session expired.');
      await ctx.store.startWatch({
        recordingId: watchId, tabId: sender.tab.id, threadId: null, origin: pageOrigin,
        watching: true, speaking: false, everWatched: true, everSpoke: false,
        startEpochMs: Date.now(), captureMode: 'none', fps: 0, micInOffscreen: false,
        pagesVisited: [], lastUrl: pageOrigin, eventCount: 0, keyframeCount: 0,
      });
      return { watchId };
    }
    case 'STOP_LIVE_RECORDING':
    case 'PANIC_DISCARD_RECORDING':
    case 'WATCH_HEARTBEAT':
    case 'SUBMIT_WATCH': {
      if (sender.tab) ensurePage();
      const rec = tabId === null ? null : await ctx.store.getRecording(tabId);
      const discard = type === 'PANIC_DISCARD_RECORDING' || Boolean(msg['discard']);
      const receipt = state.lastWatchReceipt;
      if (!rec && receipt && state.sessionToken && receipt.tabId === tabId &&
          (!sender.tab || receipt.origin === pageOrigin) && receipt.recordingId === msg['watchId'] &&
          (type === 'STOP_LIVE_RECORDING' || type === 'PANIC_DISCARD_RECORDING') && discard === receipt.discard) {
        return { stopped: true, discard, recordingId: receipt.recordingId };
      }
      if (!rec || (sender.tab && rec.origin !== pageOrigin) || rec.recordingId !== msg['watchId']) {
        throw new Error('Watch does not belong to this tab.');
      }
      const watchId = rec.recordingId;
      if (type === 'WATCH_HEARTBEAT') {
        const res = await ctx.callBridge('/api/watch/heartbeat', { watchId }, state.sessionToken);
        if (!res.ok || (res.data as Record<string, unknown>)?.['watchLive'] !== true) throw new Error('Watch expired.');
        return { watchLive: true };
      }
      if (type !== 'SUBMIT_WATCH') {
        await ctx.stopOffscreenRecording?.(watchId, discard);
        const path = discard ? '/api/watch/panic-discard' : '/api/watch/stop';
        const res = await ctx.callBridge(path, { watchId, pageOrigin }, state.sessionToken);
        if (!res.ok) throw new Error('Bridge did not acknowledge Watch stop.');
        await ctx.store.deleteRecording(rec.tabId, {
          tabId: rec.tabId, origin: rec.origin, recordingId: watchId, discard,
        });
        await ctx.closeOffscreenIfIdle();
        return { stopped: true, discard, recordingId: watchId };
      }
      const batch = msg['payload'] as Record<string, unknown>;
      const events = batch?.['events'];
      const firstSeq = batch?.['firstSeq'];
      if (typeof firstSeq !== 'number' || !Number.isSafeInteger(firstSeq) || firstSeq < 1 ||
          firstSeq > Number.MAX_SAFE_INTEGER - 100) throw new Error('Invalid Watch sequence.');
      if (!Array.isArray(events) || events.length > 100) throw new Error('Invalid watch batch size.');
      let forwarded = 0;
      for (const candidate of events) {
        const validated = validateWatchEvent(candidate);
        if (!validated) break;
        if ((await ctx.store.getRecording(rec.tabId))?.recordingId !== watchId) break;
        try {
          const clientSeq = firstSeq + forwarded;
          const res = await ctx.callBridge('/api/watch/event', { ...validated, pageOrigin, watchId, clientSeq }, state.sessionToken);
          const through = (res.data as Record<string, unknown>)?.['ackThrough'];
          if (!res.ok || typeof through !== 'number' || !Number.isSafeInteger(through) || through < clientSeq) break;
          forwarded++;
        } catch { break; }
      }
      return { ok: forwarded === events.length, forwarded };
    }
    case 'EXPLAIN':
    case 'STAGE_REPAIR':
    case 'APPROVE_DIFF':
    case 'REJECT_DIFF':
    case 'REVERT':
    case 'DEPLOY':
    case 'DELETE_SESSION': {
      const routeMap: Record<string, string> = {
        EXPLAIN: '/api/explain',
        STAGE_REPAIR: '/api/repair',
        APPROVE_DIFF: '/api/repair/approve',
        REJECT_DIFF: '/api/repair/reject',
        REVERT: '/api/revert',
        DEPLOY: '/api/deploy',
        DELETE_SESSION: '/api/session/delete',
      };
      if (sender.tab) ensurePage();
      if (ADMIN_ONLY_VERBS.has(type) && pageOrigin && !(await ctx.store.isOriginAllowed(pageOrigin))) {
        throw new Error(`Origin "${pageOrigin}" is not allowlisted for "${type}". Pin or unlock it first.`);
      }
      const payload: Record<string, unknown> = {
        ...((msg['payload'] as Record<string, unknown> | undefined) ?? {}),
        ...(pageOrigin ? { pageOrigin } : {}),
      };
      if (sender.tab && type === 'EXPLAIN' && msg['crop']) {
        if (!sender.tab.id || sender.tab.windowId === undefined || !ctx.captureRegion) throw new Error('No active tab.');
        const mediaId = await ctx.captureRegion(sender.tab.id, sender.tab.windowId, msg['crop'] as Record<string, unknown>);
        if (!mediaId) throw new Error('No image returned for this selection.');
        payload['mediaId'] = mediaId;
      }
      const res = await ctx.callBridge(routeMap[type]!, payload, state.sessionToken);
      if (!res.ok || res.status === 202) {
        const errText =
          typeof res.data === 'object' &&
          res.data !== null &&
          typeof (res.data as Record<string, unknown>)['error'] === 'string'
            ? ((res.data as Record<string, unknown>)['error'] as string)
            : `Bridge error (HTTP ${res.status})`;
        throw new Error(errText);
      }
      return res.data;
    }
    default:
      throw new Error(`Unsupported message type: ${type}`);
  }
}
