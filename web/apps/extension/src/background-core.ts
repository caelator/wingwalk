import { validateLoopbackOrigin } from '@wingwalk/protocol';
import { DurableSwSessionStore } from '@wingwalk/bridge-client';

export const ADMIN_ONLY_VERBS: ReadonlySet<string> = new Set([
  'UNLOCK',
  'LOCK',
  'SET_BRIDGE_URL',
  'PIN_ORIGIN',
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
  readonly runUnlock: (pageOrigin?: string) => Promise<{ token: string; keyLabel: string }>;
  readonly closeOffscreenIfIdle: () => Promise<void>;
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
  if (sender.id && sender.id !== extensionId) {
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

  switch (type) {
    case 'SET_BRIDGE_URL': {
      const clean = validateLoopbackOrigin(String(msg['bridgeUrl'] ?? ''));
      await ctx.setBridgeUrl(clean);
      return { bridgeUrl: clean };
    }
    case 'GET_STATUS': {
      const bridgeUrl = await ctx.getBridgeUrl().catch(() => '');
      if (!bridgeUrl) {
        return {
          configured: false,
          reachable: false,
          unlocked: false,
          bridgeUrl: '',
          seats: [],
          error: 'Paste your Connection Address from the Wingwalk app.',
        };
      }
      const state = await ctx.store.load();
      if (!state.sessionToken) {
        return { configured: true, reachable: true, unlocked: false, bridgeUrl, seats: [] };
      }
      const health = await ctx.callBridge(
        '/api/health',
        pageOrigin ? { pageOrigin } : {},
        state.sessionToken
      );
      if (health.status === 401) {
        await ctx.store.setSessionToken('');
        return { configured: true, reachable: true, unlocked: false, bridgeUrl, seats: [] };
      }
      const data = (health.data ?? {}) as Record<string, unknown>;
      if (health.ok && data['siteAllowed'] !== false && pageOrigin) {
        await ctx.store.allowOrigin(pageOrigin);
      }
      return { configured: true, reachable: true, unlocked: health.ok, bridgeUrl, ...data };
    }
    case 'UNLOCK': {
      const res = await ctx.runUnlock(pageOrigin || undefined);
      await ctx.store.setSessionToken(res.token);
      if (pageOrigin) await ctx.store.allowOrigin(pageOrigin);
      return { ok: true, keyLabel: res.keyLabel };
    }
    case 'LOCK': {
      const state = await ctx.store.load();
      if (state.sessionToken) {
        await ctx.callBridge('/api/auth/logout', {}, state.sessionToken).catch(() => {});
      }
      await ctx.store.setSessionToken('');
      await ctx.closeOffscreenIfIdle();
      return { ok: true };
    }
    case 'GET_LIVE_RECORDING': {
      const tabId = sender.tab?.id ?? (typeof msg['tabId'] === 'number' ? msg['tabId'] : null);
      if (tabId === null) return null;
      return await ctx.store.getRecording(tabId);
    }
    case 'PANIC_DISCARD_RECORDING': {
      const tabId = sender.tab?.id ?? (typeof msg['tabId'] === 'number' ? msg['tabId'] : null);
      if (tabId !== null) {
        await ctx.store.deleteRecording(tabId);
      }
      await ctx.closeOffscreenIfIdle();
      return { discarded: true };
    }
    case 'EXPLAIN':
    case 'SUBMIT_WATCH':
    case 'STAGE_REPAIR':
    case 'APPROVE_DIFF':
    case 'REJECT_DIFF':
    case 'REVERT':
    case 'DEPLOY':
    case 'CHECKIN':
    case 'DELETE_SESSION': {
      const routeMap: Record<string, string> = {
        EXPLAIN: '/api/explain',
        SUBMIT_WATCH: '/api/watch',
        STAGE_REPAIR: '/api/repair',
        APPROVE_DIFF: '/api/repair/approve',
        REJECT_DIFF: '/api/repair/reject',
        REVERT: '/api/revert',
        DEPLOY: '/api/deploy',
        CHECKIN: '/api/checkin',
        DELETE_SESSION: '/api/session/delete',
      };
      const state = await ctx.store.load();
      const payload = {
        ...((msg['payload'] as Record<string, unknown> | undefined) ?? {}),
        ...(pageOrigin ? { pageOrigin } : {}),
      };
      const res = await ctx.callBridge(routeMap[type]!, payload, state.sessionToken);
      if (!res.ok) {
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
