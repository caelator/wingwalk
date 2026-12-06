import type {
  ActionIntent,
  CouncilResponse,
  DeliberationMode,
  HealthResponse,
  MediaUploadResult,
  RepairPhase,
} from './bridge.ts';
import type { SelectionRegion, VoiceSegment, WatchEvent } from './telemetry.ts';

export type NativeMessagingRequest = {
  readonly id: string;
  readonly protocolVersion: 2;
  readonly method: string;
  readonly params?: Record<string, unknown>;
};

export type NativeMessagingResponse =
  | {
      readonly id: string;
      readonly ok: true;
      readonly status: number;
      readonly result: unknown;
    }
  | {
      readonly id: string;
      readonly ok: false;
      readonly status: number;
      readonly error: string;
      readonly data?: unknown;
    };

export type RecordingCaptureMode = 'tabCapture' | 'visibleTab' | 'none';

export interface ActiveRecordingMeta {
  readonly recordingId: string;
  readonly tabId: number;
  readonly threadId: string | null;
  readonly origin: string;
  readonly watching: boolean;
  readonly speaking: boolean;
  readonly everWatched: boolean;
  readonly everSpoke: boolean;
  readonly startEpochMs: number;
  readonly captureMode: RecordingCaptureMode;
  readonly fps: number;
  readonly micInOffscreen: boolean;
  readonly pagesVisited: readonly string[];
  readonly lastUrl: string;
  readonly eventCount: number;
  readonly keyframeCount: number;
}

export interface PendingCaptureMeta {
  readonly captureId: string;
  readonly tabId: number;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  readonly byteLength: number;
}

export interface PendingCeremonyMeta {
  readonly challengeId: string;
  readonly windowId: number | null;
  readonly intent: ActionIntent;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
}

export type ExtensionControlMessage =
  | { readonly type: 'GET_STATUS'; readonly pageOrigin?: string }
  | { readonly type: 'SET_BRIDGE_URL'; readonly bridgeUrl: string }
  | { readonly type: 'UNLOCK'; readonly pageOrigin?: string; readonly tabId?: number }
  | { readonly type: 'LOCK' }
  | {
      readonly type: 'ACTIVATE_MODE';
      readonly mode: 'orb' | 'orb_quiet' | 'select' | 'watch_speak' | 'watch' | 'speak' | 'panel';
    }
  | {
      readonly type: 'START_LIVE_RECORDING';
      readonly tabId?: number;
      readonly watch: boolean;
      readonly speak: boolean;
      readonly threadId?: string | null;
      readonly pageUrl?: string;
      readonly viewportW?: number;
      readonly viewportH?: number;
    }
  | { readonly type: 'STOP_LIVE_RECORDING'; readonly discard?: boolean }
  | { readonly type: 'PANIC_DISCARD_RECORDING' }
  | {
      readonly type: 'PUSH_TELEMETRY_DELTA';
      readonly recordingId: string;
      readonly events: readonly WatchEvent[];
      readonly voiceSegments?: readonly VoiceSegment[];
      readonly pageUrl?: string;
    }
  | {
      readonly type: 'EXPLAIN';
      readonly payload: {
        readonly title: string;
        readonly userPrompt: string;
        readonly deliberation: DeliberationMode;
        readonly selectedSeats: readonly string[];
        readonly canonicalId?: string;
        readonly expectedRepoPath?: string;
        readonly mediaRefId?: string;
        readonly selectionRect?: SelectionRegion;
      };
    };

export type SsePortMessage =
  | { readonly type: 'SSE_UPDATE'; readonly seq: number; readonly canonicalId: string; readonly data: CouncilResponse }
  | { readonly type: 'SSE_ERROR'; readonly canonicalId: string; readonly error: string; readonly unauthorized?: boolean }
  | { readonly type: 'SSE_CLOSED'; readonly canonicalId: string; readonly finalPhase?: RepairPhase };

export type ExtensionRpcResultMap = {
  GET_STATUS: HealthResponse;
  UPLOAD_MEDIA: MediaUploadResult;
};
