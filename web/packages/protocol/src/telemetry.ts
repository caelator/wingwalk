export interface SelectionRegion {
  readonly xPt: number;
  readonly yPt: number;
  readonly widthPt: number;
  readonly heightPt: number;
  readonly scaleFactor: number;
}

export interface AppEvent {
  readonly timestampMs: number;
  readonly level: 'info' | 'warn' | 'error';
  readonly source: string;
  readonly message: string;
}

export interface VoiceSegment {
  readonly startMs: number;
  readonly endMs: number;
  readonly text: string;
  readonly confidence?: number | null;
  readonly isFinal: boolean;
}

export type WatchEventKind =
  | {
      readonly type: 'session_start';
      readonly surface: string;
      readonly viewportW: number;
      readonly viewportH: number;
      readonly scaleFactor: number;
      readonly target: string;
    }
  | {
      readonly type: 'pointer_click';
      readonly x: number;
      readonly y: number;
      readonly button: 'left' | 'middle' | 'right';
      readonly modifiers: readonly string[];
      readonly targetText?: string | null;
      readonly targetSelector?: string | null;
      readonly doubleClick: boolean;
    }
  | {
      readonly type: 'pointer_drag';
      readonly x0: number;
      readonly y0: number;
      readonly x1: number;
      readonly y1: number;
      readonly distancePx: number;
      readonly durationMs: number;
      readonly targetText?: string | null;
    }
  | {
      readonly type: 'pointer_path';
      readonly samples: readonly (readonly [number, number, number])[];
      readonly totalDistancePx: number;
      readonly avgVelocityPxS: number;
      readonly maxVelocityPxS: number;
    }
  | {
      readonly type: 'pointer_dwell';
      readonly x: number;
      readonly y: number;
      readonly dwellMs: number;
      readonly targetText?: string | null;
    }
  | {
      readonly type: 'scroll';
      readonly dx: number;
      readonly dy: number;
      readonly x: number;
      readonly y: number;
    }
  | {
      readonly type: 'key_press';
      readonly key: string;
      readonly modifiers: readonly string[];
      readonly repeat: boolean;
    }
  | {
      readonly type: 'text_input';
      readonly text: string;
      readonly targetHint?: string | null;
    }
  | {
      readonly type: 'focus_change';
      readonly from?: string | null;
      readonly to?: string | null;
    }
  | {
      readonly type: 'viewport_resize';
      readonly width: number;
      readonly height: number;
      readonly scaleFactor: number;
    }
  | {
      readonly type: 'frame_spike';
      readonly dtMs: number;
      readonly fps: number;
      readonly severity: 'jank' | 'freeze';
    }
  | {
      readonly type: 'app_log';
      readonly level: 'info' | 'warn' | 'error';
      readonly source: string;
      readonly message: string;
    }
  | {
      readonly type: 'network_call';
      readonly method: string;
      readonly url: string;
      readonly status: number;
      readonly durationMs: number;
      readonly ok: boolean;
      readonly reqBytes: number;
      readonly respBytes: number;
      readonly errorSnippet?: string | null;
    }
  | {
      readonly type: 'dom_mutation';
      readonly addedNodes: number;
      readonly removedNodes: number;
      readonly attrChanges: number;
      readonly textChanges: number;
      readonly summary: string;
    }
  | {
      readonly type: 'layout_shift';
      readonly value: number;
      readonly sources: readonly string[];
    }
  | {
      readonly type: 'long_task';
      readonly durationMs: number;
      readonly name: string;
    }
  | {
      readonly type: 'route_change';
      readonly from: string;
      readonly to: string;
    }
  | {
      readonly type: 'region_highlight';
      readonly x: number;
      readonly y: number;
      readonly width: number;
      readonly height: number;
      readonly regionSummary?: string | null;
      readonly targetSelector?: string | null;
      readonly targetText?: string | null;
    };

export type WatchEvent = WatchEventKind & { readonly tMs: number };

export const WATCH_EVENT_TYPES: ReadonlySet<WatchEventKind['type']> = new Set([
  'session_start',
  'pointer_click',
  'pointer_drag',
  'pointer_path',
  'pointer_dwell',
  'scroll',
  'key_press',
  'text_input',
  'focus_change',
  'viewport_resize',
  'frame_spike',
  'app_log',
  'network_call',
  'dom_mutation',
  'layout_shift',
  'long_task',
  'route_change',
  'region_highlight',
]);
