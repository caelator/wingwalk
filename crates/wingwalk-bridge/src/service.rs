#![forbid(unsafe_code)]

//! Object-safe trait seam ([`BridgeService`]) decoupling `wingwalk-bridge` HTTP/SSE/Auth
//! transport from downstream council, repair, and daemon implementations.

use crate::error::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use wingwalk_auth::{ActionIntent, GateApprovalReceipt};
use wingwalk_protocol::{DiffFileSummary, RiskFlag, RiskTier};

/// Boxed `Send` future alias so [`BridgeService`] is object-safe without `async-trait`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Opaque per-session authority. A capture can check liveness without learning
/// the original bearer or extending its idle lifetime.
#[derive(Clone)]
pub struct CaptureSession {
    pub(crate) id: String,
    pub(crate) active: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
}

impl CaptureSession {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn is_active(&self) -> bool {
        (self.active)()
    }
}

impl std::fmt::Debug for CaptureSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CaptureSession(<redacted>)")
    }
}

/// Authenticated request metadata passed into [`BridgeService`] handlers.
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub capture_session: Option<CaptureSession>,
    pub page_origin: Option<String>,
    pub caller_origin: String,
    pub site: Option<String>,
    pub key_id: Option<String>,
    pub mutations_enabled: bool,
}

/// Metadata returned when binary media is accepted by `POST /api/media/upload`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaUploadResult {
    pub media_ref_id: String,
    pub sha256: String,
    pub bytes: usize,
    pub mime_type: String,
}

/// Encoded binary surface frame returned by [`BridgeService::latest_surface_frame`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SurfaceFrameResponse {
    pub mime_type: String,
    pub bytes: Vec<u8>,
    pub seq: u64,
    pub width: u32,
    pub height: u32,
}

/// WYSIWYS semantic context supplied by [`BridgeService`] when issuing a WebAuthn challenge so
/// `/auth` renders exact files, risk flags, commands, workspace, and digest before signing.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChallengeWysiwysContext {
    pub site: String,
    pub canonical_id: String,
    pub workspace_path: String,
    pub artifact_digest: String,
    pub risk_tier: RiskTier,
    pub files: Vec<DiffFileSummary>,
    pub risk_flags: Vec<RiskFlag>,
    pub commands_to_run: Vec<String>,
    pub summary: String,
}

impl ChallengeWysiwysContext {
    /// Canonical hash over this fixed-order struct, including commands, generation
    /// metadata, file set, scope and all details displayed at approval.
    #[must_use]
    pub fn binding_digest(&self) -> String {
        wingwalk_core::crypto::sha256_hex(
            &serde_json::to_vec(self).expect("serializable challenge context"),
        )
    }
}

/// Push event broadcast over `/api/events` SSE streams (zero polling).
#[derive(Clone, Debug)]
pub struct BridgeEvent {
    /// Target `canonical_id` (or `None` to broadcast to all active streams).
    pub canonical_id: Option<String>,
    /// SSE `event:` name (e.g., `"session"`, `"repair"`, `"ping"`).
    pub event_name: String,
    /// JSON payload emitted on `data:`.
    pub data_json: String,
}

/// Domain backend implemented by the daemon / test harness and served by [`crate::BridgeServer`].
pub trait BridgeService: Send + Sync + 'static {
    fn health<'a>(&'a self, ctx: RequestContext) -> BoxFuture<'a, Result<Value>>;

    fn list_sessions<'a>(&'a self, ctx: RequestContext) -> BoxFuture<'a, Result<Value>>;

    fn get_session<'a>(
        &'a self,
        ctx: RequestContext,
        canonical_id: String,
    ) -> BoxFuture<'a, Result<Value>>;

    fn delete_session<'a>(
        &'a self,
        ctx: RequestContext,
        canonical_id: String,
    ) -> BoxFuture<'a, Result<Value>>;

    /// List or inspect the authenticated caller's jobs, optionally requesting cancellation.
    fn jobs<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
        _cancel: bool,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::BridgeError::NotImplemented(
                "job tracking unavailable".into(),
            ))
        })
    }

    fn explain<'a>(&'a self, ctx: RequestContext, body: Value) -> BoxFuture<'a, Result<Value>>;

    fn stage_repair<'a>(&'a self, ctx: RequestContext, body: Value)
    -> BoxFuture<'a, Result<Value>>;

    fn approve_repair<'a>(
        &'a self,
        ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, Result<Value>>;

    fn reject_repair<'a>(
        &'a self,
        ctx: RequestContext,
        body: Value,
    ) -> BoxFuture<'a, Result<Value>>;

    /// Retained, project-scoped undo history, independent of open sessions.
    fn undo_history<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::BridgeError::NotImplemented(
                "undo history unavailable".into(),
            ))
        })
    }

    fn undo_context<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<ChallengeWysiwysContext>> {
        Box::pin(async {
            Err(crate::BridgeError::Forbidden(
                "explicit backup selection unavailable".into(),
            ))
        })
    }

    fn revert_repair<'a>(
        &'a self,
        ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, Result<Value>>;

    fn deploy<'a>(
        &'a self,
        ctx: RequestContext,
        body: Value,
        gate_receipt: Option<GateApprovalReceipt>,
    ) -> BoxFuture<'a, Result<Value>>;

    fn store_media<'a>(
        &'a self,
        ctx: RequestContext,
        mime_type: String,
        filename: Option<String>,
        bytes: Vec<u8>,
    ) -> BoxFuture<'a, Result<MediaUploadResult>>;

    fn challenge_context<'a>(
        &'a self,
        ctx: RequestContext,
        intent: ActionIntent,
        canonical_id: Option<String>,
    ) -> BoxFuture<'a, Result<ChallengeWysiwysContext>>;

    /// Optional domain-level telemetry merged into `GET /api/metrics` and `GET /metrics`.
    fn metrics<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async { Ok(serde_json::json!({})) })
    }

    /// Optional live Studio state snapshot (`GET /api/studio/state`).
    fn studio_state<'a>(&'a self, _ctx: RequestContext) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "studio state endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional Studio profile switch (`POST /api/studio/profile`).
    fn switch_studio_profile<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "studio profile endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Stop capture resources owned by this login before acknowledging logout.
    fn release_capture<'a>(&'a self, _session: CaptureSession) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    /// Optional Watch Me session start (`POST /api/watch/start`).
    fn watch_start<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "watch start endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional Watch Me event ingest (`POST /api/watch/event`).
    fn watch_event<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "watch event endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional Watch Me session stop & anomaly review (`POST /api/watch/stop`).
    fn watch_stop<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "watch stop endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional Watch Me & microphone panic discard (`POST /api/watch/panic-discard`).
    fn watch_panic_discard<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "watch panic-discard endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional live surface connect (`POST /api/surface/connect`).
    fn connect_surface<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "surface connect endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional live surface disconnect (`POST /api/surface/disconnect`).
    fn disconnect_surface<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "surface disconnect endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional latest encoded surface frame (`GET /api/surface/frame`).
    ///
    /// Returns `Ok(None)` when no frame has been captured yet (mapped to `204 No Content`).
    fn latest_surface_frame<'a>(
        &'a self,
        _ctx: RequestContext,
    ) -> BoxFuture<'a, Result<Option<SurfaceFrameResponse>>> {
        Box::pin(async { Ok(None) })
    }

    /// Optional interactive region capture (`POST /api/surface/capture-region`).
    fn capture_region<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "surface capture-region endpoint not implemented by this backend".into(),
            ))
        })
    }

    /// Optional on-device voice transcription (`POST /api/voice/transcribe`).
    fn transcribe_voice<'a>(
        &'a self,
        _ctx: RequestContext,
        _body: Value,
    ) -> BoxFuture<'a, Result<Value>> {
        Box::pin(async {
            Err(crate::error::BridgeError::NotFound(
                "voice transcribe endpoint not implemented by this backend".into(),
            ))
        })
    }
}
