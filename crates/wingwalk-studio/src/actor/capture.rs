//! Actor-owned capture leases. No background work on an unrelated repair or
//! another tab may renew a producer's deadline.
use super::*;
use wingwalk_bridge::service::CaptureSession;

type BridgeResult<T> = std::result::Result<T, BridgeError>;
const LEASE_MS: u64 = 15_000;
const MAX_ACKS: usize = 100; // Maximum extension batch that could be replayed.

pub(super) fn session(ctx: &RequestContext) -> BridgeResult<&CaptureSession> {
    ctx.capture_session
        .as_ref()
        .filter(|s| s.is_active())
        .ok_or_else(|| BridgeError::Unauthorized("capture session expired".into()))
}

pub(super) struct Lease {
    session: CaptureSession,
    deadline: u64,
}

impl Lease {
    fn new(session: CaptureSession, now: u64) -> Self {
        Self {
            session,
            deadline: now.saturating_add(LEASE_MS),
        }
    }
    fn expired(&self, now: u64) -> bool {
        now >= self.deadline || !self.session.is_active()
    }
    fn requires_owner(&self, owner: &str) -> BridgeResult<()> {
        if self.session.id() != owner {
            return Err(BridgeError::Forbidden("different capture owner".into()));
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct WatchDelivery {
    through: u64,
    // Sequence, digest and graph index. No duplicate copies of user events.
    recent: VecDeque<(u64, String, u64)>,
}

impl StudioActor {
    pub(super) fn expire_captures(&mut self) -> bool {
        let now = self.clock.monotonic_ms();
        let mut changed = false;
        if self.surface_lease.as_ref().is_some_and(|l| l.expired(now)) {
            self.disconnect_surface_internal();
            changed = true;
        }
        if self.watch_lease.as_ref().is_some_and(|l| l.expired(now)) {
            self.abandon_watch();
            changed = true;
        }
        changed
    }

    pub(super) fn release_capture(&mut self, owner: &str) {
        if self
            .surface_lease
            .as_ref()
            .is_some_and(|l| l.session.id() == owner)
        {
            self.disconnect_surface_internal();
        }
        if self.watch_owner.as_deref() == Some(owner) {
            self.abandon_watch();
        }
    }

    pub(super) fn capture_state(&self, owner: &str, mutations_enabled: bool) -> Value {
        let mut state = self.studio_state_json(mutations_enabled);
        if self.watch_owner.as_deref() == Some(owner) {
            state["watchSensors"]["watchId"] = json!(self.watch_session_id);
            state["watchSensors"]["ackThrough"] = json!(self.watch_delivery.through);
        } else {
            state["watchAnomalies"] = json!([]);
        }
        if self
            .surface_lease
            .as_ref()
            .is_some_and(|l| l.session.id() != owner)
        {
            state["activeSurface"] = json!({"connected":false, "kind":"none", "status":"busy"});
            state["safety"]["remoteHost"] = Value::Null;
        }
        state
    }

    pub(super) fn connect_owned_surface(
        &mut self,
        session: CaptureSession,
        body: &Value,
    ) -> BridgeResult<Value> {
        if !session.is_active() {
            return Err(BridgeError::Unauthorized("capture session expired".into()));
        }
        if let Some(lease) = &self.surface_lease {
            lease.requires_owner(session.id())?;
        }
        let result = handle_bridge_connect_surface(self, body)?;
        self.surface_lease = Some(Lease::new(session, self.clock.monotonic_ms()));
        Ok(result)
    }

    pub(super) fn touch_surface(&mut self, owner: &str) -> BridgeResult<Option<u64>> {
        let Some(lease) = &mut self.surface_lease else {
            return Ok(None);
        };
        lease.requires_owner(owner)?;
        lease.deadline = self.clock.monotonic_ms().saturating_add(LEASE_MS);
        Ok(Some(self.surface_generation.load(Ordering::Acquire)))
    }

    pub(super) fn start_owned_watch(
        &mut self,
        session: CaptureSession,
        body: &Value,
    ) -> BridgeResult<Value> {
        if !session.is_active() {
            return Err(BridgeError::Unauthorized("capture session expired".into()));
        }
        if self.watch_graph.is_some() {
            return Err(BridgeError::BadRequest(
                "watch already running, stop or discard it first".into(),
            ));
        }
        let id = self
            .start_watch(
                body.get("enableMic")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            )
            .map_err(|e| BridgeError::Internal(e.to_string()))?;
        self.watch_owner = Some(session.id().to_owned());
        self.watch_lease = Some(Lease::new(session, self.clock.monotonic_ms()));
        self.watch_delivery = WatchDelivery::default();
        Ok(json!({"watchId":id,"watchLive":true,"micLive":false,"ackThrough":0}))
    }

    pub(super) fn watch_event_owned(&mut self, owner: &str, body: &Value) -> BridgeResult<Value> {
        check_watch(self, owner, body)?;
        let response = if body.get("heartbeat") == Some(&Value::Bool(true)) {
            json!({"watchLive":true,"ackThrough":self.watch_delivery.through})
        } else {
            self.accept_watch_event(body)?
        };
        if let Some(lease) = &mut self.watch_lease {
            lease.deadline = self.clock.monotonic_ms().saturating_add(LEASE_MS);
        }
        Ok(response)
    }

    fn accept_watch_event(&mut self, body: &Value) -> BridgeResult<Value> {
        let seq = body
            .get("clientSeq")
            .and_then(Value::as_u64)
            .filter(|v| *v > 0 && *v <= 9_007_199_254_740_991)
            .ok_or_else(|| BridgeError::BadRequest("expected a positive clientSeq".into()))?;
        let fingerprint = sha256_hex(
            &serde_json::to_vec(body).map_err(|e| BridgeError::Internal(e.to_string()))?,
        );
        let delivery = &self.watch_delivery;
        if seq <= delivery.through {
            let Some((_, _, index)) = delivery
                .recent
                .iter()
                .find(|(s, d, _)| *s == seq && *d == fingerprint)
            else {
                return Err(BridgeError::BadRequest(
                    "invalid or conflicting Watch replay".into(),
                ));
            };
            return Ok(json!({"seq":index,"ackThrough":delivery.through,"replayed":true}));
        }
        if seq != delivery.through + 1 {
            return Err(BridgeError::BadRequest("Watch sequence gap".into()));
        }
        let mut result = handle_bridge_watch_event(self, body)?;
        let delivery = &mut self.watch_delivery;
        delivery.through = seq;
        if delivery.recent.len() >= MAX_ACKS {
            delivery.recent.pop_front();
        }
        delivery
            .recent
            .push_back((seq, fingerprint, result["seq"].as_u64().unwrap_or(0)));
        result["ackThrough"] = json!(seq);
        Ok(result)
    }

    pub(super) fn stop_owned_watch(&mut self, owner: &str, body: &Value) -> BridgeResult<Value> {
        if self.watch_graph.is_some() {
            check_watch(self, owner, body)?;
            let mut graph = self.watch_graph.take().expect("checked active Watch");
            let session_id = self
                .watch_session_id
                .take()
                .expect("checked active Watch ID");
            let duration_ms = self.watch_clock.take().map_or(0, |c| c.elapsed_ms());
            self.watch_lease = None;
            self.watch_sensors = WatchSensorState::default();
            graph.finalize();
            let anomalies = detect_causal_anomalies(&graph);
            let proto: Vec<_> = anomalies.iter().map(|a| a.to_protocol()).collect();
            self.last_watch_summary = Some(LastWatchSummary {
                session_id,
                duration_ms,
                digest: graph.render_salient_digest(&anomalies, 4096),
                event_count: graph.nodes().len(),
                anomaly_summary: proto.iter().map(|p| p.summary.clone()).collect(),
            });
            self.last_watch_anomalies = proto
                .into_iter()
                .filter_map(|p| serde_json::to_value(p).ok())
                .collect();
        }
        // Initial and replayed Stop use the same frozen summary.
        let summary = self
            .last_watch_summary
            .as_ref()
            .filter(|summary| {
                self.watch_owner.as_deref() == Some(owner)
                    && Some(summary.session_id.as_str())
                        == body.get("watchId").and_then(Value::as_str)
            })
            .ok_or_else(|| BridgeError::BadRequest("missing or inactive watchId".into()))?;
        Ok(json!({
            "stopped":true, "watchId":summary.session_id,"watchLive":false,"micLive":false,
            "eventsCount":summary.event_count,"durationMs":summary.duration_ms,
            "anomalies":self.last_watch_anomalies,"digest":summary.digest,
            "ackThrough":self.watch_delivery.through,
        }))
    }

    fn abandon_watch(&mut self) {
        // Automatic cleanup must not cancel approved jobs. They own their
        // independent evidence copies and have their own recovery semantics.
        if let (Some(owner), Some(id)) = (
            self.watch_owner.take(),
            self.watch_session_id.take().or_else(|| {
                self.last_watch_summary
                    .as_ref()
                    .map(|s| s.session_id.clone())
            }),
        ) {
            self.last_discard = Some((owner, id));
        }
        self.watch_lease = None;
        self.watch_delivery = WatchDelivery::default();
        self.watch_clock = None;
        self.watch_graph = None;
        self.watch_sensors = WatchSensorState::default();
        self.last_watch_anomalies.clear();
        self.last_watch_summary = None;
        for id in std::mem::take(&mut self.watch_media) {
            self.forget_media(&id);
        }
        self.watch_sessions.clear();
    }

    pub(super) fn discard_owned_watch(&mut self, owner: &str, body: &Value) -> BridgeResult<Value> {
        let id = body
            .get("watchId")
            .and_then(Value::as_str)
            .ok_or_else(|| BridgeError::BadRequest("missing watchId".into()))?;
        let discarded = json!({"discarded": true,"watchLive":false,"micLive":false});
        if self
            .last_discard
            .as_ref()
            .is_some_and(|(who, watch)| who == owner && watch == id)
        {
            return Ok(discarded);
        }
        let active = self.watch_session_id.as_deref().or_else(|| {
            self.last_watch_summary
                .as_ref()
                .map(|s| s.session_id.as_str())
        });
        if self.watch_owner.as_deref() != Some(owner) || active != Some(id) {
            return Err(BridgeError::Forbidden(
                "watch owner or session mismatch".into(),
            ));
        }
        for raw in std::mem::take(&mut self.watch_sessions) {
            if let Ok(id) = CanonicalProblemId::parse(&raw) {
                let _ = self.workspace.cancel_session(&id);
            }
            self.diagnoses.remove(&raw);
            self.session_captures.remove(&raw);
            for id in self.session_media.remove(&raw).unwrap_or_default() {
                self.forget_media(&id);
            }
        }
        self.release_capture(owner);
        Ok(discarded)
    }
}

impl StudioBridgeService {
    pub(super) async fn touch_surface(
        &self,
        session: &CaptureSession,
    ) -> BridgeResult<Option<u64>> {
        let (reply, rx) = oneshot::channel();
        self.actor
            .tx
            .send(StudioCmd::BridgeTouchSurface {
                owner: session.id().to_owned(),
                reply,
            })
            .await
            .map_err(|_| BridgeError::Internal("studio actor closed".into()))?;
        rx.await
            .map_err(|_| BridgeError::Internal("studio actor closed".into()))?
    }
}
