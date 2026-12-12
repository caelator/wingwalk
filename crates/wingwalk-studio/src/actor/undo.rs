use super::{
    BridgeError, ChallengeWysiwysContext, RiskTier, StudioActor, Value, json, parse_cid_from_body,
    sha256_hex,
};
use wingwalk_bridge::Result;
use wingwalk_repair::BackupManifest;

const PAGE_SIZE: usize = 25;

fn history(actor: &StudioActor) -> Result<Vec<BackupManifest>> {
    actor
        .workspace
        .undo_history()
        .map_err(|e| BridgeError::Internal(e.to_string()))
}

pub(super) fn page(actor: &StudioActor, body: &Value) -> Result<Value> {
    let cursor = body
        .as_object()
        .ok_or_else(|| BridgeError::BadRequest("expected an undo history request".into()))?
        .get("after")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| BridgeError::BadRequest("invalid history cursor".into()))
        })
        .transpose()?;
    let records = history(actor)?;
    let start = match cursor {
        None => 0,
        Some(id) => {
            records
                .iter()
                .position(|entry| entry.backup_id == id)
                .ok_or_else(|| {
                    BridgeError::BadRequest("history changed, refresh before continuing".into())
                })?
                + 1
        }
    };
    let page = &records[start..(start + PAGE_SIZE).min(records.len())];
    let rows: Vec<Value> = page
        .iter()
        .map(|m| {
            json!({
                "canonicalId": m.session_id,
                "backupId": m.backup_id,
                "generation": m.generation,
                "createdAtMs": m.created_at_ms,
                "fileCount": m.files.len(),
                "patchSha256": m.patch_sha256,
            })
        })
        .collect();
    let next = page
        .last()
        .filter(|_| start + page.len() < records.len())
        .map(|r| &r.backup_id);
    Ok(json!({"backups":rows,"next":next}))
}

pub(super) fn selection(
    actor: &StudioActor,
    body: &Value,
) -> Result<(BackupManifest, ChallengeWysiwysContext)> {
    let cid = parse_cid_from_body(body)?;
    let id = body
        .get("backupId")
        .and_then(Value::as_str)
        .ok_or_else(|| BridgeError::BadRequest("invalid backup id".into()))?;
    let entry = history(actor)?
        .into_iter()
        .find(|m| m.backup_id == id && m.session_id == cid.as_str())
        .ok_or_else(|| {
            BridgeError::Forbidden("backup unavailable in this project and session".into())
        })?;
    if body
        .get("generation")
        .is_some_and(|n| n.as_u64() != Some(entry.generation))
    {
        return Err(BridgeError::Forbidden("backup generation changed".into()));
    }
    let digest =
        sha256_hex(&serde_json::to_vec(&entry).map_err(|e| BridgeError::Internal(e.to_string()))?);
    let paths: Vec<_> = entry.files.iter().map(|f| &f.rel_path).collect();
    let context = ChallengeWysiwysContext {
        site: actor.profile.id.clone(),
        canonical_id: entry.session_id.clone(),
        workspace_path: actor.profile.workspace_root.display().to_string(),
        artifact_digest: digest,
        risk_tier: RiskTier::T2HighImpact,
        summary: format!(
            "Restore backup {id}, generation {}, profile epoch {}, without force, files {paths:?}",
            entry.generation, actor.profile_switch_count
        ),
        ..Default::default()
    };
    Ok((entry, context))
}
