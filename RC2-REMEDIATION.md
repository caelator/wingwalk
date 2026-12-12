# Wingwalk 0.2.1 RC2 remediation plan

This plan uses the 15 findings from the first-principles review of RC1, Git revision `642babcec5b8`. The numbering is independent of the earlier 42-item [production plan](PRODUCTION-PLAN.md). The release stays on hold until the candidate and the environment checks have evidence.

## Work order

Start with the three failures that affect live files, undo and capture. Share the verification changes with 04 and the capture lifecycle with 07 and 08. Use separate disposable workspaces for destructive fixtures. Complete recovery, authentication and model review changes before the full local gate. Preserve existing strict authentication, sandboxing, approval and offline execution requirements.

| ID | Remediation and implementation boundary | Acceptance evidence required |
| --- | --- | --- |
| 01 | Bind staging to a baseline of live inputs and Git identity. Recheck under the transaction lock before writing. Invalidate a stale proposal without touching live files. | Change an untouched verification input or switch Git identity after staging. Approval must fail even if the isolated check passes. |
| 02 | Persist Unix mode per backup path, including deleted files. Create private temporary files, set the final mode before replacement and use a restrictive fallback for missing legacy metadata. | Delete and undo files with modes 0600 and 0755. Repeat after an interrupted restore. Verify bytes and modes independently. |
| 03 | Give capture processes an authenticated owner and a renewable deadline. Stop and clear frames on loss of control, revocation and timeout. Make client disconnect state truthful. | Exercise logout without disconnect, owner loss, stale or wrong owners, and helper shutdown. Keep detached repair jobs independent. |
| 04 | Run approved checks on a disposable copy of the immutable proposal. Check source integrity separately from generated output. | A build producing ignored output passes without promotion of the output. Source rewrites, check failure and cancellation must still stop promotion. |
| 05 | Make repair log publication durable and provide bounded recovery for a torn final append. Preserve original evidence and refuse interior corruption. | Reopen two projects sharing a journal after an incomplete final write. Test corrupted complete records, ordering and compaction. |
| 06 | Expose retained applied backups independently of the transient session limit. Bind undo approval to the selected workspace, exact backup and generation. Keep conflict and force protections. | Select an older backup after session eviction and restart. Verify pagination, wrong workspace, repeated same-session repairs and later edits. |
| 07 | Retain an owner-scoped Watch recovery handle or expire unowned recordings. Keep discard retryable without retaining captured data locally. | Drop a client or a discard reply and start a new Watch after cleanup. Another owner cannot take over. |
| 08 | Number extension events at the producer. Deduplicate retries by Watch and sequence and make repeated terminal requests safe. | Replay a partially acknowledged batch. Preserve two intentional identical clicks and one event for a retry. Retry Stop and compare summaries. |
| 09 | Stabilize project identity across startup and re-selection. Scope recovery by project and principal, retaining existing identity boundaries. | Reselect a folder, switch A to B and back, and restart. Job status remains visible only to the right caller. |
| 10 | Reserve receipt space and validate execution before the irreversible phase. Distinguish a proven failure to launch from an ambiguous result. Keep spent operation IDs protected during explicit reconciliation. | Refuse a full shard even with no pending files. Exercise preflight failures, interruption, receipt replay and reconciliation under quota pressure. |
| 11 | Serialize credential persistence across processes and protect monotonic counters and enrollments from stale snapshots. | Use two managers sharing a store and prove updates survive restart, or prove overlapping ownership is denied. |
| 12 | Detect a hardware-only tier with no eligible credential. Provide an explicit migration path that preserves the original store. | Test passkey-only, hardware, mixed and legacy-only stores. No automatic bootstrap over an occupied, non-legacy store. |
| 13 | Validate review fields, severity, objections and verdict consistency before a vote counts. | Malformed blockers and empty amendments cannot produce a passing consensus. Preserve valid dissent. |
| 14 | Route image tasks only to providers that can receive the required evidence. Apply the same constraint to retry and failover. | Test unsupported initial providers, mixed pools and a compatible retry with matching image evidence. |
| 15 | Carry the supporting proposal's provider through to patch generation. Fail explicitly if that provider becomes unavailable. | With votes Block, Support, Support, only the selected supporter should receive the writing task. |

## Operator and compatibility checks

* Follow the [workspace, authentication and recovery instructions](README.md#unlock-and-authorize-live-work) with a private copy of representative project data. Verify a strict login before enabling mutations. Keep old passkey files intact during a hardware transition.
* Upgrade Studio and the browser extension together. Custom Watch clients must number events and renew the session lease. Confirm the owner can recover an acknowledged prefix after a reconnect and another session cannot read it.
* Verify a selected restore on a copy of the journal. Check ownership of the workspace, review the exact backup and generation, and preserve any edits made after the repair. Audit permissions manually for legacy backups without modes.
* Use the [offline command review procedure](docs/reconcile-deploy.md) only with independent evidence. A retired ID remains spent. Preserve the operator review and artifact separately. Escalate ambiguous results with no evidence.
* Recheck the configured model pool and proxy in the target environment. Verify that a real image reaches a compatible seat, malformed reviews fail closed and only the supporting writer receives the patch request.

## Additional release decisions

Present offline command success as an offline result. Make background job observation preserve the operator's idle deadline and principal identity. Preserve the absolute session cap.

## Release and rollback

1. Run focused failure fixtures and scoped checks while implementing each workstream. Record failed checks and their resolutions. Run the complete local Tier D gate against a clean signed replacement revision using the shared Cargo build cache. Record the revision, test counts and remaining limitations outside the revision.
2. Verify the actual packaged web assets and local app. Before any real upgrade, preserve the previous app and a consistent private copy of the config, journal, undo blobs and key store with Studio stopped. Do not roll a binary back against newer records without compatibility evidence. Reconcile pending writes and restore a matching data snapshot under operator supervision.
3. Verify physical key enrollment, permission denial and revocation, authenticated extension delivery and retries, real capture, approved provider and proxy delivery, and a multi-day mixed workload. Validate Linux natively before claiming support. Public macOS delivery additionally requires Developer ID signing, notarization, stapling, Gatekeeper checks and clean-machine upgrade and rollback. No hosted CI, external publication or deployment is part of this plan.
