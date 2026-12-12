# Wingwalk 0.2.1 remediation plan

This plan tracks the 42 findings in the 11 December working-tree review. The target is a local developer workstation. Public distribution, native permissions and external services each need their own acceptance evidence. Keep the current release on hold until the applicable checks below pass.

## 1. Preserve data and restore a working test baseline

- **12, 16** Reject live-root staging at Studio startup and every profile switch. Validate original paths before allocating a lease. Score incomplete previews before choosing the risk tier. Require digest and risk acknowledgement, and never offer an override that the server cannot honor.
- **01–04, 42** Correct the CLI fixture, assert both forbidden GET and expired POST, and enforce the existing symlink refusal before copy. Reconcile lockfiles and Linux window support. Build web artifacts before exercising them. Distinguish intentional audit fixtures from shipping content. Verify a complete candidate without staging or committing the user's work.
- **Acceptance** Run focused migration, policy and integration tests. A staged edit, rejection or cancellation must preserve unrelated files. Both the client and server must agree on the serialized states. The local release gate must block missing inputs, stale lockfiles and missing tools.

## 2. Authenticate the actual client and bind the exact action

- **05–08, 11** Use the localhost shell for enrollment and unlock, including standalone serve. Keep bootstrap credentials out of normal logs, explicitly configure attestation trust, and deliver first-run credentials out of band. Preserve origin, site and bridge identity through every client transport. Handle the actual nested challenge envelope.
- **09–10, 25, 35** Bind approvals to immutable action data and revalidate inside the workspace actor. Consume once for the correct origin, require S256, pin signers, and prohibit unreviewed force or backup substitution. Invalidate authority and work in progress on project changes. Do not deploy mutable content using stale approval.
- **Acceptance** Run real-server protocol tests for missing credentials, wrong origin, scope, expired/reused challenges, stale generations and changed artifacts. A trusted physical key must complete fresh enrollment, restart, unlock, approval and logout before shipping.

## 3. Make the repair workflow recoverable

- **13–15, 18, 24** Distinguish new incidents and follow-ups. Generate edits only in isolated staging from an approved live provider, retain a manual path in simulation, and reject empty proposals. Parse real server records in Studio. Run required checks after approval and before promotion. Restore undo history scoped to the workspace.
- **17, 19, 33–36** Serialize persistence across launches. Persist intent before changes, reconcile interrupted apply and restore, preserve user conflicts, bound process lifetime, output, sessions and temporary data. Report uncertain outcomes and prevent implicit retries.
- **Acceptance** Exercise explain, stage, refresh, failed verification, approve, restart, undo and conflict. Test interrupted persistence and concurrency on disposable files. Confirm that denied operations leave live bytes unchanged and that a child retaining pipes cannot hang a caller.

## 4. Match capture, diagnostics and privacy to actual state

- **20–23, 25** Connect screen and browser helpers, require a valid current frame, and clear stale pixels. Give visual artifacts private per-job storage and explicit lifetime. Tie Watch events, audio and attachment selection to the actual session. Stop and purge across discard, delete, switch and teardown.
- **26–30** Bind extension grants to a verified destination. Stop collection when controls close or lock. Acknowledge ordered bounded batches, connect inspection and selection, provide discoverable native transport and ship an actual sandboxed widget document.
- **31–32** Honor configured provider selection and confinement. Only use the guarded Antigravity client, handle its breaker without retry, and avoid rendering mock results as live work.
- **Acceptance** Run client tests against server fixtures and headless disposable flows. Verify real pixels, microphone mute, permission denial, browser shutdown and extension lifetime on target hardware. Features without working producers must report unavailable and must not create fake evidence.

## 5. Validate configuration and delivery

- **37–39** Validate the original schema through the trusted file reader. Use the same migration planning logic for preview and apply, back up all inputs first, and leave incomplete work recoverable. Document explicit project, asset, provider and authentication setup.
- **40–41** Validate all packaged entry points. Stage and verify before replacing the application, retain a rollback, and distinguish local development signing from public distribution. No publishing, installation, credential changes or notarization submissions are authorized by this implementation task.
- **Acceptance** Check invalid and future configuration, dry-run parity, stale artifact detection, local release builds and shell syntax. Require package replacement interruption tests and signed clean-machine launch evidence for distribution. Keep all verification local.

## Execution record · 11 December 2026

**Release on hold.** The local implementation covers all five workstreams. Tests exercise the paths described below. Physical devices, installed software, live services and distribution require separate evidence. The original review describes the starting tree.

| Findings | What changed and what was exercised | Disposition |
|---|---|---|
| 01, 02, 04 | Fixed the CLI fixture, expired challenge and symlink cases. The gate builds web assets first, enforces locked dependency resolution, checks all local inputs and scans added lines. Reviewed synthetic hygiene exceptions match a path and whole-line digest. | Local checks passed. |
| 03 | Audited tracked and unignored source files together. Several required modules, policy rules and web assets are untracked. | Blocked until the reviewed set is in a clean Git revision. |
| 05–08, 10–11 | Both launchers serve the ceremony. Enrollment uses configured trust and a private one-time code. Clients preserve the bridge, site, origin and S256 verifier through unlock and approvals. Protocol tests cover invalid scopes, expired and reused challenges. | Local tests passed. A trusted hardware key remains required for acceptance. |
| 09, 12, 15–16 | Bound action, artifact and workspace context at approval and checked them again in the actor. Refused in-place staging, unsafe paths, stale reviews and forced undo. Enforced risk prompts, then verification before promotion. | Failure and success paths passed with disposable source files. |
| 13–14, 18, 24 | Routed fixable diagnoses to isolated staging, retained manual simulation, separated fresh incidents from follow-ups, and restored the review and undo state from server records. | Tested refresh, rejection and restart. External provider acceptance remains open. |
| 17, 19 | Serialized workspace and journal access. Wrote intent before applying or undoing, reconciled interrupted writes by digest, and preserved conflicting edits for manual resolution. | Interruption, contention, undo and conflict tests passed. |
| 20–21 | Wired screen, browser, configured remote helper and device streams. Required a fresh frame, cleared stale frames and scoped private image files to individual jobs. | Frame processing and missing-source tests passed. Real devices, permission denial and provider image receipt still need testing. |
| 22–23, 25 | Scoped Watch events and media to their owner, tied mic status to producer activity and fenced profile changes against old work and credentials. Discard clears transient state. New job directories use private leases and can be reclaimed after worker exit. | Browser, Studio and process-exit tests passed. Active jobs can retain files until exit. Legacy copies require explicit cleanup. Undo evidence is preserved. |
| 26–30 | Connected Inspect and Select, made extension Watch DOM-only, bounded batches and acknowledged delivery, checked page grants, added native listener discovery and shipped the widget frame. | Web and bridge tests passed. Installed extension and browser restart tests remain open. |
| 31–32 | Enforced enabled seats, model and timeout settings. Disabled implicit provider fallback and direct network access. Restricted Antigravity to the guarded binary and treated authentication breaker failures as terminal. | An inert local provider exercised the live adapter. A trusted operator-supplied proxy and actual provider are unverified. Linux seats are offline. |
| 33–34 | Separated work from HTTP lifetime. Added persistent operation status, phase reporting, caller-scoped cancellation and recovery across restarts. Protected commit boundaries and capped worker slots. | Real interruption, duplicate, cancellation and lost-response checks passed. A restart recovers status and evidence. Workers are never blindly resumed. |
| 35 | Checked configured signers when required. Materialized the approved Git tree and ran checks on a separate copy. Stored compact replay protection independently of job history. | A read-only fixture saw committed bytes and rejected a stale tree and changed action. A terminated offline command left an uncertain result that blocked replay. Network publishing is unsupported. |
| 36 | Bounded session and job admission, media, undo storage and the repair log. Added atomic rotation, compact deployment receipts, leased recovery records, abandoned sandbox cleanup and explicit legacy-media removal. | Local retention and interruption tests cover quota pressure, corruption, concurrent writers and preserved undo. A multi-day soak with real devices and external services remains open. |
| 37–39 | Validated schemas before normalization. Shared planning between preview and migration, wrote backups before mutation and marked completion last. Updated the quickstart, trust, proxy, capture and recovery instructions. | Config and migration fixtures passed. Clean-machine validation is pending. |
| 40–41 | Validated build assets, added reversible replacement for the application, executables and native manifests, and separated distribution preparation and verification. | Rollback fixtures passed. Public signing, notarization, stapling and a fresh-machine launch remain open. |
| 42 | Restored the Linux X11 feature and reconciled the lockfiles. | The all-features FlightDeck example passed Cargo check for x86_64-unknown-linux-gnu. Native execution is pending. |

### Initial local evidence

- The initial Tier D invocation passed A and B, then stopped in C at a microphone test that expected a request alone to report active recording. The corrected test requires an actual event. The full all-features Rust rerun passed 186 tests with zero ignored. Later changes passed the affected bridge, authorization and Studio checks, including the new deployment receipt case.
- Formatting, warnings-as-errors Clippy, both facade configurations, the FlightDeck example, seven offline fuzz targets, security invariants, rustdoc, shell syntax, release kill switches, all three release binaries and the Swift release helper passed. The Swift suite passed 28 tests. The installer was tested in a temporary directory with failures and abrupt exits at each swap.
- The final web build, bundle size checks, TypeScript, 40 web tests and packaged asset manifest passed. All 119 positive and negative custom-rule fixtures passed. The 46-rule static audit reported zero findings.
- Chrome exercised a local simulation against the backend through diagnosis, refresh, manual staging, rejection, Watch, discard and logout. The release CLI ran a separate local provider fixture through failed and successful verification, restart, force rejection and undo. These disposable tests disabled WebAuthn. They do not establish physical key support.
- In a short run of 768 simulated diagnoses the session list stopped at 256. Resident memory measured 24,736 KiB at 256 and 25,328 KiB at 768. The disposable project and config files did not grow. Restart cleared the transient diagnoses. This run did not include sustained capture or repeated file mutation.
- The remaining steps were checked separately after the original Tier C failure. There is no passing Tier D result for this working tree. Before the job recovery work, the release audit reported 178 modified files, 42 untracked files and zero content findings. A disposable Git copy of all 335 source inputs passed the clean-room audit. That check cannot certify the actual Git revision or upstream diff.

### Follow-up on recovery and retention

The Studio **Jobs** panel loads earlier operations after unlock and refresh. A dropped connection leaves the worker supervised. Cancellation stops before promotion or deployment, and the server checks the operation ID again before accepting a second request. The private status file contains no prompts, media, stdout or credentials. It keeps up to 256 recent terminal records for seven days, separately from active and unresolved operations.

| Failure or pressure | Local result |
|---|---|
| Duplicate approval while verification ran | The server refused the second request. Cancellation left the source unchanged. |
| Lost client connection after approval | The worker finished once. Status survived relaunch and ordinary undo restored the original file. |
| Forced exit during verification | A new process marked the job interrupted and reclaimed the abandoned staging directories. |
| Forced exit during a harmless offline command | The restarted process showed an uncertain outcome, refused the same operation ID and preserved its claim. |
| Exit between domain commit and status update | Startup checks the exact backup manifest or deployment receipt. A durable success can settle the record. A claim alone cannot. |
| Storage pressure | The repair log keeps workspace generation and sequence data plus retained backup evidence. Backups have separate count and byte limits. Admission fails before a live change if necessary evidence cannot fit. |
| Unowned or active files | Cleanup skips unrecognized contents and active leases. The optional legacy cleanup applies to recognized expired files in the whole journal. It was exercised on fixtures only. |

See [the recovery procedure](README.md#recover-a-long-running-operation) for status lookup, cancellation and retention limits. The implementation uses fixed defaults. An uncertain external effect still requires independent verification. The checks use isolated local projects, with simulated diagnosis or an inert test provider.

#### Follow-up validation

- The rebuilt release CLI ran 768 simulated diagnoses, staged 48 proposals, rejected 24 and applied the other 24 before undoing each one. All 840 tracked jobs succeeded. At the 256th and 768th diagnoses, resident memory measured 26,064 and 26,112 KiB respectively. Disk usage in the disposable project and config tree grew from 93,777 to 134,398 bytes as undo and journal records accumulated. The final sample contained 256 sessions and 256 job records. After restart there were zero transient sessions, 256 job records and 24 backup directories. This short run does not predict multi-day storage use.
- Chrome used the built Studio and release backend, reloaded during verification, cancelled the recovered operation, rejected the staged proposal and confirmed that logout cleared job history from the page. The fixture source was unchanged. The web build, bundle budgets, typecheck, 42 tests and asset validation passed.
- The focused Rust checks passed across the bridge, Studio, app, CLI, sandbox and repair crates. The repair suite passed 30 tests, including competing admissions at capacity and successful undo after quota exhaustion. Formatting, warnings-as-errors Clippy, the three release binaries, 119 rule fixtures and the static audit passed. The Linux check compiled the example for the target without launching a Linux process.
- The current source set includes 178 modified and 44 untracked files. It must pass the local release gate as an approved revision before shipment. The clean snapshot check is separate from the working tree gate.

### Remaining release sequence

1. **Candidate integrity.** Review the pending tracked and untracked files together, including the lockfiles, new modules, web sources, installer scripts, fixture hashes and policy rules. From the approved clean revision, install locked web dependencies and run `./scripts/verify-local.sh --tier d`. Require exit zero, zero dirty paths and zero findings. Stop on a missing tool or artifact.
2. **Trust and real capture.** On a clean Mac use strict mode with an approved authenticator. Enroll, restart, unlock, approve a staged repair, undo and log out. Verify the old session cannot act after logout or a project switch. Repeat capture after permission denial, helper exit and microphone mute. Test browser, screen, configured SSH and device feeds. Compare the first and retried attachment digests at the approved provider and confirm the configured recipient and proxy logs.
3. **Installed clients.** Exercise the packaged browser extension and native host with ephemeral listener ports. Inspect and select a disposable page, interrupt batch delivery, restart the worker and confirm ordered recovery. Confirm Escape, lock and a changed target stop collection and invalidate the old grant. Exercise the widget on an allowed and a denied origin.
4. **Long-duration validation.** Use the limits in the [operator guide](README.md#storage-and-cleanup) for a multi-day workload on a representative workstation. Mix capture, approval, cancellation, external tools and restarts. Check resident memory, disk usage, session visibility and recovery after process interruption. Do not delete a claim to get past an uncertain deployment. Verify the external target independently.
5. **Platform and distribution.** Exercise the example and local gates on native Linux before claiming Linux support. For public macOS delivery, prepare a Developer ID candidate, notarize and staple it, run `--verify-distribution`, then test launch, permissions, upgrade and rollback on a clean machine. Keep the prior verified package available until those checks pass.
