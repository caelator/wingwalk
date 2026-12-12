# Review an unresolved offline deployment

Use `wingwalk reconcile-deploy` only when an offline command remains **uncertain** after Studio restarts and an operator has independent evidence of whether it ran. The command permanently retires one operation ID. It cannot run the command, certify success, grant approval or change a remote target.

## Collect evidence

1. In the authenticated Studio project, open **Jobs & undo** and find the deploy operation. The response to `POST /api/jobs` with `{"operationId":"<id>"}` includes `actionSha256` for an unresolved claim. Save the operation ID and that exact digest.
2. Verify that the worker stopped. Match a trusted execution log or audit record to the project, command, committed tree and attempt. A timeout or an absent success receipt alone cannot establish whether it ran. If the evidence is inconclusive, keep the job unresolved.
3. Save a relevant extract outside the workspace and journal. Keep secrets out of both files. Use `shasum -a 256 execution.log` to get the artifact digest. Use `pwd -P` inside the project to get the canonical workspace path.

## Write the operator review

Save the following fields in `review.json`, replacing the example values. Use `executed` if the process started, even if it failed. Use `not-executed` only with positive evidence that it never started.

```json
{
  "workspace": "/absolute/path/to/project",
  "operationId": "operation-1234567890",
  "actionSha256": "<64 hex digits from the unresolved job>",
  "artifactSha256": "<64 hex digits from execution.log>",
  "outcome": "executed",
  "verification": "The audited process start matches this attempt and the approved tree."
}
```

The review and artifact must be regular files, up to 16 KiB and 4 MiB respectively. The CLI checks their hashes and the job binding. The operator is responsible for verifying the contents and provenance of the artifact.

## Retire the operation

From the directory containing the two files, run the following command with the matching values.

```sh
wingwalk reconcile-deploy \
  --workspace /absolute/path/to/project \
  --operation-id operation-1234567890 \
  --evidence review.json \
  --artifact execution.log
```

Use `--journal-dir PATH` if the project uses a journal outside `~/.config/wingwalk/journal`. The command refuses an active worker, a conflicting claim or an existing success receipt. Keep both original files with the printed evidence digest. If interrupted before the job is updated, repeat with the same files.

**Jobs & undo** records an **interrupted** result in the **reviewed** phase, including the operator's outcome and the SHA-256 of the review. The journal stores no log contents or verification text. The ID remains spent after job history expires. Any new command requires a new ID and fresh authorization.
