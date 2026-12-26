# CyberShield architecture

CyberShield scans pull request changes and presents results in the Security Center. For current rules, see `/api/rules`.

```mermaid
flowchart LR
  UI[React Security Center] -->|REST API| API[Express API]
  GH[GitHub] -->|signed webhook| API
  API --> Pipeline[Scan pipeline]
  Pipeline --> Scanner[Static scanner and rules]
  Pipeline --> AI[AI provider]
  Pipeline --> DB[(SQLite)]
  API --> DB
  Pipeline -->|fetch files and optionally post comment| GH
  AI -. optional redacted requests .-> LLM[OpenAI-compatible endpoint]
```

In development Vite serves the client and proxies `/api` to Express (default `127.0.0.1:4000`); `CYBERSHIELD_API` overrides the proxy target. In production Express serves the built client and API on one port. See [app.ts](../server/src/app.ts) and [vite.config.ts](../client/vite.config.ts).

## Request and scan lifecycle

```mermaid
sequenceDiagram
  participant G as GitHub
  participant A as Express API
  participant P as Scan pipeline
  participant D as SQLite
  participant U as User
  G->>A: pull_request webhook
  A->>A: Verify HMAC and event/action
  A->>D: Upsert repository and PR
  A-->>G: 202 queued
  A->>P: Start background scan
  U->>A: POST /api/pulls/:id/scan
  A->>P: Run manual scan
  P->>D: Create running scan
  P->>G: Fetch changed files (GitHub source)
  P->>P: Static analysis and AI enrichment
  P->>D: Track findings
  P->>G: Optionally post summary
  P->>D: Complete scan and record activity
  P-->>A: Outcome
  A-->>U: Manual scan response
```

The diagram combines alternative triggers. Webhooks require a configured secret and a valid signature before processing; only supported pull request actions with auto-scan enabled queue work. Manual scans await the outcome. See [webhooks.ts](../server/src/routes/webhooks.ts) and [api.ts](../server/src/routes/api.ts).

## Pipeline

1. [pipeline.ts](../server/src/pipeline.ts) creates a running scan and obtains demo fixtures or GitHub PR files. Removed files and files without patches are skipped; content may fall back to patch text. No scannable files fails the scan.
2. [diff.ts](../server/src/utils/diff.ts) parses changed lines. [scanner.ts](../server/src/engine/scanner.ts) applies [rules](../server/src/rules/) and taint analysis, with rule-specific context. Diff scoping focuses findings on proposed changes and provides PR line anchors; it is not a full repository audit.
3. [provider.ts](../server/src/ai/provider.ts) enriches findings using the built-in engine or an optional external provider. Severity counts produce a risk score and grade.
4. Findings are upserted and missing findings resolved; a summary is generated. Posting depends on settings and credentials; demo comments are simulated. The scan and activity are finalized.

## Data and identity

[db.ts](../server/src/db.ts) defines `repositories`, `pull_requests`, `scans`, `findings`, `activity`, and `settings`. A repository has many PRs, a PR has many scans and findings, and findings reference their repository, PR and latest scan. `(repo_id, number)` identifies a PR; `(pull_request_id, fingerprint)` identifies a finding. Activity stores repository name and PR number rather than foreign keys; settings are key/value rows. Indexes cover finding status, severity, PR, repository and first-seen time, scan PR and start time, and activity creation time.

[hash.ts](../server/src/utils/hash.ts) hashes rule ID, path, starting line and whitespace-normalized matched line (limited to 240 characters) with SHA-256, using a 16-character prefix. The same fingerprint within a PR updates occurrences; changed location or content can produce a new identity.

## Boundaries and failures

- Settings, including tokens, are stored in local SQLite; API responses mask secrets. Protect the database. The app has no built-in user authentication; use a private network or authenticated proxy.
- Webhooks use HMAC verification on the raw body. A missing secret is rejected with 403 and an invalid signature with 401.
- Demo fixtures are local and comments simulated; GitHub sources require appropriate access. GitHub permission or rate-limit failures can fail collection; inspect the scan error and credentials.
- External AI receives redacted finding data and PR context; redaction is pattern-based, not a guarantee. Provider failures fall back to built-in analysis and record an error. Comment posting failures are logged without failing the scan. An empty set of scannable files fails rather than reporting a clean scan.

### SQLite startup and recovery

Startup compares SQLite's `user_version` with the ordered migrations in
`server/src/migrations.ts`. Unversioned databases start at zero. Version 1 uses
the original idempotent schema, preserving existing rows. A newer database is refused.

Before upgrading a populated file, SQLite writes a consistent snapshot (including
committed WAL changes) via `VACUUM INTO` to `backups/` beside the database, normally
`data/backups/`. Allow space for another copy of the database. A failed backup stops
startup. All pending steps and their version updates commit together under a write lock.
A failed step rolls back the batch. Correct the failure and restart to retry.

For manual recovery, stop all writers, preserve the database and its WAL/SHM files
together, and copy the snapshot to a fresh path. Point `DATABASE_URL` at that copy
and verify it with a compatible server version before resuming service.
