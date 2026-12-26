import { randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS repositories (
  id            TEXT PRIMARY KEY,
  full_name     TEXT NOT NULL UNIQUE,
  name          TEXT NOT NULL,
  owner         TEXT NOT NULL,
  description   TEXT,
  default_branch TEXT NOT NULL DEFAULT 'main',
  is_private    INTEGER NOT NULL DEFAULT 0,
  language      TEXT,
  url           TEXT NOT NULL,
  source        TEXT NOT NULL DEFAULT 'github',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  last_scan_at  TEXT
);

CREATE TABLE IF NOT EXISTS pull_requests (
  id           TEXT PRIMARY KEY,
  repo_id      TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  number       INTEGER NOT NULL,
  title        TEXT NOT NULL DEFAULT '',
  author       TEXT NOT NULL DEFAULT '',
  state        TEXT NOT NULL DEFAULT 'open',
  head_ref     TEXT NOT NULL DEFAULT '',
  base_ref     TEXT NOT NULL DEFAULT '',
  head_sha     TEXT NOT NULL DEFAULT '',
  base_sha     TEXT NOT NULL DEFAULT '',
  url          TEXT NOT NULL DEFAULT '',
  additions    INTEGER NOT NULL DEFAULT 0,
  deletions    INTEGER NOT NULL DEFAULT 0,
  changed_files INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL,
  updated_at   TEXT NOT NULL,
  merged_at    TEXT,
  UNIQUE (repo_id, number)
);

CREATE TABLE IF NOT EXISTS scans (
  id              TEXT PRIMARY KEY,
  pull_request_id TEXT NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  status          TEXT NOT NULL,
  trigger         TEXT NOT NULL DEFAULT 'manual',
  started_at      TEXT NOT NULL,
  completed_at    TEXT,
  duration_ms     INTEGER,
  files_scanned   INTEGER NOT NULL DEFAULT 0,
  lines_scanned   INTEGER NOT NULL DEFAULT 0,
  additions       INTEGER NOT NULL DEFAULT 0,
  deletions       INTEGER NOT NULL DEFAULT 0,
  risk_score      INTEGER NOT NULL DEFAULT 0,
  risk_grade      TEXT NOT NULL DEFAULT 'A',
  counts_json     TEXT NOT NULL DEFAULT '{}',
  ai_mode         TEXT NOT NULL DEFAULT 'offline',
  analysis_source TEXT NOT NULL DEFAULT 'cybershield-ai',
  comment_posted  INTEGER NOT NULL DEFAULT 0,
  comment_simulated INTEGER NOT NULL DEFAULT 0,
  comment_url     TEXT,
  comment_body    TEXT,
  head_sha        TEXT,
  base_sha        TEXT,
  error           TEXT
);

CREATE TABLE IF NOT EXISTS findings (
  id              TEXT PRIMARY KEY,
  scan_id         TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  pull_request_id TEXT NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  repo_id         TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  rule_id         TEXT NOT NULL,
  rule_name       TEXT NOT NULL,
  category        TEXT NOT NULL,
  severity        TEXT NOT NULL,
  score           INTEGER NOT NULL DEFAULT 0,
  confidence      TEXT NOT NULL DEFAULT 'medium',
  taint           TEXT NOT NULL DEFAULT 'none',
  cwe             TEXT,
  owasp           TEXT,
  title           TEXT NOT NULL,
  message         TEXT NOT NULL DEFAULT '',
  impact          TEXT NOT NULL DEFAULT '',
  remediation     TEXT NOT NULL DEFAULT '',
  file            TEXT NOT NULL,
  line_start      INTEGER NOT NULL DEFAULT 1,
  line_end        INTEGER NOT NULL DEFAULT 1,
  snippet_json    TEXT NOT NULL DEFAULT '[]',
  status          TEXT NOT NULL DEFAULT 'open',
  fingerprint     TEXT NOT NULL,
  first_seen_at   TEXT NOT NULL,
  last_seen_at    TEXT NOT NULL,
  resolved_at     TEXT,
  occurrences     INTEGER NOT NULL DEFAULT 1,
  ai_json         TEXT,
  UNIQUE (pull_request_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS activity (
  id            TEXT PRIMARY KEY,
  type          TEXT NOT NULL,
  repo_full_name TEXT NOT NULL,
  pr_number     INTEGER,
  title         TEXT NOT NULL,
  message       TEXT NOT NULL,
  severity      TEXT,
  meta_json     TEXT,
  created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  delivery_id   TEXT PRIMARY KEY,
  event         TEXT NOT NULL,
  action        TEXT,
  repository    TEXT,
  received_at   TEXT NOT NULL,
  status        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_analyses (
  fingerprint   TEXT NOT NULL,
  model         TEXT NOT NULL,
  prompt_version TEXT NOT NULL,
  analysis_json TEXT NOT NULL,
  created_at    TEXT NOT NULL,
  last_used_at  TEXT NOT NULL,
  PRIMARY KEY (fingerprint, model, prompt_version)
);

CREATE INDEX IF NOT EXISTS idx_ai_analyses_last_used
ON ai_analyses(last_used_at);

CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_pr ON findings(pull_request_id);
CREATE INDEX IF NOT EXISTS idx_findings_repo ON findings(repo_id);
CREATE INDEX IF NOT EXISTS idx_findings_seen ON findings(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_scans_pr ON scans(pull_request_id);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_activity_created ON activity(created_at);
CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_received ON webhook_deliveries(received_at);
`;

interface Migration {
  version: number;
  name: string;
  up(db: DatabaseSync): void;
}

const migrations: readonly Migration[] = [
  { version: 1, name: 'initial schema', up: db => db.exec(SCHEMA) },
];

function version(db: DatabaseSync, latest: number): number {
  const value = Number(db.prepare('PRAGMA user_version').get()!.user_version);
  // SQLite permits negative versions, but slice() treats them as offsets from the end.
  if (value < 0 || value > latest) throw new Error(`Unsupported database version ${value}`);
  return value;
}

export function migrate(db: DatabaseSync, databasePath: string, steps = migrations): void {
  for (const [index, step] of steps.entries()) {
    if (step.version !== index + 1) throw new Error('Migration versions must be consecutive from 1');
  }
  const current = version(db, steps.length);
  if (current === steps.length) return;

  // VACUUM INTO includes committed WAL pages and cannot run inside a transaction.
  if (databasePath !== ':memory:' && db.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get()) {
    const directory = join(dirname(databasePath), 'backups');
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const file = join(directory, `pre-migration-v${current}-${randomUUID()}.db`);
    try {
      db.prepare('VACUUM INTO ?').run(file);
    } catch (cause) {
      throw new Error('Could not back up SQLite database before migration', { cause });
    }
  }

  db.exec('BEGIN IMMEDIATE');
  try {
    // Another process may have upgraded the database while we waited for the lock.
    const lockedVersion = version(db, steps.length);
    for (const step of steps.slice(lockedVersion)) {
      try {
        step.up(db);
        db.exec(`PRAGMA user_version = ${step.version}`);
      } catch (cause) {
        throw new Error(`Migration ${step.version} (${step.name}) failed`, { cause });
      }
    }
    db.exec('COMMIT');
  } catch (error) {
    // INSERT OR ROLLBACK may have already ended the transaction. Older Node
    // releases lack isTransaction, so still attempt cleanup there.
    if (db.isTransaction !== false) {
      try {
        db.exec('ROLLBACK');
      } catch (rollbackError) {
        if (!(rollbackError instanceof Error && rollbackError.message.includes('no transaction is active'))) {
          throw new AggregateError([error, rollbackError], 'SQLite migration and rollback both failed');
        }
      }
    }
    throw error;
  }
}
