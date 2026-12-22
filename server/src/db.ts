/**
 * CyberShield persistence layer — SQLite via Node's built-in `node:sqlite`.
 * Zero native dependencies; the database file lives at config.databasePath.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import { config } from './config';
import {
  type ActivityEvent,
  type AppSettings,
  type Finding,
  type FindingAiAnalysis,
  type FindingStatus,
  type PullRequest,
  type Repository,
  type RuleCategory,
  type Scan,
  type ScanCounts,
  type Severity,
  type StatsOverview,
  type TrendPoint,
  SEVERITIES,
  SEVERITY_WEIGHT,
} from './types';
import { newId } from './utils/hash';

export const emptyCounts = (): ScanCounts => ({
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0,
});

/** Composite 0–100 risk score from a severity histogram. */
export function computeRiskScore(counts: Partial<ScanCounts>): number {
  let sum = 0;
  for (const s of SEVERITIES) sum += (counts[s] ?? 0) * SEVERITY_WEIGHT[s];
  return Math.max(0, Math.min(100, Math.round(100 * (1 - Math.exp(-sum / 18)))));
}

export function gradeFor(score: number): 'A' | 'B' | 'C' | 'D' | 'F' {
  if (score < 10) return 'A';
  if (score < 30) return 'B';
  if (score < 55) return 'C';
  if (score < 80) return 'D';
  return 'F';
}

type Row = Record<string, unknown>;

interface FindingsFilter {
  severity?: Severity[];
  category?: RuleCategory[];
  status?: FindingStatus[];
  repo?: string;
  ruleId?: string;
  q?: string;
  minScore?: number;
  sort?: 'score' | 'firstSeen' | 'lastSeen';
}

const DEFAULT_SETTINGS: AppSettings = {
  githubToken: config.githubToken,
  githubWebhookSecret: config.githubWebhookSecret,
  githubAutoScan: config.githubAutoScan,
  githubAllowedRepos: config.githubAllowedRepos,
  postComments: true,
  postInlineComments: true,
  aiMode: config.aiMode,
  aiBaseUrl: config.aiBaseUrl,
  aiApiKey: config.aiApiKey,
  aiModel: config.aiModel,
  aiMaxFindings: config.aiMaxFindings,
  minSeverity: config.minSeverity,
  maxFilesPerScan: config.maxFilesPerScan,
};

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

CREATE TABLE IF NOT EXISTS inline_comments (
  pull_request_id TEXT NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
  head_sha        TEXT NOT NULL,
  fingerprint     TEXT NOT NULL,
  created_at      TEXT NOT NULL,
  PRIMARY KEY (pull_request_id, head_sha, fingerprint)
);
`;

const nowIso = (): string => new Date().toISOString();

class CyberShieldDb {
  private db: DatabaseSync;
  private stmtCache = new Map<string, StatementSync>();

  constructor(databasePath: string = config.databasePath) {
    if (databasePath !== ':memory:') {
      fs.mkdirSync(path.dirname(databasePath), { recursive: true });
    }
    this.db = new DatabaseSync(databasePath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec(SCHEMA);
    this.pruneWebhookDeliveries();
  }

  private stmt(sql: string): StatementSync {
    let s = this.stmtCache.get(sql);
    if (!s) {
      s = this.db.prepare(sql);
      this.stmtCache.set(sql, s);
    }
    return s;
  }

  run(sql: string, ...params: unknown[]): void {
    this.stmt(sql).run(...(params as never[]));
  }

  get<T = Row>(sql: string, ...params: unknown[]): T | undefined {
    return this.stmt(sql).get(...(params as never[])) as T | undefined;
  }

  all<T = Row>(sql: string, ...params: unknown[]): T[] {
    return this.stmt(sql).all(...(params as never[])) as T[];
  }

  close(): void {
    try {
      this.db.close();
    } catch {
      /* already closed */
    }
  }
  getCachedAnalysis(
    fingerprint: string,
    model: string,
    promptVersion: string,
  ): FindingAiAnalysis | undefined {
    const row = this.get<{ analysis_json: string }>(
      `SELECT analysis_json FROM ai_analyses
       WHERE fingerprint = ? AND model = ? AND prompt_version = ?`,
      fingerprint,
      model,
      promptVersion,
    );

    if (!row) return undefined;

    this.run(
      `UPDATE ai_analyses SET last_used_at = ?
       WHERE fingerprint = ? AND model = ? AND prompt_version = ?`,
      nowIso(),
      fingerprint,
      model,
      promptVersion,
    );

    try {
      return JSON.parse(row.analysis_json) as FindingAiAnalysis;
    } catch {
      return undefined;
    }
  }

  saveCachedAnalysis(
    fingerprint: string,
    model: string,
    promptVersion: string,
    analysis: FindingAiAnalysis,
  ): void {
    const timestamp = nowIso();

    this.run(
      `INSERT INTO ai_analyses
         (fingerprint, model, prompt_version, analysis_json, created_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(fingerprint, model, prompt_version)
       DO UPDATE SET
         analysis_json = excluded.analysis_json,
         last_used_at = excluded.last_used_at`,
      fingerprint,
      model,
      promptVersion,
      JSON.stringify(analysis),
      timestamp,
      timestamp,
    );
  }

  pruneAnalysisCache(maxEntries = 1000): void {
    const limit = Math.max(1, Math.floor(maxEntries));

    this.run(
      `DELETE FROM ai_analyses
       WHERE rowid NOT IN (
         SELECT rowid FROM ai_analyses
         ORDER BY last_used_at DESC
         LIMIT ?
       )`,
      limit,
    );
  }

  // ── Webhook deliveries ──────────────────────────────────────────────────

  /**
   * Record a webhook delivery by its `X-GitHub-Delivery` id. Returns false
   * when the id was already recorded, meaning the delivery is a duplicate.
   */
  recordWebhookDelivery(input: {
    deliveryId: string;
    event: string;
    action?: string | null;
    repository?: string | null;
    status: string;
  }): boolean {
    this.pruneWebhookDeliveries();
    const existing = this.get('SELECT 1 FROM webhook_deliveries WHERE delivery_id = ?', input.deliveryId);
    if (existing) return false;
    this.run(
      `INSERT INTO webhook_deliveries (delivery_id, event, action, repository, received_at, status)
       VALUES (?, ?, ?, ?, ?, ?)`,
      input.deliveryId,
      input.event,
      input.action ?? null,
      input.repository ?? null,
      nowIso(),
      input.status,
    );
    return true;
  }

  updateWebhookDeliveryStatus(deliveryId: string, status: string): void {
    this.run('UPDATE webhook_deliveries SET status = ? WHERE delivery_id = ?', status, deliveryId);
  }

  /** Forget deliveries older than `maxAgeDays`; GitHub only redelivers recent ones. */
  pruneWebhookDeliveries(maxAgeDays = 7): void {
    const cutoff = new Date(Date.now() - maxAgeDays * 24 * 60 * 60 * 1000).toISOString();
    this.run('DELETE FROM webhook_deliveries WHERE received_at < ?', cutoff);
  }

  // ── Settings ────────────────────────────────────────────────────────────

  getSettings(): AppSettings {
    const rows = this.all<{ key: string; value: string }>('SELECT key, value FROM settings');
    const overrides: Record<string, unknown> = {};
    for (const r of rows) {
      try {
        overrides[r.key] = JSON.parse(r.value);
      } catch {
        overrides[r.key] = r.value;
      }
    }
    return { ...DEFAULT_SETTINGS, ...overrides } as AppSettings;
  }

  saveSettings(patch: Partial<AppSettings>): AppSettings {
    const merged = { ...this.getSettings(), ...patch };
    const allowed: Array<keyof AppSettings> = [
      'githubToken',
      'githubWebhookSecret',
      'githubAutoScan',
      'githubAllowedRepos',
      'postComments',
      'postInlineComments',
      'aiMode',
      'aiBaseUrl',
      'aiApiKey',
      'aiModel',
      'aiMaxFindings',
      'minSeverity',
      'maxFilesPerScan',
    ];
    for (const key of allowed) {
      const value = merged[key];
      this.run(
        `INSERT INTO settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
        key,
        JSON.stringify(value),
      );
    }
    return merged;
  }

  getPostedInlineFingerprints(pullRequestId: string, headSha: string): Set<string> {
    if (!headSha) return new Set();
    const rows = this.all<{ fingerprint: string }>(
      'SELECT fingerprint FROM inline_comments WHERE pull_request_id = ? AND head_sha = ?',
      pullRequestId,
      headSha,
    );
    return new Set(rows.map((r) => r.fingerprint));
  }

  recordPostedInlineFingerprints(pullRequestId: string, headSha: string, fingerprints: string[]): void {
    if (!headSha || fingerprints.length === 0) return;
    const ts = nowIso();
    for (const fp of fingerprints) {
      this.run(
        `INSERT OR IGNORE INTO inline_comments (pull_request_id, head_sha, fingerprint, created_at)
         VALUES (?, ?, ?, ?)`,
        pullRequestId,
        headSha,
        fp,
        ts,
      );
    }
  }

  // ── Repositories ────────────────────────────────────────────────────────

  upsertRepository(input: {
    fullName: string;
    name: string;
    owner: string;
    description?: string | null;
    defaultBranch?: string;
    isPrivate?: boolean;
    language?: string | null;
    url?: string;
    source?: 'demo' | 'github';
  }): Repository {
    const existing = this.get<{ id: string }>('SELECT id FROM repositories WHERE full_name = ?', input.fullName);
    const ts = nowIso();
    if (existing) {
      this.run(
        `UPDATE repositories SET description = COALESCE(?, description),
           language = COALESCE(?, language), url = COALESCE(?, url),
           updated_at = ? WHERE id = ?`,
        input.description ?? null,
        input.language ?? null,
        input.url ?? null,
        ts,
        existing.id,
      );
    } else {
      this.run(
        `INSERT INTO repositories
           (id, full_name, name, owner, description, default_branch, is_private, language, url, source, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        newId('repo'),
        input.fullName,
        input.name,
        input.owner,
        input.description ?? null,
        input.defaultBranch ?? 'main',
        input.isPrivate ? 1 : 0,
        input.language ?? null,
        input.url ?? `https://github.com/${input.fullName}`,
        input.source ?? 'github',
        ts,
        ts,
      );
    }
    return this.getRepository(input.fullName)!;
  }

  getRepository(fullName: string): Repository | undefined {
    const row = this.get<Row>('SELECT * FROM repositories WHERE full_name = ?', fullName);
    return row ? this.mapRepository(row) : undefined;
  }

  getRepositoryById(id: string): Repository | undefined {
    const row = this.get<Row>('SELECT * FROM repositories WHERE id = ?', id);
    return row ? this.mapRepository(row) : undefined;
  }

  listRepositories(): Repository[] {
    const rows = this.all<Row>('SELECT * FROM repositories ORDER BY full_name COLLATE NOCASE');
    return rows.map((r) => this.mapRepository(r));
  }

  private mapRepository(row: Row): Repository {
    const fullName = String(row.full_name);
    const counts = this.openCountsForRepo(String(row.id));
    const scans = Number(
      this.get<{ n: number }>(
        `SELECT COUNT(*) AS n FROM scans s JOIN pull_requests p ON p.id = s.pull_request_id
         WHERE p.repo_id = ? AND s.status = 'completed'`,
        String(row.id),
      )?.n ?? 0,
    );
    const riskScore = computeRiskScore(counts);
    return {
      id: String(row.id),
      fullName,
      name: String(row.name),
      owner: String(row.owner),
      description: (row.description as string) ?? null,
      defaultBranch: String(row.default_branch),
      isPrivate: Number(row.is_private) === 1,
      language: (row.language as string) ?? null,
      url: String(row.url),
      source: (row.source as 'demo' | 'github') ?? 'github',
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      lastScanAt: (row.last_scan_at as string) ?? null,
      openPrs: Number(
        this.get<{ n: number }>(
          `SELECT COUNT(*) AS n FROM pull_requests WHERE repo_id = ? AND state = 'open'`,
          String(row.id),
        )?.n ?? 0,
      ),
      scans,
      counts,
      riskScore,
      riskGrade: gradeFor(riskScore),
    };
  }

  // ── Pull requests ───────────────────────────────────────────────────────

  upsertPullRequest(input: {
    repoId: string;
    number: number;
    title: string;
    author: string;
    state: 'open' | 'closed' | 'merged';
    headRef: string;
    baseRef: string;
    headSha: string;
    baseSha: string;
    url: string;
    additions?: number;
    deletions?: number;
    changedFiles?: number;
    createdAt?: string;
    updatedAt?: string;
    mergedAt?: string | null;
  }): PullRequest {
    const existing = this.get<{ id: string }>(
      'SELECT id FROM pull_requests WHERE repo_id = ? AND number = ?',
      input.repoId,
      input.number,
    );
    const ts = nowIso();
    if (existing) {
      this.run(
        `UPDATE pull_requests SET title = ?, author = ?, state = ?, head_ref = ?, base_ref = ?,
           head_sha = ?, base_sha = ?, url = ?, additions = ?, deletions = ?, changed_files = ?,
           updated_at = ?, merged_at = ?
         WHERE id = ?`,
        input.title,
        input.author,
        input.state,
        input.headRef,
        input.baseRef,
        input.headSha,
        input.baseSha,
        input.url,
        input.additions ?? 0,
        input.deletions ?? 0,
        input.changedFiles ?? 0,
        input.updatedAt ?? ts,
        input.mergedAt ?? null,
        existing.id,
      );
      return this.getPullRequest(existing.id)!;
    }
    const id = newId('pr');
    this.run(
      `INSERT INTO pull_requests
         (id, repo_id, number, title, author, state, head_ref, base_ref, head_sha, base_sha, url,
          additions, deletions, changed_files, created_at, updated_at, merged_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.repoId,
      input.number,
      input.title,
      input.author,
      input.state,
      input.headRef,
      input.baseRef,
      input.headSha,
      input.baseSha,
      input.url,
      input.additions ?? 0,
      input.deletions ?? 0,
      input.changedFiles ?? 0,
      input.createdAt ?? ts,
      input.updatedAt ?? ts,
      input.mergedAt ?? null,
    );
    return this.getPullRequest(id)!;
  }

  getPullRequest(id: string): PullRequest | undefined {
    const row = this.get<Row>('SELECT * FROM pull_requests WHERE id = ?', id);
    return row ? this.mapPullRequest(row) : undefined;
  }

  getPullByKey(repoFullName: string, number: number): PullRequest | undefined {
    const row = this.get<Row>(
      `SELECT p.* FROM pull_requests p
       JOIN repositories r ON r.id = p.repo_id
       WHERE r.full_name = ? AND p.number = ?`,
      repoFullName,
      number,
    );
    return row ? this.mapPullRequest(row) : undefined;
  }

  listPullRequests(filter: {
    repo?: string;
    state?: 'open' | 'closed' | 'merged';
    q?: string;
    limit?: number;
    offset?: number;
  }): { items: PullRequest[]; total: number } {
    const where: string[] = [];
    const params: unknown[] = [];
    if (filter.repo) {
      where.push('r.full_name = ?');
      params.push(filter.repo);
    }
    if (filter.state) {
      where.push('p.state = ?');
      params.push(filter.state);
    }
    if (filter.q) {
      where.push('(p.title LIKE ? OR p.author LIKE ? OR r.full_name LIKE ?)');
      const like = `%${filter.q}%`;
      params.push(like, like, like);
    }
    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const total = Number(
      this.get<{ n: number }>(
        `SELECT COUNT(*) AS n FROM pull_requests p JOIN repositories r ON r.id = p.repo_id ${whereSql}`,
        ...params,
      )?.n ?? 0,
    );
    const rows = this.all<Row>(
      `SELECT p.* FROM pull_requests p JOIN repositories r ON r.id = p.repo_id
       ${whereSql} ORDER BY p.updated_at DESC LIMIT ? OFFSET ?`,
      ...params,
      filter.limit ?? 50,
      filter.offset ?? 0,
    );
    return { items: rows.map((r) => this.mapPullRequest(r)), total };
  }

  private mapPullRequest(row: Row): PullRequest {
    const id = String(row.id);
    const latestScan = this.latestScanForPr(id);
    const findingCounts = this.countsForPr(id, ['open', 'acknowledged']);
    const riskScore = computeRiskScore(findingCounts);
    return {
      id,
      repoId: String(row.repo_id),
      repoFullName: String(
        this.get<{ full_name: string }>('SELECT full_name FROM repositories WHERE id = ?', String(row.repo_id))
          ?.full_name ?? '',
      ),
      number: Number(row.number),
      title: String(row.title),
      author: String(row.author),
      state: String(row.state) as PullRequest['state'],
      headRef: String(row.head_ref),
      baseRef: String(row.base_ref),
      headSha: String(row.head_sha),
      baseSha: String(row.base_sha),
      url: String(row.url),
      additions: Number(row.additions),
      deletions: Number(row.deletions),
      changedFiles: Number(row.changed_files),
      createdAt: String(row.created_at),
      updatedAt: String(row.updated_at),
      mergedAt: (row.merged_at as string) ?? null,
      latestScan,
      counts: latestScan?.counts ?? emptyCounts(),
      findingCounts,
      riskScore,
      riskGrade: gradeFor(riskScore),
    };
  }

  // ── Scans ───────────────────────────────────────────────────────────────

  insertScan(input: {
    pullRequestId: string;
    status: Scan['status'];
    trigger: Scan['trigger'];
    aiMode: Scan['aiMode'];
    analysisSource?: Scan['analysisSource'];
    headSha?: string;
    baseSha?: string;
    startedAt?: string;
  }): Scan {
    const id = newId('scan');
    this.run(
      `INSERT INTO scans
         (id, pull_request_id, status, trigger, started_at, ai_mode, analysis_source, head_sha, base_sha)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      id,
      input.pullRequestId,
      input.status,
      input.trigger,
      input.startedAt ?? nowIso(),
      input.aiMode,
      input.analysisSource ?? 'cybershield-ai',
      input.headSha ?? null,
      input.baseSha ?? null,
    );
    return this.getScan(id)!;
  }

  completeScan(
    id: string,
    input: {
      status: 'completed' | 'failed';
      filesScanned: number;
      linesScanned: number;
      additions: number;
      deletions: number;
      riskScore: number;
      counts: ScanCounts;
      analysisSource: Scan['analysisSource'];
      commentPosted?: boolean;
      commentSimulated?: boolean;
      commentUrl?: string | null;
      commentBody?: string | null;
      error?: string | null;
      /** Explicit completion timestamp, used when backdating demo scans. */
      completedAt?: string;
      /** Explicit duration, used when backdating demo scans. */
      durationMs?: number;
    },
  ): void {
    const started = this.get<{ started_at: string }>('SELECT started_at FROM scans WHERE id = ?', id);
    const startedAt = started ? Date.parse(started.started_at) : Date.now();
    const completedAt = input.completedAt ?? nowIso();
    const durationMs = input.durationMs ?? Math.max(0, Date.now() - startedAt);
    this.run(
      `UPDATE scans SET status = ?, completed_at = ?, duration_ms = ?, files_scanned = ?,
         lines_scanned = ?, additions = ?, deletions = ?, risk_score = ?, risk_grade = ?,
         counts_json = ?, analysis_source = ?, comment_posted = ?, comment_simulated = ?,
         comment_url = ?, comment_body = ?, error = ?
       WHERE id = ?`,
      input.status,
      completedAt,
      Math.max(0, durationMs),
      input.filesScanned,
      input.linesScanned,
      input.additions,
      input.deletions,
      input.riskScore,
      gradeFor(input.riskScore),
      JSON.stringify(input.counts),
      input.analysisSource,
      input.commentPosted ? 1 : 0,
      input.commentSimulated ? 1 : 0,
      input.commentUrl ?? null,
      input.commentBody ?? null,
      input.error ?? null,
      id,
    );
  }

  getScan(id: string): Scan | undefined {
    const row = this.get<Row>('SELECT * FROM scans WHERE id = ?', id);
    return row ? this.mapScan(row) : undefined;
  }

  latestScanForPr(pullRequestId: string): Scan | undefined {
    const row = this.get<Row>(
      `SELECT * FROM scans WHERE pull_request_id = ?
       ORDER BY started_at DESC, rowid DESC LIMIT 1`,
      pullRequestId,
    );
    return row ? this.mapScan(row) : undefined;
  }

  listScansForPr(pullRequestId: string, limit = 20): Scan[] {
    return this.all<Row>(
      'SELECT * FROM scans WHERE pull_request_id = ? ORDER BY started_at DESC LIMIT ?',
      pullRequestId,
      limit,
    ).map((r) => this.mapScan(r));
  }

  private mapScan(row: Row): Scan {
    const pullRequestId = String(row.pull_request_id);
    const pr = this.get<Row>('SELECT title, author, number, repo_id FROM pull_requests WHERE id = ?', pullRequestId);
    const repo = pr
      ? this.get<{ full_name: string }>('SELECT full_name FROM repositories WHERE id = ?', String(pr.repo_id))
      : undefined;
    let counts = emptyCounts();
    try {
      counts = { ...emptyCounts(), ...(JSON.parse(String(row.counts_json ?? '{}')) as ScanCounts) };
    } catch {
      /* keep empty */
    }
    return {
      id: String(row.id),
      pullRequestId,
      repoFullName: repo?.full_name ?? '',
      prNumber: pr ? Number(pr.number) : 0,
      prTitle: pr ? String(pr.title) : '',
      prAuthor: pr ? String(pr.author) : '',
      status: String(row.status) as Scan['status'],
      trigger: String(row.trigger) as Scan['trigger'],
      startedAt: String(row.started_at),
      completedAt: (row.completed_at as string) ?? null,
      durationMs: (row.duration_ms as number) ?? null,
      filesScanned: Number(row.files_scanned),
      linesScanned: Number(row.lines_scanned),
      additions: Number(row.additions),
      deletions: Number(row.deletions),
      riskScore: Number(row.risk_score),
      riskGrade: String(row.risk_grade) as Scan['riskGrade'],
      counts,
      aiMode: String(row.ai_mode) as Scan['aiMode'],
      analysisSource: String(row.analysis_source) as Scan['analysisSource'],
      commentPosted: Number(row.comment_posted) === 1,
      commentSimulated: Number(row.comment_simulated) === 1,
      commentUrl: (row.comment_url as string) ?? null,
      commentBody: (row.comment_body as string) ?? null,
      headSha: (row.head_sha as string) ?? null,
      baseSha: (row.base_sha as string) ?? null,
      error: (row.error as string) ?? null,
    };
  }

  // ── Findings ────────────────────────────────────────────────────────────

  /**
   * Persist findings for a scan with vulnerability tracking:
   *  - new fingerprint → opened
   *  - existing + previously resolved → reopened
   *  - existing + analyst false-positive → preserved
   */
  upsertFindings(input: {
    scanId: string;
    pullRequestId: string;
    repoId: string;
    findings: Array<Omit<Finding, 'id' | 'scanId' | 'pullRequestId' | 'repoId' | 'repoFullName' | 'prNumber'>>;
    /** Observation timestamp; backdated for historical demo scans. */
    seenAt?: string;
  }): { opened: number; reopened: number; total: number } {
    const ts = input.seenAt ?? nowIso();
    let opened = 0;
    let reopened = 0;
    for (const f of input.findings) {
      const existing = this.get<Row>(
        'SELECT id, status, occurrences, first_seen_at FROM findings WHERE pull_request_id = ? AND fingerprint = ?',
        input.pullRequestId,
        f.fingerprint,
      );
      if (!existing) {
        this.run(
          `INSERT INTO findings
             (id, scan_id, pull_request_id, repo_id, rule_id, rule_name, category, severity, score,
              confidence, taint, cwe, owasp, title, message, impact, remediation, file, line_start,
              line_end, snippet_json, status, fingerprint, first_seen_at, last_seen_at, occurrences, ai_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 1, ?)`,
          newId('find'),
          input.scanId,
          input.pullRequestId,
          input.repoId,
          f.ruleId,
          f.ruleName,
          f.category,
          f.severity,
          f.score,
          f.confidence,
          f.taint,
          f.cwe ?? null,
          f.owasp ?? null,
          f.title,
          f.message,
          f.impact,
          f.remediation,
          f.file,
          f.lineStart,
          f.lineEnd,
          JSON.stringify(f.snippet),
          f.fingerprint,
          f.firstSeenAt || ts,
          ts,
          f.ai ? JSON.stringify(f.ai) : null,
        );
        opened += 1;
      } else {
        const status = String(existing.status) as FindingStatus;
        const nextStatus: FindingStatus = status === 'resolved' ? 'open' : status;
        if (status === 'resolved') reopened += 1;
        this.run(
          `UPDATE findings SET scan_id = ?, severity = ?, score = ?, confidence = ?, taint = ?,
             title = ?, message = ?, impact = ?, remediation = ?, file = ?, line_start = ?, line_end = ?,
             snippet_json = ?, status = ?, last_seen_at = ?, resolved_at = ?, occurrences = ?, ai_json = ?,
             cwe = COALESCE(?, cwe), owasp = COALESCE(?, owasp)
           WHERE id = ?`,
          input.scanId,
          f.severity,
          f.score,
          f.confidence,
          f.taint,
          f.title,
          f.message,
          f.impact,
          f.remediation,
          f.file,
          f.lineStart,
          f.lineEnd,
          JSON.stringify(f.snippet),
          nextStatus,
          ts,
          status === 'resolved' ? ts : null,
          Number(existing.occurrences) + 1,
          f.ai ? JSON.stringify(f.ai) : null,
          f.cwe ?? null,
          f.owasp ?? null,
          String(existing.id),
        );
      }
    }
    return { opened, reopened, total: input.findings.length };
  }

  private mapFinding(row: Row, repoFullNameHint?: string, prNumberHint?: number): Finding {
    const repoFullName =
      repoFullNameHint ??
      String(
        this.get<{ full_name: string }>('SELECT full_name FROM repositories WHERE id = ?', String(row.repo_id))
          ?.full_name ?? '',
      );
    const prNumber =
      prNumberHint ??
      Number(
        this.get<{ number: number }>('SELECT number FROM pull_requests WHERE id = ?', String(row.pull_request_id))
          ?.number ?? 0,
      );
    let snippet: Finding['snippet'] = [];
    try {
      snippet = JSON.parse(String(row.snippet_json ?? '[]')) as Finding['snippet'];
    } catch {
      /* empty snippet */
    }
    let ai: Finding['ai'] = null;
    if (row.ai_json) {
      try {
        ai = JSON.parse(String(row.ai_json)) as Finding['ai'];
      } catch {
        ai = null;
      }
    }
    return {
      id: String(row.id),
      scanId: String(row.scan_id),
      pullRequestId: String(row.pull_request_id),
      repoId: String(row.repo_id),
      repoFullName,
      prNumber,
      ruleId: String(row.rule_id),
      ruleName: String(row.rule_name),
      category: String(row.category) as RuleCategory,
      severity: String(row.severity) as Severity,
      score: Number(row.score),
      confidence: String(row.confidence) as Finding['confidence'],
      taint: String(row.taint) as Finding['taint'],
      cwe: (row.cwe as string) ?? undefined,
      owasp: (row.owasp as string) ?? undefined,
      title: String(row.title),
      message: String(row.message),
      impact: String(row.impact),
      remediation: String(row.remediation),
      file: String(row.file),
      lineStart: Number(row.line_start),
      lineEnd: Number(row.line_end),
      snippet,
      status: String(row.status) as FindingStatus,
      fingerprint: String(row.fingerprint),
      firstSeenAt: String(row.first_seen_at),
      lastSeenAt: String(row.last_seen_at),
      resolvedAt: (row.resolved_at as string) ?? null,
      occurrences: Number(row.occurrences),
      ai,
    };
  }

  getFinding(id: string): Finding | undefined {
    const row = this.get<Row>('SELECT * FROM findings WHERE id = ?', id);
    return row ? this.mapFinding(row) : undefined;
  }

  /**
   * GitHub URL of the exact file and line a finding points at, pinned to the
   * scanned head commit. Null for demo repositories, when no head SHA is
   * known, or when the stored repository URL is not a web URL — the UI hides
   * the "Open in GitHub" action instead of showing a broken link.
   */
  findingSourceUrl(finding: Finding): string | null {
    const row = this.get<Row>(
      `SELECT r.source AS repo_source, r.url AS repo_url,
              s.head_sha AS scan_head_sha, p.head_sha AS pr_head_sha
       FROM repositories r
       JOIN pull_requests p ON p.id = ?
       LEFT JOIN scans s ON s.id = ?
       WHERE r.id = ?`,
      finding.pullRequestId,
      finding.scanId,
      finding.repoId,
    );
    if (!row || row.repo_source === 'demo') return null;
    const repoUrl = String(row.repo_url ?? '').replace(/\/+$/, '');
    const headSha = String(row.scan_head_sha ?? '') || String(row.pr_head_sha ?? '');
    if (!/^https?:\/\//.test(repoUrl) || !headSha || !finding.file) return null;
    const encodedPath = finding.file
      .split('/')
      .filter(Boolean)
      .map((segment) => encodeURIComponent(segment))
      .join('/');
    if (!encodedPath) return null;
    const anchor = finding.lineStart > 0 ? `#L${finding.lineStart}` : '';
    return `${repoUrl}/blob/${encodeURIComponent(headSha)}/${encodedPath}${anchor}`;
  }

  findingsForScan(scanId: string): Finding[] {
    return this.all<Row>('SELECT * FROM findings WHERE scan_id = ?', scanId).map((r) => this.mapFinding(r));
  }

  findingsForPullRequest(pullRequestId: string): Finding[] {
    return this.all<Row>(
      'SELECT * FROM findings WHERE pull_request_id = ? ORDER BY score DESC, line_start',
      pullRequestId,
    ).map((r) => this.mapFinding(r));
  }

  /** Open (open + acknowledged) severity histogram for a repository. */
  countsForRepo(repoId: string): ScanCounts {
    return this.openCountsForRepo(repoId);
  }

  /** Open findings grouped by rule for a repository. */
  topRulesForRepo(repoId: string, limit = 6): Array<{ ruleId: string; ruleName: string; severity: Severity; count: number }> {
    return this.all<Row>(
      `SELECT rule_id, rule_name, severity, COUNT(*) AS n FROM findings
       WHERE repo_id = ? AND status IN ('open','acknowledged')
       GROUP BY rule_id ORDER BY n DESC LIMIT ?`,
      repoId,
      limit,
    ).map((r) => ({
      ruleId: String(r.rule_id),
      ruleName: String(r.rule_name),
      severity: String(r.severity) as Severity,
      count: Number(r.n),
    }));
  }

  /** Most recent scans across the platform (dashboard feed). */
  recentScans(limit = 8): Scan[] {
    return this.all<Row>('SELECT * FROM scans ORDER BY started_at DESC LIMIT ?', limit).map((r) => this.mapScan(r));
  }

  private findingsFilterClause(filter: FindingsFilter): { join: string; whereSql: string; params: unknown[] } {
    const where: string[] = [];
    const params: unknown[] = [];
    if (filter.severity?.length) {
      where.push(`f.severity IN (${filter.severity.map(() => '?').join(',')})`);
      params.push(...filter.severity);
    }
    if (filter.category?.length) {
      where.push(`f.category IN (${filter.category.map(() => '?').join(',')})`);
      params.push(...filter.category);
    }
    if (filter.status?.length) {
      where.push(`f.status IN (${filter.status.map(() => '?').join(',')})`);
      params.push(...filter.status);
    }
    if (filter.repo) {
      where.push('r.full_name = ?');
      params.push(filter.repo);
    }
    if (filter.ruleId) {
      where.push('f.rule_id = ?');
      params.push(filter.ruleId);
    }
    if (filter.minScore !== undefined) {
      where.push('f.score >= ?');
      params.push(filter.minScore);
    }
    if (filter.q) {
      where.push('(f.title LIKE ? OR f.file LIKE ? OR f.message LIKE ? OR r.full_name LIKE ?)');
      const like = `%${filter.q}%`;
      params.push(like, like, like, like);
    }
    return {
      join: 'FROM findings f JOIN repositories r ON r.id = f.repo_id JOIN pull_requests p ON p.id = f.pull_request_id',
      whereSql: where.length ? `WHERE ${where.join(' AND ')}` : '',
      params,
    };
  }

  private findingsOrderBy(sort: FindingsFilter['sort']): string {
    return sort === 'firstSeen'
      ? 'f.first_seen_at DESC'
      : sort === 'lastSeen'
        ? 'f.last_seen_at DESC'
        : 'f.score DESC, f.first_seen_at DESC';
  }

  listFindings(
    filter: FindingsFilter & { page?: number; limit?: number },
  ): { items: Finding[]; total: number; page: number; limit: number } {
    const { join, whereSql, params } = this.findingsFilterClause(filter);
    const total = Number(this.get<{ n: number }>(`SELECT COUNT(*) AS n ${join} ${whereSql}`, ...params)?.n ?? 0);
    const orderBy = this.findingsOrderBy(filter.sort);
    const limit = Math.min(200, Math.max(1, filter.limit ?? 25));
    const page = Math.max(1, filter.page ?? 1);
    const rows = this.all<Row>(
      `SELECT f.* ${join} ${whereSql} ORDER BY ${orderBy} LIMIT ? OFFSET ?`,
      ...params,
      limit,
      (page - 1) * limit,
    );
    return { items: rows.map((r) => this.mapFinding(r)), total, page, limit };
  }

  /** Export every matching finding up to a hard cap, without pagination. */
  listFindingsForExport(
    filter: FindingsFilter,
    maxRows = 10_000,
  ): { items: Finding[]; truncated: boolean } {
    const { join, whereSql, params } = this.findingsFilterClause(filter);
    const orderBy = this.findingsOrderBy(filter.sort);
    const cap = Math.min(10_000, Math.max(1, Math.floor(maxRows)));
    const rows = this.all<Row>(
      `SELECT f.*, r.full_name AS export_repo_full_name, p.number AS export_pr_number
       ${join} ${whereSql} ORDER BY ${orderBy} LIMIT ?`,
      ...params,
      cap + 1,
    );
    const truncated = rows.length > cap;
    const items = rows.slice(0, cap).map((row) =>
      this.mapFinding(
        row,
        String(row.export_repo_full_name ?? ''),
        Number(row.export_pr_number ?? 0),
      ),
    );
    return { items, truncated };
  }

  updateFindingStatus(id: string, status: FindingStatus): Finding | undefined {
    const ts = nowIso();
    this.run(
      `UPDATE findings SET status = ?, resolved_at = ? WHERE id = ?`,
      status,
      status === 'resolved' ? ts : null,
      id,
    );
    return this.getFinding(id);
  }

  /** Atomically update multiple findings in one transaction, skipping unknown IDs. */
  bulkUpdateFindingStatus(
    ids: string[],
    status: FindingStatus,
  ): {
    updated: number;
    skipped: number;
    updatedIds: string[];
    skippedIds: string[];
    updatedFindings: Finding[];
  } {
    const ts = nowIso();
    const updatedIds: string[] = [];
    const skippedIds: string[] = [];
    const updatedFindings: Finding[] = [];
    const labels: Record<FindingStatus, string> = {
      open: 'reopened',
      acknowledged: 'acknowledged',
      resolved: 'resolved',
      false_positive: 'marked as false positive',
    };
    const eventType =
      status === 'resolved'
        ? 'finding.resolved'
        : status === 'false_positive'
          ? 'finding.false_positive'
          : status === 'acknowledged'
            ? 'finding.acknowledged'
            : 'finding.reopened';

    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const id of ids) {
        const existing = this.getFinding(id);
        if (!existing) {
          skippedIds.push(id);
          continue;
        }
        this.run(
          `UPDATE findings SET status = ?, resolved_at = ? WHERE id = ?`,
          status,
          status === 'resolved' ? ts : null,
          id,
        );
        const updated = this.getFinding(id);
        if (!updated) {
          skippedIds.push(id);
          continue;
        }
        this.addActivity(eventType, {
          repoFullName: existing.repoFullName,
          prNumber: existing.prNumber,
          title: `${existing.ruleId} ${labels[status]}`,
          message: `${existing.ruleName} · ${existing.file}:${existing.lineStart}`,
          severity: existing.severity,
        });
        updatedIds.push(id);
        updatedFindings.push(updated);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return {
      updated: updatedIds.length,
      skipped: skippedIds.length,
      updatedIds,
      skippedIds,
      updatedFindings,
    };
  }

  /** Reopen findings for a PR that are no longer present in a new scan. */
  markMissingFindingsResolved(scanId: string, pullRequestId: string, seenFingerprints: Set<string>): number {
    const rows = this.all<Row>(
      `SELECT id, fingerprint FROM findings
       WHERE pull_request_id = ? AND status IN ('open', 'acknowledged')`,
      pullRequestId,
    );
    let closed = 0;
    for (const row of rows) {
      if (!seenFingerprints.has(String(row.fingerprint))) {
        this.run(
          `UPDATE findings SET status = 'resolved', resolved_at = ?, last_seen_at = ?, scan_id = ?
           WHERE id = ?`,
          tsNow(),
          tsNow(),
          scanId,
          String(row.id),
        );
        closed += 1;
      }
    }
    return closed;
  }

  private countsForPr(pullRequestId: string, statuses: FindingStatus[]): ScanCounts {
    const counts = emptyCounts();
    const rows = this.all<{ severity: string; n: number }>(
      `SELECT severity, COUNT(*) AS n FROM findings
       WHERE pull_request_id = ? AND status IN (${statuses.map(() => '?').join(',')})
       GROUP BY severity`,
      pullRequestId,
      ...statuses,
    );
    for (const r of rows) {
      if ((SEVERITIES as readonly string[]).includes(r.severity)) {
        counts[r.severity as Severity] = Number(r.n);
      }
    }
    return counts;
  }

  private openCountsForRepo(repoId: string): ScanCounts {
    const counts = emptyCounts();
    const rows = this.all<{ severity: string; n: number }>(
      `SELECT severity, COUNT(*) AS n FROM findings
       WHERE repo_id = ? AND status IN ('open', 'acknowledged') GROUP BY severity`,
      repoId,
    );
    for (const r of rows) {
      if ((SEVERITIES as readonly string[]).includes(r.severity)) {
        counts[r.severity as Severity] = Number(r.n);
      }
    }
    return counts;
  }

  // ── Activity ────────────────────────────────────────────────────────────

  addActivity(
    type: ActivityEvent['type'],
    input: {
      repoFullName: string;
      prNumber?: number | null;
      title: string;
      message: string;
      severity?: Severity | null;
      meta?: Record<string, unknown> | null;
      /** Event timestamp; backdated for historical demo activity. */
      createdAt?: string;
    },
  ): void {
    this.run(
      `INSERT INTO activity (id, type, repo_full_name, pr_number, title, message, severity, meta_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      newId('act'),
      type,
      input.repoFullName,
      input.prNumber ?? null,
      input.title,
      input.message,
      input.severity ?? null,
      input.meta ? JSON.stringify(input.meta) : null,
      input.createdAt ?? nowIso(),
    );
    // keep the feed bounded
    this.run(
      `DELETE FROM activity WHERE id NOT IN
       (SELECT id FROM activity ORDER BY created_at DESC LIMIT 500)`,
    );
  }

  listActivity(limit = 30): ActivityEvent[] {
    return this.all<Row>('SELECT * FROM activity ORDER BY created_at DESC LIMIT ?', limit).map((row) => {
      let meta: Record<string, unknown> | null = null;
      if (row.meta_json) {
        try {
          meta = JSON.parse(String(row.meta_json)) as Record<string, unknown>;
        } catch {
          meta = null;
        }
      }
      return {
        id: String(row.id),
        type: String(row.type) as ActivityEvent['type'],
        repoFullName: String(row.repo_full_name),
        prNumber: (row.pr_number as number) ?? null,
        title: String(row.title),
        message: String(row.message),
        severity: (row.severity as Severity) ?? null,
        meta,
        createdAt: String(row.created_at),
      };
    });
  }

  // ── Analytics ───────────────────────────────────────────────────────────

  overview(days = 30): StatsOverview {
    const now = new Date();
    const since = new Date(now.getTime() - (days - 1) * 86400_000);
    since.setHours(0, 0, 0, 0);
    const sinceIso = since.toISOString();

    const totals = {
      scans: Number(this.get<{ n: number }>("SELECT COUNT(*) AS n FROM scans WHERE status = 'completed'")?.n ?? 0),
      pullRequests: Number(this.get<{ n: number }>('SELECT COUNT(*) AS n FROM pull_requests')?.n ?? 0),
      repositories: Number(this.get<{ n: number }>('SELECT COUNT(*) AS n FROM repositories')?.n ?? 0),
      findings: Number(this.get<{ n: number }>('SELECT COUNT(*) AS n FROM findings')?.n ?? 0),
      openFindings: Number(
        this.get<{ n: number }>(
          `SELECT COUNT(*) AS n FROM findings WHERE status IN ('open','acknowledged')`,
        )?.n ?? 0,
      ),
      criticalOpen: Number(
        this.get<{ n: number }>(
          `SELECT COUNT(*) AS n FROM findings WHERE severity = 'critical' AND status IN ('open','acknowledged')`,
        )?.n ?? 0,
      ),
      resolvedFindings: Number(
        this.get<{ n: number }>("SELECT COUNT(*) AS n FROM findings WHERE status = 'resolved'")?.n ?? 0,
      ),
      falsePositives: Number(
        this.get<{ n: number }>("SELECT COUNT(*) AS n FROM findings WHERE status = 'false_positive'")?.n ?? 0,
      ),
    };

    const severityDist = emptyCounts();
    for (const r of this.all<{ severity: string; n: number }>(
      `SELECT severity, COUNT(*) AS n FROM findings
       WHERE status IN ('open','acknowledged') GROUP BY severity`,
    )) {
      if ((SEVERITIES as readonly string[]).includes(r.severity)) severityDist[r.severity as Severity] = Number(r.n);
    }

    const categoryDist: Record<string, number> = {};
    for (const r of this.all<{ category: string; n: number }>(
      `SELECT category, COUNT(*) AS n FROM findings
       WHERE status IN ('open','acknowledged') GROUP BY category ORDER BY n DESC`,
    )) {
      categoryDist[r.category] = Number(r.n);
    }

    const topRules: StatsOverview['topRules'] = this.all<Row>(
      `SELECT rule_id, rule_name, category, severity, COUNT(*) AS n FROM findings
       WHERE status IN ('open','acknowledged') GROUP BY rule_id ORDER BY n DESC LIMIT 8`,
    ).map((r) => ({
      ruleId: String(r.rule_id),
      ruleName: String(r.rule_name),
      category: String(r.category) as RuleCategory,
      severity: String(r.severity) as Severity,
      count: Number(r.n),
    }));

    const topRepos: StatsOverview['topRepos'] = this.listRepositories()
      .map((repo) => ({
        fullName: repo.fullName,
        riskScore: repo.riskScore,
        riskGrade: repo.riskGrade,
        openFindings: SEVERITIES.reduce((acc, s) => acc + repo.counts[s], 0),
        scans: repo.scans,
      }))
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 6);

    const coverage = {
      autoScans: Number(
        this.get<{ n: number }>("SELECT COUNT(*) AS n FROM scans WHERE trigger = 'webhook'")?.n ?? 0,
      ),
      webhookScans: Number(this.get<{ n: number }>("SELECT COUNT(*) AS n FROM scans WHERE trigger = 'webhook'")?.n ?? 0),
      manualScans: Number(
        this.get<{ n: number }>("SELECT COUNT(*) AS n FROM scans WHERE trigger IN ('manual','api')")?.n ?? 0,
      ),
      demoScans: Number(this.get<{ n: number }>("SELECT COUNT(*) AS n FROM scans WHERE trigger = 'demo'")?.n ?? 0),
      commentsPosted: Number(this.get<{ n: number }>('SELECT COUNT(*) AS n FROM scans WHERE comment_posted = 1')?.n ?? 0),
    };
    coverage.autoScans = coverage.webhookScans;

    const mtr = this.get<{ avg: number | null }>(
      `SELECT AVG((julianday(resolved_at) - julianday(first_seen_at)) * 24) AS avg
       FROM findings WHERE resolved_at IS NOT NULL`,
    );
    const meanTimeToRemediateHours = mtr?.avg != null ? Math.round(Number(mtr.avg) * 10) / 10 : null;

    const trend = this.trend(days);

    // Overall platform risk = risk of all currently open findings.
    const openCounts = severityDist;
    const riskScore = computeRiskScore(openCounts);

    return {
      totals,
      riskScore,
      riskGrade: gradeFor(riskScore),
      coverage,
      severityDist,
      categoryDist,
      trend,
      topRules,
      topRepos,
      meanTimeToRemediateHours,
    };
  }

  trend(days = 30): TrendPoint[] {
    const points: TrendPoint[] = [];
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    start.setDate(start.getDate() - (days - 1));
    const byDate = new Map<string, TrendPoint>();
    for (let i = 0; i < days; i++) {
      const d = new Date(start.getTime() + i * 86400_000);
      const date = d.toISOString().slice(0, 10);
      const point: TrendPoint = { date, scans: 0, total: 0, counts: emptyCounts() };
      byDate.set(date, point);
      points.push(point);
    }
    for (const r of this.all<{ day: string; n: number }>(
      `SELECT substr(started_at, 1, 10) AS day, COUNT(*) AS n FROM scans
       WHERE status = 'completed' AND started_at >= ? GROUP BY day`,
      start.toISOString(),
    )) {
      const p = byDate.get(String(r.day).slice(0, 10));
      if (p) p.scans = Number(r.n);
    }
    for (const r of this.all<{ day: string; severity: string; n: number }>(
      `SELECT substr(first_seen_at, 1, 10) AS day, severity, COUNT(*) AS n FROM findings
       WHERE first_seen_at >= ? AND status != 'false_positive' GROUP BY day, severity`,
      start.toISOString(),
    )) {
      const p = byDate.get(String(r.day).slice(0, 10));
      if (p && (SEVERITIES as readonly string[]).includes(r.severity)) {
        const sev = r.severity as Severity;
        p.counts[sev] += Number(r.n);
        p.total += Number(r.n);
      }
    }
    return points;
  }

  /** Simple full-text-ish search across findings for the command palette. */
  search(q: string, limit = 10): Array<{ type: string; label: string; sub: string; href: string }> {
    const like = `%${q}%`;
    const out: Array<{ type: string; label: string; sub: string; href: string }> = [];
    for (const r of this.all<Row>(
      `SELECT p.id, p.number, p.title, r.full_name FROM pull_requests p
       JOIN repositories r ON r.id = p.repo_id
       WHERE p.title LIKE ? OR r.full_name LIKE ? LIMIT ?`,
      like,
      like,
      limit,
    )) {
      out.push({
        type: 'pull',
        label: String(r.title),
        sub: `${r.full_name} #${r.number}`,
        href: `/pulls/${r.id}`,
      });
    }
    for (const r of this.all<Row>(
      `SELECT f.id, f.rule_name, f.file, r.full_name FROM findings f
       JOIN repositories r ON r.id = f.repo_id
       WHERE f.title LIKE ? OR f.file LIKE ? OR f.rule_id LIKE ? LIMIT ?`,
      like,
      like,
      like,
      limit,
    )) {
      out.push({
        type: 'finding',
        label: String(r.rule_name),
        sub: `${r.full_name} · ${r.file}`,
        href: `/findings?f=${encodeURIComponent(String(r.id))}`,
      });
    }
    return out.slice(0, limit);
  }

  stats(): { tables: Record<string, number> } {
    const tables: Record<string, number> = {};
    for (const t of ['repositories', 'pull_requests', 'scans', 'findings', 'activity']) {
      tables[t] = Number(this.get<{ n: number }>(`SELECT COUNT(*) AS n FROM ${t}`)?.n ?? 0);
    }
    return { tables };
  }
}

function tsNow(): string {
  return new Date().toISOString();
}

export const db = new CyberShieldDb();
export default db;
