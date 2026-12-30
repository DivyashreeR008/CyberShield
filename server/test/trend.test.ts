/**
 * Dashboard trend bucketing must use local calendar days in every timezone,
 * including early-morning timestamps before the UTC offset and DST transitions.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-trend-'));
let db!: (typeof import('../src/db'))['db'];

function localKey(d: Date): string {
  const y = String(d.getFullYear()).padStart(4, '0');
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
}

function localDate(offsetDays: number, hour: number, minute: number): Date {
  const now = new Date();
  return new Date(now.getFullYear(), now.getMonth(), now.getDate() + offsetDays, hour, minute, 0, 0);
}

before(async () => {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = path.join(tmpDir, 'trend.db');
  ({ db } = await import('../src/db.js'));
});

after(() => {
  try {
    db?.close();
  } catch {
    /* already closed */
  }
  rmSync(tmpDir, { recursive: true, force: true });
});

test('db.trend(7) buckets by local calendar day across midnight and window edges', () => {
  const repo = db.upsertRepository({
    fullName: 'acme/trend-test',
    name: 'trend-test',
    owner: 'acme',
    description: 'trend fixture',
    defaultBranch: 'main',
    language: 'TypeScript',
    isPrivate: false,
    url: 'https://github.com/acme/trend-test',
    source: 'demo',
  });
  const pr = db.upsertPullRequest({
    repoId: repo.id,
    number: 1,
    title: 'trend test pr',
    author: 'tester',
    state: 'open',
    headRef: 'feat',
    baseRef: 'main',
    headSha: 'abc123',
    baseSha: 'def456',
    url: 'https://github.com/acme/trend-test/pull/1',
    changedFiles: 1,
    additions: 1,
    deletions: 0,
    createdAt: localDate(-7, 23, 30).toISOString(),
    updatedAt: localDate(0, 0, 30).toISOString(),
    mergedAt: null,
  });

  const insertScan = (id: string, startedAt: Date, status = 'completed') => {
    db.run(
      `INSERT INTO scans (id, pull_request_id, status, trigger, started_at, completed_at, duration_ms)
       VALUES (?, ?, ?, 'manual', ?, ?, 10)`,
      id,
      pr.id,
      status,
      startedAt.toISOString(),
      startedAt.toISOString(),
    );
  };

  const insertFinding = (
    id: string,
    scanId: string,
    firstSeenAt: Date,
    severity = 'high',
    status = 'open',
  ) => {
    db.run(
      `INSERT INTO findings (id, scan_id, pull_request_id, repo_id, rule_id, rule_name, category, severity, score, confidence, title, file, status, fingerprint, first_seen_at, last_seen_at)
       VALUES (?, ?, ?, ?, 'TEST-1', 'Test Rule', 'injection', ?, 80, 'high', 't', 'a.ts', ?, ?, ?, ?)`,
      id,
      scanId,
      pr.id,
      repo.id,
      severity,
      status,
      `fp-${id}`,
      firstSeenAt.toISOString(),
      firstSeenAt.toISOString(),
    );
  };

  // Today at 00:30 local (still previous UTC day in IST/positive offsets).
  insertScan('scan-today', localDate(0, 0, 30));
  insertFinding('finding-today', 'scan-today', localDate(0, 0, 30), 'critical', 'open');
  insertFinding('finding-fp', 'scan-today', localDate(0, 0, 30), 'high', 'false_positive');
  insertScan('scan-failed', localDate(0, 0, 30), 'failed');

  // Earliest included local day (6 days ago at 00:30 local).
  insertScan('scan-oldest-in', localDate(-6, 0, 30));
  insertFinding('finding-oldest-in', 'scan-oldest-in', localDate(-6, 0, 30), 'medium', 'open');

  // Just outside window (7 days ago at 23:30 local).
  insertScan('scan-outside', localDate(-7, 23, 30));
  insertFinding('finding-outside', 'scan-outside', localDate(-7, 23, 30), 'high', 'open');

  const points = db.trend(7);
  assert.equal(points.length, 7);

  const expectedDates = Array.from({ length: 7 }, (_, i) => localKey(localDate(-6 + i, 12, 0)));
  assert.deepEqual(
    points.map((p) => p.date),
    expectedDates,
  );

  // Today's bucket receives the 00:30 local scan and critical finding only.
  const today = points[6]!;
  assert.equal(today.date, localKey(localDate(0, 12, 0)));
  assert.equal(today.scans, 1);
  assert.equal(today.total, 1);
  assert.equal(today.counts.critical, 1);
  assert.equal(today.counts.high, 0);

  // Oldest in-window bucket receives the -6d 00:30 local scan and medium finding.
  const oldest = points[0]!;
  assert.equal(oldest.date, localKey(localDate(-6, 12, 0)));
  assert.equal(oldest.scans, 1);
  assert.equal(oldest.total, 1);
  assert.equal(oldest.counts.medium, 1);

  // Total across window excludes the -7d 23:30 local row, failed scan, and false positive.
  assert.equal(
    points.reduce((sum, p) => sum + p.scans, 0),
    2,
  );
  assert.equal(
    points.reduce((sum, p) => sum + p.total, 0),
    2,
  );
});
