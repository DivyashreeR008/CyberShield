/**
 * Trend buckets are UTC days end to end. Under a non-UTC timezone the current
 * UTC day must still be the last bucket, and scans/findings either side of
 * UTC midnight must land in their own UTC day.
 * Runs against an isolated temporary SQLite database.
 */
process.env.TZ = 'America/Los_Angeles';

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-trend-'));

let db!: (typeof import('../src/db'))['db'];

// 2026-06-15T03:00Z is still 2026-06-14 evening in Los Angeles, so a
// local-midnight range would end on the 14th and drop the current UTC day.
const NOW = new Date('2026-06-15T03:00:00.000Z');
const BEFORE_MIDNIGHT = '2026-06-14T23:55:00.000Z';
const AFTER_MIDNIGHT = '2026-06-15T00:05:00.000Z';

before(async () => {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = `file:${path.join(tmpDir, 'test.db')}`;
  delete process.env.CORS_ORIGINS;

  ({ db } = await import('../src/db.js'));

  const repo = db.upsertRepository({
    fullName: 'acme/widgets',
    name: 'widgets',
    owner: 'acme',
    url: 'https://github.com/acme/widgets',
    source: 'github',
  });
  const pr = db.upsertPullRequest({
    repoId: repo.id,
    number: 1,
    title: 'Trend bucketing',
    author: 'alice',
    state: 'open',
    headRef: 'feature',
    baseRef: 'main',
    headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    baseSha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    url: 'https://github.com/acme/widgets/pull/1',
    changedFiles: 1,
    additions: 1,
    deletions: 0,
    createdAt: BEFORE_MIDNIGHT,
    updatedAt: AFTER_MIDNIGHT,
    mergedAt: null,
  });

  for (const startedAt of [BEFORE_MIDNIGHT, AFTER_MIDNIGHT]) {
    db.insertScan({
      pullRequestId: pr.id,
      status: 'completed',
      trigger: 'manual',
      aiMode: 'offline',
      headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      startedAt,
    });
  }

  const scan = db.insertScan({
    pullRequestId: pr.id,
    status: 'completed',
    trigger: 'manual',
    aiMode: 'offline',
    headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    startedAt: BEFORE_MIDNIGHT,
  });
  const finding = (i: number, firstSeenAt: string) => ({
    ruleId: `CS90${20 + i}`,
    ruleName: `Rule ${i}`,
    category: 'injection' as const,
    severity: 'high' as const,
    score: 80,
    confidence: 'high' as const,
    taint: 'confirmed' as const,
    title: `Finding ${i}`,
    message: 'plain message',
    impact: 'impact',
    remediation: 'remediation',
    file: 'src/plain.ts',
    lineStart: 1,
    lineEnd: 1,
    snippet: [],
    status: 'open' as const,
    fingerprint: `trend-${i}`,
    firstSeenAt,
    lastSeenAt: firstSeenAt,
    occurrences: 1,
    ai: null,
  });
  db.upsertFindings({
    scanId: scan.id,
    pullRequestId: pr.id,
    repoId: repo.id,
    findings: [
      finding(0, BEFORE_MIDNIGHT),
      finding(1, AFTER_MIDNIGHT),
      finding(2, AFTER_MIDNIGHT),
    ],
  });
  const fp = db.listFindings({}).items.find((f) => f.fingerprint === 'trend-2');
  assert.ok(fp, 'seeded false-positive candidate is missing');
  db.updateFindingStatus(fp.id, 'false_positive');
});

after(() => {
  try {
    db?.close();
  } catch {
    /* already closed */
  }
  rmSync(tmpDir, { recursive: true, force: true });
});

test('trend returns one ascending point per UTC day, ending today (UTC)', () => {
  const points = db.trend(3, NOW);
  assert.deepEqual(
    points.map((p) => p.date),
    ['2026-06-13', '2026-06-14', '2026-06-15'],
  );
});

test('scans either side of UTC midnight land in their UTC day', () => {
  const points = db.trend(3, NOW);
  // Two completed scans on the 14th (one seeded scan + the findings scan).
  assert.equal(points[1].scans, 2);
  assert.equal(points[2].scans, 1);
});

test('findings either side of UTC midnight land in their UTC day, false positives excluded', () => {
  const points = db.trend(3, NOW);
  assert.equal(points[1].total, 1);
  assert.equal(points[1].counts.high, 1);
  assert.equal(points[2].total, 1);
  assert.equal(points[2].counts.high, 1);
});
