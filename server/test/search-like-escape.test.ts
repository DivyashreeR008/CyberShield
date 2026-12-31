/**
 * LIKE wildcard escaping: searching for a literal `%`, `_` or `\` must only
 * match rows containing that character, not act as a SQL LIKE pattern.
 * Runs against an isolated temporary SQLite database.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-like-escape-'));

let db!: (typeof import('../src/db'))['db'];
let escapeLikePattern!: (typeof import('../src/db'))['escapeLikePattern'];

const PULL_TITLES = [
  'Reach 100% coverage',
  'Reach 1000 coverage',
  'Add snake_case handler',
  'Add snakeXcase handler',
  'Fix path C:\\temp handling',
  'Fix path C:temp handling',
];

const FINDING_TITLES = [
  'Discount 50% applied',
  'Discount 500 applied',
  'Uses my_var name',
  'Uses myXvar name',
  'Literal back\\slash in message',
  'Literal backslash in message',
];

before(async () => {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = path.join(tmpDir, 'cybershield-like-escape.db');
  delete process.env.CORS_ORIGINS;

  ({ db, escapeLikePattern } = await import('../src/db.js'));

  const repo = db.upsertRepository({
    fullName: 'acme/widgets',
    name: 'widgets',
    owner: 'acme',
    url: 'https://github.com/acme/widgets',
    source: 'github',
  });
  const now = new Date().toISOString();
  let firstPrId = '';
  PULL_TITLES.forEach((title, i) => {
    const pr = db.upsertPullRequest({
      repoId: repo.id,
      number: i + 1,
      title,
      author: 'alice',
      state: 'open',
      headRef: 'feature',
      baseRef: 'main',
      headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      baseSha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      url: `https://github.com/acme/widgets/pull/${i + 1}`,
      changedFiles: 1,
      additions: 1,
      deletions: 0,
      createdAt: now,
      updatedAt: now,
      mergedAt: null,
    });
    if (i === 0) firstPrId = pr.id;
  });

  const scan = db.insertScan({
    pullRequestId: firstPrId,
    status: 'completed',
    trigger: 'manual',
    aiMode: 'offline',
    headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
  });
  db.upsertFindings({
    scanId: scan.id,
    pullRequestId: firstPrId,
    repoId: repo.id,
    findings: FINDING_TITLES.map((title, i) => ({
      ruleId: `CS90${10 + i}`,
      ruleName: `Rule ${i}`,
      category: 'injection' as const,
      severity: 'high' as const,
      score: 80,
      confidence: 'high' as const,
      taint: 'confirmed' as const,
      title,
      message: 'plain message',
      impact: 'impact',
      remediation: 'remediation',
      file: 'src/plain.ts',
      lineStart: 1,
      lineEnd: 1,
      snippet: [],
      status: 'open' as const,
      fingerprint: `like-escape-${i}`,
      firstSeenAt: now,
      lastSeenAt: now,
      occurrences: 1,
      ai: null,
    })),
  });
});

after(() => {
  try {
    db?.close();
  } catch {
    /* already closed */
  }
  rmSync(tmpDir, { recursive: true, force: true });
});

test('escapeLikePattern escapes backslash, percent and underscore', () => {
  assert.equal(escapeLikePattern('100%'), '100\\%');
  assert.equal(escapeLikePattern('snake_case'), 'snake\\_case');
  assert.equal(escapeLikePattern('C:\\temp'), 'C:\\\\temp');
  assert.equal(escapeLikePattern('plain text'), 'plain text');
  assert.equal(escapeLikePattern('%_\\'), '\\%\\_\\\\');
});

test('pull request search treats %, _ and \\ literally', () => {
  const titles = (q: string) => db.listPullRequests({ q }).items.map((p) => p.title).sort();
  assert.deepEqual(titles('%'), ['Reach 100% coverage']);
  assert.deepEqual(titles('100%'), ['Reach 100% coverage']);
  assert.deepEqual(titles('_'), ['Add snake_case handler']);
  assert.deepEqual(titles('snake_case'), ['Add snake_case handler']);
  assert.deepEqual(titles('\\'), ['Fix path C:\\temp handling']);
  assert.deepEqual(titles('C:\\temp'), ['Fix path C:\\temp handling']);
});

test('findings search treats %, _ and \\ literally', () => {
  const titles = (q: string) => db.listFindings({ q, limit: 50 }).items.map((f) => f.title).sort();
  assert.deepEqual(titles('%'), ['Discount 50% applied']);
  assert.deepEqual(titles('50%'), ['Discount 50% applied']);
  assert.deepEqual(titles('_'), ['Uses my_var name']);
  assert.deepEqual(titles('my_var'), ['Uses my_var name']);
  assert.deepEqual(titles('\\'), ['Literal back\\slash in message']);
});

test('global search treats %, _ and \\ literally', () => {
  const labels = (q: string) => db.search(q, 50).map((r) => `${r.type}:${r.label}`).sort();
  assert.deepEqual(labels('%'), ['finding:Rule 0', 'pull:Reach 100% coverage']);
  assert.deepEqual(labels('_'), ['finding:Rule 2', 'pull:Add snake_case handler']);
  assert.deepEqual(labels('\\'), ['finding:Rule 4', 'pull:Fix path C:\\temp handling']);
});

test('normal substring search still works', () => {
  assert.deepEqual(
    db.listPullRequests({ q: 'coverage' }).items.map((p) => p.title).sort(),
    ['Reach 100% coverage', 'Reach 1000 coverage'],
  );
  assert.deepEqual(
    db.listFindings({ q: 'Discount', limit: 50 }).items.map((f) => f.title).sort(),
    ['Discount 50% applied', 'Discount 500 applied'],
  );
  assert.ok(db.search('coverage', 50).some((r) => r.type === 'pull'));
});
