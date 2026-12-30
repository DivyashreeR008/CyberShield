/**
 * Integration tests for DELETE /api/repos/:owner/:repo and cascading removal.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-delete-repo-'));

let server!: Server;
let base = '';
let db!: (typeof import('../src/db'))['db'];

function countForRepo(repoId: string, prId: string, scanId: string) {
  return {
    repositories: Number(db.get<{ n: number }>('SELECT COUNT(*) AS n FROM repositories WHERE id = ?', repoId)?.n ?? 0),
    pullRequests: Number(db.get<{ n: number }>('SELECT COUNT(*) AS n FROM pull_requests WHERE repo_id = ?', repoId)?.n ?? 0),
    scans: Number(db.get<{ n: number }>('SELECT COUNT(*) AS n FROM scans WHERE id = ? OR pull_request_id = ?', scanId, prId)?.n ?? 0),
    findings: Number(db.get<{ n: number }>('SELECT COUNT(*) AS n FROM findings WHERE repo_id = ?', repoId)?.n ?? 0),
  };
}

function seedRepoWithFinding(owner: string, name: string, source: 'demo' | 'github') {
  const fullName = `${owner}/${name}`;
  const now = new Date().toISOString();
  const repo = db.upsertRepository({
    fullName,
    owner,
    name,
    description: `${fullName} test repository`,
    defaultBranch: 'main',
    isPrivate: false,
    language: 'TypeScript',
    url: `https://github.com/${fullName}`,
    source,
  });
  const pr = db.upsertPullRequest({
    repoId: repo.id,
    number: 1,
    title: 'Test PR',
    author: 'tester',
    state: 'open',
    headRef: 'feat/test',
    baseRef: 'main',
    headSha: 'abc123',
    baseSha: 'def456',
    url: `https://github.com/${fullName}/pull/1`,
    changedFiles: 1,
    additions: 10,
    deletions: 0,
    createdAt: now,
    updatedAt: now,
    mergedAt: null,
  });
  const scan = db.insertScan({
    pullRequestId: pr.id,
    status: 'running',
    trigger: 'manual',
    aiMode: 'offline',
    headSha: 'abc123',
    baseSha: 'def456',
    startedAt: now,
  });
  db.completeScan(scan.id, {
    status: 'completed',
    filesScanned: 1,
    linesScanned: 10,
    additions: 10,
    deletions: 0,
    riskScore: 40,
    counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    analysisSource: 'cybershield-ai',
  });
  db.upsertFindings({
    scanId: scan.id,
    pullRequestId: pr.id,
    repoId: repo.id,
    findings: [
      {
        ruleId: 'CS1001',
        ruleName: 'Hardcoded Secret',
        category: 'secrets',
        severity: 'high',
        score: 70,
        confidence: 'high',
        taint: 'none',
        title: 'Hardcoded token',
        message: 'Detected hardcoded token.',
        impact: 'Credential exposure.',
        remediation: 'Move secret to env var.',
        file: 'src/config.ts',
        lineStart: 1,
        lineEnd: 1,
        snippet: [{ type: 'add', num: 1, text: 'const token = "secret";' }],
        status: 'open',
        fingerprint: `fp-${fullName}`,
        firstSeenAt: now,
        lastSeenAt: now,
        resolvedAt: null,
        occurrences: 1,
        ai: null,
      },
    ],
  });
  return { repo, pr, scan };
}

before(async () => {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = path.join(tmpDir, 'delete-repo.db');
  delete process.env.GITHUB_TOKEN;

  const { createApp } = await import('../src/app.js');
  ({ db } = await import('../src/db.js'));

  server = createApp().listen(0, '127.0.0.1');
  await once(server, 'listening');
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

after(async () => {
  if (server) {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
  try {
    db?.close();
  } catch {
    /* already closed */
  }
  rmSync(tmpDir, { recursive: true, force: true });
});

test('DELETE /api/repos/:owner/:repo removes target repo with cascade and preserves unrelated data', async () => {
  const target = seedRepoWithFinding('acme', 'target-repo', 'github');
  const unrelated = seedRepoWithFinding('acme', 'keep-repo', 'demo');

  db.addActivity('repo.added', {
    repoFullName: unrelated.repo.fullName,
    title: `Connected ${unrelated.repo.fullName}`,
    message: 'Unrelated activity event.',
  });

  // Verify pre-delete state.
  assert.deepEqual(countForRepo(target.repo.id, target.pr.id, target.scan.id), {
    repositories: 1,
    pullRequests: 1,
    scans: 1,
    findings: 1,
  });

  const externalFetchCalls: string[] = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (!url.startsWith(base)) {
      externalFetchCalls.push(url);
      throw new Error(`Unexpected external fetch: ${url}`);
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  try {
    const res = await fetch(`${base}/api/repos/acme/target-repo`, { method: 'DELETE' });
    const body = (await res.json()) as { ok: boolean; repository: string };
    assert.equal(res.status, 200);
    assert.deepEqual(body, { ok: true, repository: 'acme/target-repo' });

    // No GitHub or other external network call should be attempted.
    assert.deepEqual(externalFetchCalls, []);

    // Follow-up GET returns 404.
    const followUp = await fetch(`${base}/api/repos/acme/target-repo`);
    assert.equal(followUp.status, 404);

    // Target repo and all dependent rows are gone.
    assert.deepEqual(countForRepo(target.repo.id, target.pr.id, target.scan.id), {
      repositories: 0,
      pullRequests: 0,
      scans: 0,
      findings: 0,
    });

    // Unrelated repo and its dependent rows are untouched.
    assert.deepEqual(countForRepo(unrelated.repo.id, unrelated.pr.id, unrelated.scan.id), {
      repositories: 1,
      pullRequests: 1,
      scans: 1,
      findings: 1,
    });

    // Unrelated activity event still exists and repo.removed event was recorded.
    const events = db.listActivity(50);
    assert.ok(
      events.some(
        (e) => e.type === 'repo.added' && e.repoFullName === unrelated.repo.fullName,
      ),
      'expected unrelated activity event to remain',
    );
    assert.ok(
      events.some(
        (e) =>
          e.type === 'repo.removed' &&
          e.repoFullName === 'acme/target-repo' &&
          e.title === 'Removed acme/target-repo',
      ),
      'expected repo.removed activity event',
    );

    // Deleting the same repo a second time returns 404.
    const secondDelete = await fetch(`${base}/api/repos/acme/target-repo`, { method: 'DELETE' });
    const secondBody = (await secondDelete.json()) as { error: string };
    assert.equal(secondDelete.status, 404);
    assert.deepEqual(secondBody, { error: 'Repository not found: acme/target-repo' });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('DELETE /api/repos/:owner/:repo returns 404 for unknown repository', async () => {
  const res = await fetch(`${base}/api/repos/unknown-owner/unknown-repo`, { method: 'DELETE' });
  const body = (await res.json()) as { error: string };
  assert.equal(res.status, 404);
  assert.deepEqual(body, { error: 'Repository not found: unknown-owner/unknown-repo' });
});

test('DELETE /api/repos/:owner/:repo returns 400 for invalid owner or repo segments', async () => {
  const badOwner = await fetch(`${base}/api/repos/bad%20name/repo`, { method: 'DELETE' });
  const badOwnerBody = (await badOwner.json()) as { error: string };
  assert.equal(badOwner.status, 400);
  assert.deepEqual(badOwnerBody, { error: 'Invalid repository owner or name.' });

  const badRepo = await fetch(`${base}/api/repos/owner/bad%20repo`, { method: 'DELETE' });
  const badRepoBody = (await badRepo.json()) as { error: string };
  assert.equal(badRepo.status, 400);
  assert.deepEqual(badRepoBody, { error: 'Invalid repository owner or name.' });
});

