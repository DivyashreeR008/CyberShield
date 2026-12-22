/**
 * Integration tests for connecting and syncing GitHub repositories (#21).
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-connect-'));

let appServer!: Server;
let ghServer!: Server;
let appBase = '';
let ghBase = '';
let db!: (typeof import('../src/db'))['db'];

let fakeOpenPullsCount = 105;

function makeGhPull(num: number) {
  return {
    number: num,
    title: `PR #${num}`,
    user: { login: 'octocat' },
    state: 'open',
    merged_at: null,
    head: { ref: `feat-${num}`, sha: `sha-${num}` },
    base: { ref: 'main', sha: 'base-sha' },
    html_url: `https://github.com/octo/shield/pull/${num}`,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-02T00:00:00Z',
    additions: 10,
    deletions: 2,
    changed_files: 1,
  };
}

before(async () => {
  ghServer = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    res.setHeader('content-type', 'application/json');

    if (url.pathname === '/repos/octo/shield') {
      res.end(
        JSON.stringify({
          full_name: 'octo/shield',
          name: 'shield',
          owner: { login: 'octo' },
          description: 'Fake GitHub repo',
          default_branch: 'main',
          private: false,
          language: 'TypeScript',
          html_url: 'https://github.com/octo/shield',
          stargazers_count: 42,
        }),
      );
      return;
    }

    if (url.pathname === '/repos/octo/shield/pulls') {
      const page = Number(url.searchParams.get('page') ?? '1');
      const perPage = Number(url.searchParams.get('per_page') ?? '100');
      const start = (page - 1) * perPage;
      const items = [];
      for (let i = start + 1; i <= Math.min(fakeOpenPullsCount, start + perPage); i++) {
        items.push(makeGhPull(i));
      }
      res.end(JSON.stringify(items));
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ message: 'Not Found' }));
  });
  ghServer.listen(0, '127.0.0.1');
  await once(ghServer, 'listening');
  ghBase = `http://127.0.0.1:${(ghServer.address() as AddressInfo).port}`;

  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = path.join(tmpDir, 'connect.db');
  process.env.GITHUB_API_BASE_URL = ghBase;
  delete process.env.GITHUB_TOKEN;

  const { createApp } = await import('../src/app.js');
  ({ db } = await import('../src/db.js'));

  const app = createApp();
  appServer = app.listen(0, '127.0.0.1');
  await once(appServer, 'listening');
  appBase = `http://127.0.0.1:${(appServer.address() as AddressInfo).port}`;
});

after(async () => {
  await new Promise<void>((resolve) => appServer.close(() => resolve()));
  await new Promise<void>((resolve) => ghServer.close(() => resolve()));
  rmSync(tmpDir, { recursive: true, force: true });
});

test('POST /api/repos fails cleanly when GitHub token is missing', async () => {
  db.saveSettings({ githubToken: '' });
  const res = await fetch(`${appBase}/api/repos`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ fullName: 'octo/shield' }),
  });
  const body = (await res.json()) as { error: string };
  assert.equal(res.status, 400);
  assert.match(body.error, /token/i);
});

test('POST /api/repos connects repo, paginates >100 open PRs, and does not auto-scan', async () => {
  const secretToken = 'ghp_super_secret_token_123456';
  db.saveSettings({ githubToken: secretToken });

  const res = await fetch(`${appBase}/api/repos`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ fullName: 'octo/shield' }),
  });
  const body = (await res.json()) as {
    repository: { fullName: string; source: string; openPrs: number; scans: number };
    imported: number;
    created: number;
    updated: number;
  };

  assert.equal(res.status, 201);
  assert.equal(body.repository.fullName, 'octo/shield');
  assert.equal(body.repository.source, 'github');
  assert.equal(body.imported, 105);
  assert.equal(body.created, 105);
  assert.equal(body.updated, 0);
  assert.equal(body.repository.openPrs, 105);
  assert.equal(body.repository.scans, 0);
});

test('POST /api/repos/:owner/:repo/sync updates existing PRs without duplicates', async () => {
  fakeOpenPullsCount = 106;
  const res = await fetch(`${appBase}/api/repos/octo/shield/sync`, { method: 'POST' });
  const body = (await res.json()) as {
    repository: { openPrs: number };
    imported: number;
    created: number;
    updated: number;
  };

  assert.equal(res.status, 200);
  assert.equal(body.imported, 106);
  assert.equal(body.created, 1);
  assert.equal(body.updated, 105);
  assert.equal(body.repository.openPrs, 106);
});

test('POST /api/repos returns 404 on unknown GitHub repo and never leaks token', async () => {
  const secretToken = 'ghp_super_secret_token_123456';
  db.saveSettings({ githubToken: secretToken });

  const res = await fetch(`${appBase}/api/repos`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ owner: 'octo', repo: 'missing' }),
  });
  const text = await res.text();
  assert.equal(res.status, 404);
  assert.equal(text.includes(secretToken), false);
});
