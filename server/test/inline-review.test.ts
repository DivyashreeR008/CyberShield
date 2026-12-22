/**
 * Integration tests for inline PR review comments (#22).
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type Server } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { AddressInfo } from 'node:net';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-inline-'));

let ghServer!: Server;
let ghBase = '';
let db!: (typeof import('../src/db'))['db'];
let runScan!: (typeof import('../src/pipeline'))['runScan'];
let buildInlineReviewComments!: (typeof import('../src/pipeline'))['buildInlineReviewComments'];

const MULTI_HUNK_PATCH = [
  '@@ -1,2 +1,3 @@',
  ' const a = 1;',
  '+const b = 2;',
  ' const c = 3;',
  '@@ -10,2 +11,3 @@',
  ' function run(userInput: string) {',
  '+  const sql = "SELECT * FROM users WHERE id = " + userInput;',
  '   return sql;',
  ' }',
].join('\n');

const FULL_FILE_CONTENT = [
  'const a = 1;',
  'const b = 2;',
  'const c = 3;',
  'const d = 4;',
  'const e = 5;',
  'const f = 6;',
  'const g = 7;',
  'const h = 8;',
  'const i = 9;',
  'const j = 10;',
  'function run(userInput: string) {',
  '  const sql = "SELECT * FROM users WHERE id = " + userInput;',
  '  return sql;',
  '}',
].join('\n');

let reviewStatus = 200;
const reviewCalls: Array<{ comments: Array<{ path: string; line: number; side: string; body: string }> }> = [];
const issueCommentCalls: Array<{ body: string }> = [];
let existingReviewComments: Array<{ id: number; path: string; line: number; commit_id: string; body: string }> = [];

before(async () => {
  ghServer = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    res.setHeader('content-type', 'application/json');

    if (url.pathname === '/repos/octo/app/pulls/12/files') {
      res.end(
        JSON.stringify([
          {
            filename: 'src/query.ts',
            status: 'modified',
            additions: 2,
            deletions: 0,
            changes: 2,
            patch: MULTI_HUNK_PATCH,
          },
        ]),
      );
      return;
    }

    if (url.pathname === '/repos/octo/app/contents/src/query.ts') {
      res.end(
        JSON.stringify({
          encoding: 'base64',
          size: FULL_FILE_CONTENT.length,
          content: Buffer.from(FULL_FILE_CONTENT, 'utf8').toString('base64'),
        }),
      );
      return;
    }

    if (url.pathname === '/repos/octo/app/pulls/12/comments' && req.method === 'GET') {
      res.end(JSON.stringify(existingReviewComments));
      return;
    }

    if (url.pathname === '/repos/octo/app/pulls/12/reviews' && req.method === 'POST') {
      const parsed = JSON.parse(rawBody) as {
        comments: Array<{ path: string; line: number; side: string; body: string }>;
      };
      reviewCalls.push(parsed);
      if (reviewStatus !== 200) {
        res.statusCode = reviewStatus;
        res.end(JSON.stringify({ message: 'Unprocessable Entity' }));
        return;
      }
      res.end(JSON.stringify({ id: 99, html_url: 'https://github.com/octo/app/pull/12#pullrequestreview-99' }));
      return;
    }

    if (url.pathname === '/repos/octo/app/issues/12/comments' && req.method === 'POST') {
      issueCommentCalls.push(JSON.parse(rawBody) as { body: string });
      res.end(JSON.stringify({ html_url: 'https://github.com/octo/app/pull/12#issuecomment-1' }));
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ message: 'Not Found' }));
  });
  ghServer.listen(0, '127.0.0.1');
  await once(ghServer, 'listening');
  ghBase = `http://127.0.0.1:${(ghServer.address() as AddressInfo).port}`;

  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = path.join(tmpDir, 'inline.db');
  process.env.GITHUB_API_BASE_URL = ghBase;

  ({ db } = await import('../src/db.js'));
  ({ runScan, buildInlineReviewComments } = await import('../src/pipeline.js'));
});

after(async () => {
  await new Promise<void>((resolve) => ghServer.close(() => resolve()));
  rmSync(tmpDir, { recursive: true, force: true });
});

test('buildInlineReviewComments ignores findings outside diff and anchors multi-hunk findings', () => {
  const comments = buildInlineReviewComments(
    [{ path: 'src/query.ts', content: FULL_FILE_CONTENT, changedLines: [2, 12] }],
    [
      {
        ruleId: 'CS2001',
        ruleName: 'SQL Injection',
        severity: 'critical',
        score: 90,
        file: 'src/query.ts',
        lineStart: 12,
        message: 'Unsanitized input in SQL.',
        remediation: 'Use parameterized queries.',
        fingerprint: 'fp-in-diff',
      },
      {
        ruleId: 'CS1001',
        ruleName: 'Hardcoded Secret',
        severity: 'high',
        score: 80,
        file: 'src/query.ts',
        lineStart: 7,
        message: 'Outside diff line.',
        remediation: 'Move to env.',
        fingerprint: 'fp-outside-diff',
      },
    ],
  );

  assert.equal(comments.length, 1);
  assert.equal(comments[0].comment.path, 'src/query.ts');
  assert.equal(comments[0].comment.line, 12);
  assert.equal(comments[0].comment.side, 'RIGHT');
});

test('runScan posts inline review comments, skips duplicates on rescan, falls back on 422, and honours disabled toggle', async () => {
  db.saveSettings({
    githubToken: 'ghp_inline_test_token_12345',
    postComments: true,
    postInlineComments: true,
  });

  const repo = db.upsertRepository({
    fullName: 'octo/app',
    name: 'app',
    owner: 'octo',
    source: 'github',
  });
  const pr = db.upsertPullRequest({
    repoId: repo.id,
    number: 12,
    title: 'Multi-hunk SQL change',
    author: 'octocat',
    state: 'open',
    headRef: 'feat/sql',
    baseRef: 'main',
    headSha: 'sha-1',
    baseSha: 'sha-0',
    url: 'https://github.com/octo/app/pull/12',
  });

  // 1. First scan posts inline review on line 12 (hunk 2)
  reviewCalls.length = 0;
  issueCommentCalls.length = 0;
  reviewStatus = 200;
  const first = await runScan(pr.id, { trigger: 'manual' });
  assert.equal(first.scan.status, 'completed');
  assert.equal(first.commentPosted, true);
  assert.equal(reviewCalls.length, 1);
  assert.equal(reviewCalls[0].comments.length >= 1, true);
  assert.equal(reviewCalls[0].comments[0].line, 12);
  assert.equal(issueCommentCalls.length, 0);

  // 2. Rescan on same headSha skips already-posted inline comments
  reviewCalls.length = 0;
  const rescan = await runScan(pr.id, { trigger: 'manual' });
  assert.equal(rescan.scan.status, 'completed');
  assert.equal(reviewCalls.length, 0);

  // 3. New headSha where review endpoint returns 422 falls back to summary comment
  const pr2 = db.upsertPullRequest({
    repoId: repo.id,
    number: 12,
    title: 'Multi-hunk SQL change',
    author: 'octocat',
    state: 'open',
    headRef: 'feat/sql',
    baseRef: 'main',
    headSha: 'sha-2',
    baseSha: 'sha-0',
    url: 'https://github.com/octo/app/pull/12',
  });
  reviewStatus = 422;
  reviewCalls.length = 0;
  issueCommentCalls.length = 0;
  const fallback = await runScan(pr2.id, { trigger: 'manual' });
  assert.equal(fallback.scan.status, 'completed');
  assert.equal(fallback.commentPosted, true);
  assert.equal(reviewCalls.length, 1);
  assert.equal(issueCommentCalls.length, 1);

  // 4. Disabled postInlineComments posts only summary comment
  db.saveSettings({ postInlineComments: false });
  const pr3 = db.upsertPullRequest({
    repoId: repo.id,
    number: 12,
    title: 'Multi-hunk SQL change',
    author: 'octocat',
    state: 'open',
    headRef: 'feat/sql',
    baseRef: 'main',
    headSha: 'sha-3',
    baseSha: 'sha-0',
    url: 'https://github.com/octo/app/pull/12',
  });
  reviewStatus = 200;
  reviewCalls.length = 0;
  issueCommentCalls.length = 0;
  const disabled = await runScan(pr3.id, { trigger: 'manual' });
  assert.equal(disabled.scan.status, 'completed');
  assert.equal(disabled.commentPosted, true);
  assert.equal(reviewCalls.length, 0);
  assert.equal(issueCommentCalls.length, 1);
});
