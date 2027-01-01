/**
 * CyberShield API + pipeline integration tests.
 * Runs against an isolated temporary SQLite database and the real scan engine.
 */
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';

const tmpDir = mkdtempSync(path.join(tmpdir(), 'cybershield-test-'));

let server!: Server;
let base = '';
let db!: (typeof import('../src/db'))['db'];
let runScan!: (typeof import('../src/pipeline'))['runScan'];
let ScanAlreadyRunningError!: (typeof import('../src/pipeline'))['ScanAlreadyRunningError'];
let createApp!: (typeof import('../src/app'))['createApp'];
let prId = '';
let findingId = '';

interface JsonResponse<T> {
  res: Response;
  body: T;
}

async function api<T>(route: string, init?: RequestInit): Promise<JsonResponse<T>> {
  const res = await fetch(`${base}${route}`, init);
  const body = (await res.json()) as T;
  return { res, body };
}

function jsonBody(value: unknown): RequestInit {
  return {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(value),
  };
}

function csvLines(text: string): string[] {
  return text.trimEnd().split('\r\n');
}

const FINDINGS_CSV_HEADER =
  'id,severity,score,status,ruleId,ruleName,category,repo,prNumber,file,lineStart,lineEnd,occurrences,firstSeenAt,lastSeenAt,message';

before(async () => {
  process.env.NODE_ENV = 'test';
  process.env.DATABASE_URL = path.join(tmpDir, 'cybershield-test.db');
  process.env.GITHUB_WEBHOOK_SECRET = 'test-webhook-secret';
  process.env.GITHUB_AUTO_SCAN = 'true';
  delete process.env.CORS_ORIGINS;

  ({ createApp } = await import('../src/app.js'));
  ({ db } = await import('../src/db.js'));
  ({ runScan, ScanAlreadyRunningError } = await import('../src/pipeline.js'));
  const { DEMO_REPOS } = await import('../src/seed/fixtures.js');

  const repoFixture = DEMO_REPOS.find((r) => r.fullName === 'acme/data-platform');
  assert.ok(repoFixture, 'data-platform demo fixture is missing');
  const pull = repoFixture.pulls.find((p) => p.number === 56);
  assert.ok(pull, 'data-platform #56 demo fixture is missing');

  const repo = db.upsertRepository({
    fullName: repoFixture.fullName,
    name: repoFixture.name,
    owner: repoFixture.owner,
    description: repoFixture.description,
    defaultBranch: repoFixture.defaultBranch,
    language: repoFixture.language,
    isPrivate: repoFixture.isPrivate,
    url: `https://github.com/${repoFixture.fullName}`,
    source: 'demo',
  });
  const now = new Date().toISOString();
  const pr = db.upsertPullRequest({
    repoId: repo.id,
    number: pull.number,
    title: pull.title,
    author: pull.author,
    state: pull.state,
    headRef: pull.headRef,
    baseRef: pull.baseRef,
    headSha: pull.headSha,
    baseSha: pull.baseSha,
    url: pull.url,
    changedFiles: pull.files.length,
    additions: pull.files.reduce((acc, file) => acc + file.changed.length, 0),
    deletions: 0,
    createdAt: now,
    updatedAt: now,
    mergedAt: null,
  });
  prId = pr.id;

  const outcome = await runScan(pr.id, { trigger: 'manual' });
  assert.equal(outcome.scan.status, 'completed');
  assert.ok(outcome.findings.length >= 8, `expected findings from the demo fixture, got ${outcome.findings.length}`);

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

test('CyberShield API and scan pipeline', async (t) => {
  await t.test('health endpoint reports the platform and database counts', async () => {
    const { res, body } = await api<{
      status: string;
      name: string;
      tagline: string;
      aiMode: string;
      tables: { findings: number; scans: number };
    }>('/api/health');

    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(body.status, 'ok');
    assert.equal(body.name, 'CyberShield');
    assert.match(body.tagline, /Secure Every Commit/);
    assert.equal(body.aiMode, 'offline');
    assert.equal(body.tables.findings, 10);
    assert.equal(body.tables.scans, 1);
  });

  await t.test('rule catalog exposes all rules with open-finding counts', async () => {
    const { res, body } = await api<{
      categories: Array<{ id: string; label: string }>;
      items: Array<{ id: string; severity: string; openFindings: number; cwe?: string; owasp?: string }>;
    }>('/api/rules');
    const { ALL_RULES } = await import('../src/rules/index.js');

    assert.equal(res.status, 200);
    assert.equal(body.categories.length, 7);
    assert.equal(body.items.length, ALL_RULES.length);
    assert.ok(body.items.some((rule) => rule.id === 'CS5019'));
    assert.ok(body.items.some((rule) => rule.id === 'CS1001' && rule.openFindings > 0));

    const nosql = body.items.find((rule) => rule.id === 'CS2012');
    assert.ok(nosql, 'expected the CS2012 NoSQL injection rule');
    assert.equal(nosql.severity, 'high');
    assert.equal(nosql.cwe, 'CWE-943');
    assert.match(nosql.owasp ?? '', /A03:2021/);
  });

  await t.test('pull request list and detail return scanned results', async () => {
    const list = await api<{ items: Array<{ id: string; number: number; riskScore: number; findingCounts: Record<string, number> }>; total: number }>(
      '/api/pulls',
    );
    assert.equal(list.res.status, 200);
    assert.equal(list.body.total, 1);
    assert.equal(list.body.items[0].id, prId);
    assert.equal(list.body.items[0].number, 56);
    assert.equal(list.body.items[0].riskScore, 99);
    assert.equal(list.body.items[0].findingCounts.critical, 6);

    const detail = await api<{
      pullRequest: { id: string };
      scan: { status: string; riskScore: number };
      scans: unknown[];
      findings: Array<{ id: string; ruleId: string; status: string; occurrences: number }>;
      commentPreview: string | null;
    }>(`/api/pulls/${prId}`);

    assert.equal(detail.res.status, 200);
    assert.equal(detail.body.pullRequest.id, prId);
    assert.equal(detail.body.scan.status, 'completed');
    assert.equal(detail.body.scan.riskScore, 99);
    assert.equal(detail.body.scans.length, 1);
    assert.equal(detail.body.findings.length, 10);
    assert.match(detail.body.commentPreview ?? '', /CyberShield Security Scan/);
    findingId = detail.body.findings[0].id;
  });

  await t.test('findings can be filtered and triaged', async () => {
    const open = await api<{ total: number; items: Array<{ id: string; severity: string; status: string }> }>(
      '/api/findings?severity=critical&status=open&limit=100',
    );
    assert.equal(open.res.status, 200);
    assert.equal(open.body.total, 6);
    assert.ok(open.body.items.every((f) => f.severity === 'critical' && f.status === 'open'));

    const patched = await api<{ finding: { id: string; status: string } }>(`/api/findings/${findingId}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'acknowledged' }),
    });
    assert.equal(patched.res.status, 200);
    assert.equal(patched.body.finding.status, 'acknowledged');

    const acknowledged = await api<{ total: number }>('/api/findings?status=acknowledged&limit=100');
    assert.equal(acknowledged.body.total, 1);

    const invalid = await api<{ error: string }>(`/api/findings/${findingId}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'bogus' }),
    });
    assert.equal(invalid.res.status, 400);

    // Restore triage state for later assertions.
    await api(`/api/findings/${findingId}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'open' }),
    });
  });

  await t.test('findings can be bulk triaged with validation, deduplication, and audit events', async () => {
    const listed = await api<{ items: Array<{ id: string }> }>('/api/findings?limit=3');
    assert.equal(listed.res.status, 200);
    assert.ok(listed.body.items.length >= 2);
    const [firstId, secondId] = listed.body.items.map((f) => f.id);

    const beforeActivity = await api<{ items: Array<{ type: string; title: string }> }>('/api/activity?limit=100');
    const ackCountBefore = beforeActivity.body.items.filter((a) => a.type === 'finding.acknowledged').length;

    // Success + deduplication + unknown ID (partial update).
    const bulk = await api<{
      status: string;
      requested: number;
      unique: number;
      updated: number;
      skipped: number;
      updatedIds: string[];
      skippedIds: string[];
    }>('/api/findings/bulk', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: [firstId, firstId, secondId, 'missing-finding-id'], status: 'acknowledged' }),
    });
    assert.equal(bulk.res.status, 200);
    assert.equal(bulk.body.status, 'acknowledged');
    assert.equal(bulk.body.requested, 4);
    assert.equal(bulk.body.unique, 3);
    assert.equal(bulk.body.updated, 2);
    assert.equal(bulk.body.skipped, 1);
    assert.deepEqual(bulk.body.updatedIds, [firstId, secondId]);
    assert.deepEqual(bulk.body.skippedIds, ['missing-finding-id']);

    // Activity/audit records created once per updated unique finding (not duplicates or skipped).
    const afterActivity = await api<{ items: Array<{ type: string; title: string }> }>('/api/activity?limit=100');
    const ackCountAfter = afterActivity.body.items.filter((a) => a.type === 'finding.acknowledged').length;
    assert.equal(ackCountAfter - ackCountBefore, 2);

    // Invalid status rejected.
    const badStatus = await api<{ error: string }>('/api/findings/bulk', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: [firstId], status: 'bogus' }),
    });
    assert.equal(badStatus.res.status, 400);

    // Empty / invalid IDs rejected.
    const emptyIds = await api<{ error: string }>('/api/findings/bulk', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: [], status: 'resolved' }),
    });
    assert.equal(emptyIds.res.status, 400);

    const blankId = await api<{ error: string }>('/api/findings/bulk', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: ['  '], status: 'resolved' }),
    });
    assert.equal(blankId.res.status, 400);

    // Batch cap (100) enforced before deduplication.
    const tooMany = await api<{ error: string }>('/api/findings/bulk', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: Array.from({ length: 101 }, () => firstId), status: 'resolved' }),
    });
    assert.equal(tooMany.res.status, 400);

    // Reopen updated findings to keep later assertions clean.
    const reopened = await api<{ updated: number; skipped: number }>('/api/findings/bulk', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: [firstId, secondId], status: 'open' }),
    });
    assert.equal(reopened.res.status, 200);
    assert.equal(reopened.body.updated, 2);
    assert.equal(reopened.body.skipped, 0);
  });

  await t.test('rescan endpoint tracks occurrences and scan history', async () => {
    const rescanned = await api<{
      scan: { status: string; riskScore: number };
      findings: Array<{ occurrences: number }>;
      opened: number;
      reopened: number;
    }>(`/api/pulls/${prId}/scan`, { method: 'POST' });

    assert.equal(rescanned.res.status, 200);
    assert.equal(rescanned.body.scan.status, 'completed');
    assert.equal(rescanned.body.scan.riskScore, 99);
    assert.equal(rescanned.body.opened, 0);
    assert.equal(rescanned.body.reopened, 0);
    assert.ok(rescanned.body.findings.every((f) => f.occurrences >= 2));

    const detail = await api<{ scans: unknown[] }>(`/api/pulls/${prId}`);
    assert.equal(detail.body.scans.length, 2);
  });

  await t.test('overlapping scans of one pull request are refused', async () => {
    const first = runScan(prId, { trigger: 'manual' });
    const second = runScan(prId, { trigger: 'manual' });
    const [firstResult, secondResult] = await Promise.allSettled([first, second]);
    assert.equal(firstResult.status, 'fulfilled');
    assert.equal(secondResult.status, 'rejected');
    assert.ok(
      secondResult.status === 'rejected' && secondResult.reason instanceof ScanAlreadyRunningError,
    );

    const sequential = await api<{ scan: { status: string } }>(`/api/pulls/${prId}/scan`, {
      method: 'POST',
    });
    assert.equal(sequential.res.status, 200);
    assert.equal(sequential.body.scan.status, 'completed');
  });

  await t.test('publishing a summary on a demo repository is simulated safely', async () => {
    const { res, body } = await api<{ posted: boolean; simulated: boolean; url: string | null; body: string }>(
      `/api/pulls/${prId}/comment`,
      { method: 'POST' },
    );

    assert.equal(res.status, 200);
    assert.equal(body.posted, true);
    assert.equal(body.simulated, true);
    assert.equal(body.url, null);
    assert.match(body.body, /CyberShield Security Scan/);
  });

  await t.test('settings mask secrets and ignore masked round-trips', async () => {
    const token = 'ghp_test1234567890abcdef';
    const saved = await api<{ ok: boolean; githubToken: string }>('/api/settings', jsonBody({ githubToken: token }));
    assert.equal(saved.res.status, 200);
    assert.equal(saved.body.githubToken, 'ghp_••••••••cdef');

    const current = await api<{ githubToken: string; githubTokenSet: boolean }>('/api/settings');
    assert.equal(current.body.githubTokenSet, true);
    assert.equal(current.body.githubToken, 'ghp_••••••••cdef');

    // Sending the masked value back must not overwrite the real token.
    await api('/api/settings', jsonBody({ githubToken: current.body.githubToken }));
    const unchanged = await api<{ githubToken: string }>('/api/settings');
    assert.equal(unchanged.body.githubToken, 'ghp_••••••••cdef');

    const cleared = await api<{ githubTokenSet: boolean }>('/api/settings', jsonBody({ clearGithubToken: true }));
    assert.equal(cleared.res.status, 200);
    const afterClear = await api<{ githubToken: string; githubTokenSet: boolean }>('/api/settings');
    assert.equal(afterClear.body.githubTokenSet, false);
    assert.equal(afterClear.body.githubToken, '');
  });

  await t.test('webhook signatures are verified before events are processed', async () => {
    const secret = 'integration-webhook-secret';
    await api('/api/settings', jsonBody({ githubWebhookSecret: secret }));

    const payload = JSON.stringify({ zen: 'Keep it logically awesome.' });
    const signature = `sha256=${createHmac('sha256', secret).update(payload).digest('hex')}`;
    const headers = {
      'content-type': 'application/json',
      'x-github-event': 'ping',
      'x-github-delivery': 'delivery-1',
      'x-hub-signature-256': signature,
    };

    const ping = await api<{ ok: boolean; message: string }>('/api/webhooks/github', {
      method: 'POST',
      headers,
      body: payload,
    });
    assert.equal(ping.res.status, 200);
    assert.equal(ping.body.ok, true);
    assert.match(ping.body.message, /pong/);

    const invalid = await api<{ error: string }>('/api/webhooks/github', {
      method: 'POST',
      headers: { ...headers, 'x-hub-signature-256': 'sha256=deadbeef' },
      body: payload,
    });
    assert.equal(invalid.res.status, 401);
    assert.match(invalid.body.error, /Invalid signature/);

    const ignored = await api<{ ok: boolean; ignored: string }>('/api/webhooks/github', {
      method: 'POST',
      headers: { ...headers, 'x-github-event': 'issues' },
      body: payload,
    });
    assert.equal(ignored.res.status, 202);
    assert.equal(ignored.body.ignored, 'issues');
  });

  await t.test('webhook deliveries are de-duplicated and limited to allowed repositories', async () => {
    const secret = 'integration-webhook-secret';
    await api('/api/settings', jsonBody({ githubWebhookSecret: secret }));
    const sign = (payload: string): string =>
      `sha256=${createHmac('sha256', secret).update(payload).digest('hex')}`;
    const send = (event: string, delivery: string, payload: string) =>
      api<{ ok?: boolean; ignored?: string; duplicate?: boolean; error?: string; repository?: string }>(
        '/api/webhooks/github',
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-github-event': event,
            'x-github-delivery': delivery,
            'x-hub-signature-256': sign(payload),
          },
          body: payload,
        },
      );
    const prPayload = (fullName: string): string =>
      JSON.stringify({
        action: 'labeled',
        number: 7,
        repository: { full_name: fullName, name: fullName.split('/')[1], owner: { login: fullName.split('/')[0] } },
        pull_request: { number: 7 },
      });
    const deliveries = (id: string) =>
      db.all<{ status: string }>('SELECT status FROM webhook_deliveries WHERE delivery_id = ?', id).map((r) => r.status);
    const activityCount = (type: string) =>
      db.get<{ n: number }>('SELECT COUNT(*) AS n FROM activity WHERE type = ?', type)!.n;

    // the first delivery is processed, a redelivery with the same id is not
    const first = await send('pull_request', 'dup-1', prPayload('acme/web'));
    assert.equal(first.res.status, 202);
    assert.equal(first.body.ignored, 'action:labeled');
    const receivedBefore = activityCount('webhook.received');
    const duplicate = await send('pull_request', 'dup-1', prPayload('acme/web'));
    assert.equal(duplicate.res.status, 202);
    assert.equal(duplicate.body.duplicate, true);
    assert.equal(activityCount('webhook.received'), receivedBefore, 'a duplicate must not be processed again');
    assert.equal(activityCount('webhook.duplicate'), 1);
    assert.deepEqual(deliveries('dup-1'), ['ignored']);
    const duplicateActivity = db.get<{ meta_json: string }>(
      "SELECT meta_json FROM activity WHERE type = 'webhook.duplicate'",
    )!;
    assert.deepEqual(JSON.parse(duplicateActivity.meta_json), {
      delivery: 'dup-1',
      event: 'pull_request',
      repository: 'acme/web',
    });

    // invalid allow-list entries are refused
    const invalid = await api<{ error: string }>('/api/settings', jsonBody({ githubAllowedRepos: 'acme/web, not a repo' }));
    assert.equal(invalid.res.status, 400);
    assert.match(invalid.body.error, /owner\/repo/);

    const saved = await api('/api/settings', jsonBody({ githubAllowedRepos: 'Acme/Web, acme/api' }));
    assert.equal(saved.res.status, 200);
    const settings = await api<{ githubAllowedRepos: string[] }>('/api/settings');
    assert.deepEqual(settings.body.githubAllowedRepos, ['acme/web', 'acme/api']);

    // allowed repositories are processed, names match case-insensitively
    const allowed = await send('pull_request', 'allow-1', prPayload('ACME/web'));
    assert.equal(allowed.res.status, 202);
    assert.equal(allowed.body.ignored, 'action:labeled');

    // other repositories are rejected without being recorded as deliveries
    const blocked = await send('pull_request', 'block-1', prPayload('evil/repo'));
    assert.equal(blocked.res.status, 403);
    assert.equal(blocked.body.repository, 'evil/repo');
    assert.deepEqual(deliveries('block-1'), []);
    assert.equal(activityCount('webhook.rejected'), 1);

    // ping still works and unsigned deliveries are still rejected
    const pingPayload = JSON.stringify({ zen: 'Design for failure.' });
    const ping = await send('ping', 'ping-1', pingPayload);
    assert.equal(ping.res.status, 200);
    const unsigned = await api<{ error: string }>('/api/webhooks/github', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-github-event': 'pull_request', 'x-github-delivery': 'unsigned-1' },
      body: prPayload('acme/web'),
    });
    assert.equal(unsigned.res.status, 401);
    assert.deepEqual(deliveries('unsigned-1'), []);

    await api('/api/settings', jsonBody({ githubAllowedRepos: [] }));
    const cleared = await api<{ githubAllowedRepos: string[] }>('/api/settings');
    assert.deepEqual(cleared.body.githubAllowedRepos, []);
  });

  await t.test('webhook deliveries older than 7 days are pruned', async () => {
    const old = new Date(Date.now() - 8 * 24 * 60 * 60 * 1000).toISOString();
    db.run(
      `INSERT INTO webhook_deliveries (delivery_id, event, received_at, status) VALUES ('old-1', 'pull_request', ?, 'queued')`,
      old,
    );
    assert.equal(db.recordWebhookDelivery({ deliveryId: 'new-1', event: 'pull_request', status: 'received' }), true);
    assert.equal(db.get('SELECT 1 FROM webhook_deliveries WHERE delivery_id = ?', 'old-1'), undefined);
    assert.equal(db.recordWebhookDelivery({ deliveryId: 'new-1', event: 'pull_request', status: 'received' }), false);
  });

  await t.test('recent webhook deliveries endpoint returns metadata newest first with a clamped limit', async () => {
    interface DeliveryItem {
      deliveryId: string;
      event: string;
      action: string | null;
      repository: string | null;
      receivedAt: string;
      status: string;
    }
    const list = (query = '') => api<{ items: DeliveryItem[] }>(`/api/webhooks/deliveries${query}`);

    // Record three deliveries, then pin received_at so the order is exact.
    const base = Date.now();
    const seed = [
      { deliveryId: 'list-oldest', action: 'opened', repository: 'acme/web', status: 'queued', at: base + 10_000 },
      { deliveryId: 'list-middle', action: 'synchronize', repository: 'acme/api', status: 'ignored', at: base + 20_000 },
      { deliveryId: 'list-newest', action: null, repository: null, status: 'received', at: base + 30_000 },
    ];
    for (const row of seed) {
      assert.equal(
        db.recordWebhookDelivery({
          deliveryId: row.deliveryId,
          event: 'pull_request',
          action: row.action,
          repository: row.repository,
          status: row.status,
        }),
        true,
      );
      db.run(
        'UPDATE webhook_deliveries SET received_at = ? WHERE delivery_id = ?',
        new Date(row.at).toISOString(),
        row.deliveryId,
      );
    }

    const { res, body } = await list();
    assert.equal(res.status, 200);
    assert.deepEqual(
      body.items.slice(0, 3).map((item) => item.deliveryId),
      ['list-newest', 'list-middle', 'list-oldest'],
      'deliveries must be newest first',
    );
    assert.deepEqual(body.items[0], {
      deliveryId: 'list-newest',
      event: 'pull_request',
      action: null,
      repository: null,
      receivedAt: new Date(base + 30_000).toISOString(),
      status: 'received',
    });
    assert.equal(body.items[1].repository, 'acme/api');
    assert.equal(body.items[2].action, 'opened');

    // Metadata only: no headers, signatures, secrets or payload fields leak.
    for (const item of body.items) {
      assert.deepEqual(Object.keys(item).sort(), [
        'action',
        'deliveryId',
        'event',
        'receivedAt',
        'repository',
        'status',
      ]);
    }
    const serialized = JSON.stringify(body);
    for (const forbidden of ['signature', 'payload', 'headers', 'secret', 'x-hub']) {
      assert.ok(!serialized.toLowerCase().includes(forbidden), `response must not contain ${forbidden}`);
    }

    // The limit is honoured and clamped to 1–100; junk falls back to 25.
    for (let i = 0; i < 105; i += 1) {
      db.run(
        `INSERT INTO webhook_deliveries (delivery_id, event, action, repository, received_at, status)
         VALUES (?, 'pull_request', 'opened', 'acme/web', ?, 'queued')`,
        `list-bulk-${i}`,
        new Date(base + 40_000 + i * 1000).toISOString(),
      );
    }
    assert.equal((await list('?limit=2')).body.items.length, 2);
    assert.equal((await list('?limit=2')).body.items[0].deliveryId, 'list-bulk-104');
    assert.equal((await list('?limit=0')).body.items.length, 1, 'limit clamps up to 1');
    assert.equal((await list('?limit=-5')).body.items.length, 1, 'negative limit clamps up to 1');
    assert.equal((await list('?limit=9999')).body.items.length, 100, 'limit clamps down to 100');
    assert.equal((await list('?limit=abc')).body.items.length, 25, 'invalid limit defaults to 25');
    assert.equal((await list()).body.items.length, 25, 'default limit is 25');
    assert.equal(db.listWebhookDeliveries(1000).length, 100, 'db helper caps at 100');
  });

  await t.test('edited pull_request webhooks re-scan only content edits and respect githubAutoScan', async () => {
    const secret = 'integration-webhook-secret';
    const originalFetch = globalThis.fetch;
    globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.startsWith('https://api.github.com/')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return originalFetch(input, init);
    };
    const waitForScans = async (targetPrId: string, expectedCount: number) => {
      for (let i = 0; i < 50; i += 1) {
        const counts = db.get<{ total: number; running: number }>(
          "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) AS running FROM scans WHERE pull_request_id = ?",
          targetPrId,
        );
        if ((counts?.total ?? 0) >= expectedCount && (counts?.running ?? 0) === 0) return;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    };
    await api('/api/settings', jsonBody({ githubWebhookSecret: secret, githubAutoScan: true }));
    const sign = (payload: string): string =>
      `sha256=${createHmac('sha256', secret).update(payload).digest('hex')}`;
    const sendEdited = (delivery: string, changes?: Record<string, unknown>, title = 'Updated PR title') => {
      const payload = JSON.stringify({
        action: 'edited',
        number: 42,
        ...(changes !== undefined ? { changes } : {}),
        repository: {
          full_name: 'acme/edited-repo',
          name: 'edited-repo',
          owner: { login: 'acme' },
          description: null,
          default_branch: 'main',
          private: false,
          language: 'TypeScript',
          html_url: 'https://github.com/acme/edited-repo',
        },
        pull_request: {
          number: 42,
          title,
          state: 'open',
          merged_at: null,
          user: { login: 'octocat' },
          head: { ref: 'feat/test', sha: '1111111' },
          base: { ref: 'main', sha: '2222222' },
          html_url: 'https://github.com/acme/edited-repo/pull/42',
          created_at: '2026-12-30T00:00:00Z',
          updated_at: '2026-12-30T01:00:00Z',
          additions: 5,
          deletions: 1,
          changed_files: 1,
        },
      });
      return api<{ ok?: boolean; ignored?: string; queued?: boolean; pullRequestId?: string }>(
        '/api/webhooks/github',
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-github-event': 'pull_request',
            'x-github-delivery': delivery,
            'x-hub-signature-256': sign(payload),
          },
          body: payload,
        },
      );
    };
    const deliveryStatus = (id: string) =>
      db.get<{ status: string }>('SELECT status FROM webhook_deliveries WHERE delivery_id = ?', id)?.status;

    try {
      // Non-content edits (missing or empty changes) are ignored
      const missingChanges = await sendEdited('edit-none-1');
      assert.equal(missingChanges.res.status, 202);
      assert.equal(missingChanges.body.ignored, 'action:edited');
      assert.equal(deliveryStatus('edit-none-1'), 'ignored');

      const emptyChanges = await sendEdited('edit-empty-1', {});
      assert.equal(emptyChanges.res.status, 202);
      assert.equal(emptyChanges.body.ignored, 'action:edited');
      assert.equal(deliveryStatus('edit-empty-1'), 'ignored');

      // Content edits queue a scan when githubAutoScan is enabled
      const titleEdit = await sendEdited('edit-title-1', { title: { from: 'Old title' } }, 'New title');
      assert.equal(titleEdit.res.status, 202);
      assert.equal(titleEdit.body.queued, true);
      assert.equal(deliveryStatus('edit-title-1'), 'queued');
      const storedPr = db.get<{ title: string }>('SELECT title FROM pull_requests WHERE id = ?', titleEdit.body.pullRequestId!);
      assert.equal(storedPr?.title, 'New title');

      const bodyEdit = await sendEdited('edit-body-1', { body: { from: 'Old body' } });
      assert.equal(bodyEdit.res.status, 202);
      assert.equal(bodyEdit.body.queued, true);
      assert.equal(deliveryStatus('edit-body-1'), 'queued');

      const baseEdit = await sendEdited('edit-base-1', { base: { ref: { from: 'dev' } } });
      assert.equal(baseEdit.res.status, 202);
      assert.equal(baseEdit.body.queued, true);
      assert.equal(deliveryStatus('edit-base-1'), 'queued');

      const baseShaEdit = await sendEdited('edit-base-sha-1', { base: { sha: { from: '0000000' } } });
      assert.equal(baseShaEdit.res.status, 202);
      assert.equal(baseShaEdit.body.queued, true);
      assert.equal(deliveryStatus('edit-base-sha-1'), 'queued');

      await waitForScans(titleEdit.body.pullRequestId!, 4);

      // Content edits respect githubAutoScan=false
      await api('/api/settings', jsonBody({ githubAutoScan: false }));
      const disabledEdit = await sendEdited('edit-disabled-1', { title: { from: 'Old' } });
      assert.equal(disabledEdit.res.status, 202);
      assert.equal(disabledEdit.body.ignored, 'auto-scan disabled');
      assert.equal(deliveryStatus('edit-disabled-1'), 'ignored');
    } finally {
      globalThis.fetch = originalFetch;
      await api('/api/settings', jsonBody({ githubAutoScan: false }));
    }
  });

  await t.test('unknown API routes return a JSON 404', async () => {
    const { res, body } = await api<{ error: string }>('/api/does-not-exist');
    assert.equal(res.status, 404);
    assert.match(body.error, /Unknown endpoint/);
  });

  await t.test('findings CSV export returns spreadsheet-safe headers and ignores pagination', async () => {
    const res = await fetch(
      `${base}/api/findings/export.csv?severity=critical&status=open&page=2&limit=1`,
    );
    const text = await res.text();
    const lines = csvLines(text);

    assert.equal(res.status, 200);
    assert.equal(res.headers.get('content-type'), 'text/csv; charset=utf-8');
    assert.match(
      res.headers.get('content-disposition') ?? '',
      /^attachment; filename="cybershield-findings-\d{4}-\d{2}-\d{2}\.csv"$/,
    );
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('x-export-row-limit'), '10000');
    assert.equal(res.headers.get('x-export-truncated'), 'false');
    assert.equal(lines[0], FINDINGS_CSV_HEADER);
    assert.equal(lines.length - 1, 6);
    assert.ok(
      lines.slice(1).every((line) => line.split(',')[1] === 'critical'),
      'every exported finding should be critical',
    );

    const listed = await api<{ total: number }>(
      '/api/findings?severity=critical&status=open&limit=100',
    );
    assert.equal(lines.length - 1, listed.body.total);
  });

  await t.test('findings CSV export applies the same filters as the list endpoint', async () => {
    const filters = [
      'rule=CS1001',
      'category=secrets',
      'repo=acme/data-platform',
      'q=secret',
      'minScore=80',
      'status=open&severity=critical,high',
    ];

    for (const filter of filters) {
      const res = await fetch(`${base}/api/findings/export.csv?${filter}`);
      assert.equal(res.status, 200, filter);
      const exported = csvLines(await res.text()).length - 1;

      const listed = await api<{ total: number }>(`/api/findings?${filter}&limit=1`);
      assert.equal(exported, listed.body.total, filter);
    }
  });

  await t.test('findings CSV export returns a valid header row for empty results', async () => {
    const res = await fetch(`${base}/api/findings/export.csv?repo=does/not-exist`);
    const text = await res.text();

    assert.equal(res.status, 200);
    assert.equal(text, `${FINDINGS_CSV_HEADER}\r\n`);
  });

  await t.test('findings CSV export neutralises formula-like cells', async () => {
    const seed = db.findingsForPullRequest(prId)[0];
    assert.ok(seed, 'expected a seeded finding');
    const now = new Date().toISOString();

    db.run(
      `INSERT INTO findings
       (id, scan_id, pull_request_id, repo_id, rule_id, rule_name, category, severity,
        score, title, message, file, line_start, line_end, status, fingerprint,
        first_seen_at, last_seen_at, occurrences)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      'csv-formula-test',
      seed.scanId,
      prId,
      seed.repoId,
      'CS9999',
      'CSV formula test',
      'injection',
      'low',
      1,
      'CSV formula test',
      '=HYPERLINK("http://evil.example","click")',
      '+cmd.exe',
      1,
      1,
      'open',
      'csv-formula-test-fingerprint',
      now,
      now,
      1,
    );

    try {
      const res = await fetch(`${base}/api/findings/export.csv?rule=CS9999`);
      const text = await res.text();

      assert.equal(res.status, 200);
      assert.equal(csvLines(text).length - 1, 1);
      assert.match(text, /'=HYPERLINK/);
      assert.match(text, /'\+cmd\.exe/);
      assert.doesNotMatch(text, /(^|,)=HYPERLINK/);
      assert.doesNotMatch(text, /(^|,)\+cmd\.exe/);
    } finally {
      db.run('DELETE FROM findings WHERE id = ?', 'csv-formula-test');
    }
  });

  await t.test('findings CSV export supports the format=csv alias', async () => {
    const ok = await fetch(`${base}/api/findings/export?format=csv&severity=critical`);
    assert.equal(ok.status, 200);
    assert.equal(ok.headers.get('content-type'), 'text/csv; charset=utf-8');
    assert.equal(csvLines(await ok.text())[0], FINDINGS_CSV_HEADER);

    const invalid = await fetch(`${base}/api/findings/export?format=json`);
    assert.equal(invalid.status, 400);
  });
});

test('HTTP security policy', async (t) => {
  await t.test('allows the Vite dev server origin outside production', async () => {
    const res = await fetch(`${base}/api/health`, { headers: { origin: 'http://localhost:5173' } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), 'http://localhost:5173');
    assert.match(res.headers.get('vary') ?? '', /Origin/);
  });

  await t.test('does not grant CORS to unknown origins', async () => {
    const res = await fetch(`${base}/api/health`, { headers: { origin: 'https://evil.example' } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('access-control-allow-origin'), null);

    const preflight = await fetch(`${base}/api/settings`, {
      method: 'OPTIONS',
      headers: {
        origin: 'https://evil.example',
        'access-control-request-method': 'PUT',
        'access-control-request-headers': 'content-type',
      },
    });
    assert.equal(preflight.headers.get('access-control-allow-origin'), null);
  });

  await t.test('answers preflight requests from allowed origins', async () => {
    const res = await fetch(`${base}/api/settings`, {
      method: 'OPTIONS',
      headers: {
        origin: 'http://127.0.0.1:5173',
        'access-control-request-method': 'PUT',
        'access-control-request-headers': 'content-type',
      },
    });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('access-control-allow-origin'), 'http://127.0.0.1:5173');
    assert.match(res.headers.get('access-control-allow-methods') ?? '', /PUT/);
    assert.match(res.headers.get('access-control-allow-headers') ?? '', /Content-Type/);
  });

  await t.test('sends the security headers', async () => {
    const res = await fetch(`${base}/api/health`);
    const csp = res.headers.get('content-security-policy') ?? '';
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.match(res.headers.get('permissions-policy') ?? '', /camera=\(\)/);
    // HSTS is production-only.
    assert.equal(res.headers.get('strict-transport-security'), null);
  });

  await t.test('finding detail links to the exact GitHub file and line', async () => {
    // The seeded finding belongs to a demo repository: no source link.
    const demo = await api<{ finding: { sourceUrl: string | null } }>(`/api/findings/${findingId}`);
    assert.equal(demo.res.status, 200);
    assert.equal(demo.body.finding.sourceUrl, null);

    // A real GitHub repository gets a blob URL pinned to the scanned commit,
    // with spaces and Unicode in the path encoded per segment.
    const repo = db.upsertRepository({
      fullName: 'octo/widgets',
      name: 'widgets',
      owner: 'octo',
      url: 'https://github.com/octo/widgets',
      source: 'github',
    });
    const now = new Date().toISOString();
    const pr = db.upsertPullRequest({
      repoId: repo.id,
      number: 7,
      title: 'Add redirect handler',
      author: 'octo',
      state: 'open',
      headRef: 'feature',
      baseRef: 'main',
      headSha: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      baseSha: 'cccccccccccccccccccccccccccccccccccccccc',
      url: 'https://github.com/octo/widgets/pull/7',
      changedFiles: 1,
      additions: 3,
      deletions: 0,
      createdAt: now,
      updatedAt: now,
      mergedAt: null,
    });
    const scan = db.insertScan({
      pullRequestId: pr.id,
      status: 'completed',
      trigger: 'manual',
      aiMode: 'offline',
      headSha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    });
    db.upsertFindings({
      scanId: scan.id,
      pullRequestId: pr.id,
      repoId: repo.id,
      findings: [
        {
          ruleId: 'CS2001',
          ruleName: 'Test rule',
          category: 'injection',
          severity: 'high',
          score: 80,
          confidence: 'high',
          taint: 'confirmed',
          title: 'Test finding',
          message: 'message',
          impact: 'impact',
          remediation: 'remediation',
          file: 'src/my dir/café handler.ts',
          lineStart: 42,
          lineEnd: 42,
          snippet: [],
          status: 'open',
          fingerprint: 'source-url-test-fingerprint',
          firstSeenAt: now,
          lastSeenAt: now,
          occurrences: 1,
          ai: null,
        },
      ],
    });
    const [real] = db.findingsForPullRequest(pr.id);
    assert.ok(real, 'expected the inserted finding');

    const detail = await api<{ finding: { sourceUrl: string | null } }>(`/api/findings/${real.id}`);
    assert.equal(detail.res.status, 200);
    assert.equal(
      detail.body.finding.sourceUrl,
      'https://github.com/octo/widgets/blob/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/src/my%20dir/caf%C3%A9%20handler.ts#L42',
    );
  });
});

test('GET /api/activity supports offset pagination', async () => {
  const baseMs = Date.parse('2030-01-01T00:00:00.000Z');
  const titles: string[] = [];
  for (let i = 0; i < 5; i++) {
    const title = `activity-page-test-${i}`;
    titles.push(title);
    db.addActivity('scan.completed', {
      repoFullName: 'acme/data-platform',
      prNumber: 56,
      title,
      message: `msg-${i}`,
      createdAt: new Date(baseMs + i * 1000).toISOString(),
    });
  }
  try {
    const all = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity?limit=50');
    assert.equal(all.res.status, 200);
    assert.ok(all.body.items.length >= 5);

    const page1 = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity?limit=2&offset=0');
    const page2 = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity?limit=2&offset=2');
    const page3 = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity?limit=2&offset=4');
    const empty = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity?limit=2&offset=999');
    const negative = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity?limit=2&offset=-3');

    assert.deepEqual(
      page1.body.items.map((a) => a.id),
      all.body.items.slice(0, 2).map((a) => a.id),
    );
    assert.deepEqual(
      page2.body.items.map((a) => a.id),
      all.body.items.slice(2, 4).map((a) => a.id),
    );
    assert.deepEqual(
      page3.body.items.map((a) => a.id),
      all.body.items.slice(4, 6).map((a) => a.id),
    );
    assert.deepEqual(empty.body.items, []);
    assert.deepEqual(negative.body.items, page1.body.items);

    const defaultRes = await api<{ items: Array<{ id: string; title: string }> }>('/api/activity');
    assert.equal(defaultRes.res.status, 200);
    assert.equal(defaultRes.body.items[0]?.title, titles[4]);
  } finally {
    for (const title of titles) {
      db.run('DELETE FROM activity WHERE title = ?', title);
    }
  }
});

test('GET /api/search returns repositories, rules, pull requests, and findings', async () => {
  const repoSearch = await api<{ items: Array<{ type: string; label: string; href: string }> }>(
    '/api/search?q=data-platform',
  );
  assert.equal(repoSearch.res.status, 200);
  const repoHit = repoSearch.body.items.find((i) => i.type === 'repo');
  assert.ok(repoHit, 'expected repository match');
  assert.equal(repoHit.label, 'acme/data-platform');
  assert.equal(repoHit.href, '/repos/acme/data-platform');
  assert.ok(repoSearch.body.items.some((i) => i.type === 'pull'));

  const ruleIdSearch = await api<{ items: Array<{ type: string; label: string; href: string }> }>(
    '/api/search?q=CS1001',
  );
  assert.equal(ruleIdSearch.res.status, 200);
  const ruleHit = ruleIdSearch.body.items.find((i) => i.type === 'rule');
  assert.ok(ruleHit, 'expected rule match for CS1001');
  assert.match(ruleHit.label, /^CS1001/);
  assert.equal(ruleHit.href, '/rules?rule=CS1001');
  assert.ok(ruleIdSearch.body.items.some((i) => i.type === 'finding'), 'expected finding match for CS1001');

  const categorySearch = await api<{ items: Array<{ type: string; href: string }> }>(
    '/api/search?q=injection',
  );
  assert.equal(categorySearch.res.status, 200);
  assert.ok(categorySearch.body.items.length <= 10, 'search must respect combined limit of 10');
  const keys = categorySearch.body.items.map((i) => `${i.type}:${i.href}`);
  assert.equal(new Set(keys).size, keys.length, 'search results must be deduplicated');
  assert.ok(
    categorySearch.body.items.some((i) => i.type === 'rule') &&
      categorySearch.body.items.some((i) => i.type === 'finding'),
    'broad query should balance rules and findings instead of starving findings',
  );

  const emptySearch = await api<{ items: unknown[] }>('/api/search?q=%20%20%20');
  assert.equal(emptySearch.res.status, 200);
  assert.deepEqual(emptySearch.body.items, []);
});
