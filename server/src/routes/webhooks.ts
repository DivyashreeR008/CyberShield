/**
 * GitHub webhook receiver — verifies signatures and triggers automatic
 * CyberShield scans on pull request events.
 */
import { Router } from 'express';
import { raw } from 'express';
import { db } from '../db';
import { logger } from '../logger';
import { parseEvent, shouldScanEditedPullRequest, verifySignature, type PrEventPayload } from '../github/webhook';
import { runScan, isScanRunning } from '../pipeline';

export const webhookRouter: Router = Router();

const SCAN_ACTIONS = new Set(['opened', 'synchronize', 'reopened', 'ready_for_review']);

/**
 * Recent webhook deliveries for the Settings panel, newest first.
 * Returns delivery metadata only — never headers, signatures or payloads.
 * `limit` defaults to 25 and is clamped to 1–100.
 */
webhookRouter.get('/deliveries', (req, res) => {
  const raw = req.query.limit;
  const parsed = typeof raw === 'string' ? Number(raw) : Number.NaN;
  const limit = Number.isFinite(parsed)
    ? Math.min(100, Math.max(1, Math.floor(parsed)))
    : 25;
  res.json({ items: db.listWebhookDeliveries(limit) });
});

webhookRouter.post('/github', raw({ type: '*/*' }), (req, res) => {
  const settings = db.getSettings();
  const payload = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body ?? {}));
  const signature = req.headers['x-hub-signature-256'] as string | undefined;
  const event = parseEvent(req.headers as Record<string, string | string[] | undefined>);

  if (!settings.githubWebhookSecret) {
    res.status(403).json({
      error: 'Webhook secret is not configured. Set it in Settings → GitHub before enabling deliveries.',
    });
    return;
  }
  if (!verifySignature(settings.githubWebhookSecret, payload, signature)) {
    logger.warn('webhook signature verification failed', { delivery: event.delivery });
    res.status(401).json({ error: 'Invalid signature' });
    return;
  }

  if (event.name === 'ping') {
    res.status(200).json({ ok: true, message: 'pong — CyberShield is listening' });
    return;
  }

  let body: PrEventPayload;
  try {
    body = JSON.parse(payload.toString('utf8')) as PrEventPayload;
  } catch {
    if (event.name === 'pull_request') {
      res.status(400).json({ error: 'Malformed JSON payload' });
      return;
    }
    body = {} as PrEventPayload;
  }
  const repoFullName = body.repository?.full_name ?? null;
  // Only metadata is recorded for rejected or duplicate deliveries,
  // never the payload, which can hold code or other sensitive data.
  const deliveryMeta = { delivery: event.delivery || null, event: event.name, repository: repoFullName };

  const allowed = settings.githubAllowedRepos ?? [];
  if (allowed.length > 0 && !(repoFullName && allowed.includes(repoFullName.toLowerCase()))) {
    logger.warn('webhook rejected: repository not allow-listed', deliveryMeta);
    db.addActivity('webhook.rejected', {
      repoFullName: repoFullName ?? 'unknown',
      title: `Webhook rejected · ${event.name}`,
      message: `${repoFullName ?? 'Unknown repository'} is not in the allowed repositories`,
      meta: deliveryMeta,
    });
    res.status(403).json({ error: 'Repository is not allowed to send webhooks', repository: repoFullName });
    return;
  }

  // GitHub redelivers events (manually or after timeouts) with the same
  // X-GitHub-Delivery id, so a repeated id must not trigger a second scan.
  if (event.delivery) {
    const isNew = db.recordWebhookDelivery({
      deliveryId: event.delivery,
      event: event.name,
      action: body.action ?? null,
      repository: repoFullName,
      status: 'received',
    });
    if (!isNew) {
      logger.info('webhook duplicate delivery ignored', deliveryMeta);
      db.addActivity('webhook.duplicate', {
        repoFullName: repoFullName ?? 'unknown',
        title: `Duplicate webhook · ${event.name}`,
        message: `Delivery ${event.delivery} was already received`,
        meta: deliveryMeta,
      });
      res.status(202).json({ ok: true, duplicate: true, delivery: event.delivery });
      return;
    }
  }
  const markDelivery = (status: string): void => {
    if (event.delivery) db.updateWebhookDeliveryStatus(event.delivery, status);
  };

  if (event.name !== 'pull_request') {
    markDelivery('ignored');
    res.status(202).json({ ok: true, ignored: event.name });
    return;
  }

  db.addActivity('webhook.received', {
    repoFullName: body.repository?.full_name ?? 'unknown',
    prNumber: body.pull_request?.number ?? body.number,
    title: `Webhook · pull_request ${body.action}`,
    message: `${body.repository?.full_name ?? ''} #${body.pull_request?.number ?? ''}`,
  });

  const action = body.action ?? '';
  const isContentEdit = action === 'edited' && shouldScanEditedPullRequest(body.changes);
  if (!SCAN_ACTIONS.has(action) && !isContentEdit) {
    markDelivery('ignored');
    res.status(202).json({ ok: true, ignored: `action:${action}` });
    return;
  }
  if (!settings.githubAutoScan) {
    markDelivery('ignored');
    res.status(202).json({ ok: true, ignored: 'auto-scan disabled' });
    return;
  }
  if (!body.pull_request || !body.repository) {
    markDelivery('invalid');
    res.status(400).json({ error: 'Missing pull_request/repository in payload' });
    return;
  }

  // Persist repo + PR so the dashboard reflects it even before any scan.
  const repo = db.upsertRepository({
    fullName: body.repository.full_name,
    name: body.repository.name,
    owner: body.repository.owner.login,
    description: body.repository.description,
    defaultBranch: body.repository.default_branch,
    isPrivate: body.repository.private,
    language: body.repository.language,
    url: body.repository.html_url,
    source: 'github',
  });
  const pr = body.pull_request;
  const record = db.upsertPullRequest({
    repoId: repo.id,
    number: pr.number,
    title: pr.title,
    author: pr.user.login,
    state: pr.merged_at ? 'merged' : pr.state === 'open' ? 'open' : 'closed',
    headRef: pr.head.ref,
    baseRef: pr.base.ref,
    headSha: pr.head.sha,
    baseSha: pr.base.sha,
    url: pr.html_url,
    additions: pr.additions,
    deletions: pr.deletions,
    changedFiles: pr.changed_files,
    createdAt: pr.created_at,
    updatedAt: pr.updated_at,
    mergedAt: pr.merged_at,
  });

  if (isScanRunning(record.id)) {
    markDelivery('ignored');
    res.status(202).json({ ok: true, ignored: 'scan already running', pullRequestId: record.id });
    return;
  }

  // Acknowledge immediately; scan in the background.
  markDelivery('queued');
  res.status(202).json({ ok: true, queued: true, pullRequestId: record.id });
  void runScan(record.id, { trigger: 'webhook' })
    .then((outcome) => {
      logger.info('webhook scan finished', {
        repo: repo.fullName,
        pr: pr.number,
        status: outcome.scan.status,
        findings: outcome.findings.length,
      });
    })
    .catch((err) => {
      logger.error('webhook scan error', { error: err instanceof Error ? err.message : String(err) });
    });
});
