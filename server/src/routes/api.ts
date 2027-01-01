/**
 * CyberShield REST API — powers the CyberShield Security Center.
 */
import { Router, type NextFunction, type Request, type Response } from 'express';
import { parseRepoList } from '../config';
import { db } from '../db';
import { logger } from '../logger';
import { GitHubClient, GitHubError } from '../github/client';
import { runScan, buildCommentBody, ScanAlreadyRunningError } from '../pipeline';
import { ALL_RULES, CATEGORY_LABELS } from '../rules';
import { csvFilename, findingsToCsv } from '../utils/csv';
import {
  RULE_CATEGORIES,
  SEVERITIES,
  SEVERITY_RANK,
  type AppSettings,
  type FindingStatus,
  type RuleCategory,
  type Severity,
} from '../types';

export const apiRouter: Router = Router();

/** Wrap async handlers so Express 5 forwards rejections to the error handler. */
function h(handler: (req: Request, res: Response) => Promise<void> | void) {
  return (req: Request, res: Response, next: NextFunction): void => {
    void Promise.resolve()
      .then(() => handler(req, res))
      .catch(next);
  };
}

function maskSecret(value: string): string {
  if (!value) return '';
  if (value.length <= 8) return '••••••••';
  return `${value.slice(0, 4)}${'•'.repeat(8)}${value.slice(-4)}`;
}

function parseList<T extends string>(value: unknown, allowed: readonly T[]): T[] | undefined {
  if (typeof value !== 'string' || !value.trim()) return undefined;
  const parts = value
    .split(',')
    .map((s) => s.trim())
    .filter((s): s is T => (allowed as readonly string[]).includes(s));
  return parts.length ? parts : undefined;
}

/** Hard cap on CSV exports so a single request cannot exhaust memory. */
const FINDINGS_EXPORT_MAX_ROWS = 10_000;

interface ParsedFindingsFilter {
  severity?: Severity[];
  category?: RuleCategory[];
  status?: FindingStatus[];
  repo?: string;
  ruleId?: string;
  q?: string;
  minScore?: number;
  sort: 'score' | 'firstSeen' | 'lastSeen';
}

/** Parse the shared findings filters used by both the list and CSV endpoints. */
function parseFindingsFilter(req: Request): ParsedFindingsFilter {
  const sortRaw = String(req.query.sort ?? 'score');
  const minScoreParam = typeof req.query.minScore === 'string' ? req.query.minScore.trim() : '';
  const minScoreRaw = minScoreParam ? Number(minScoreParam) : undefined;
  return {
    severity: parseList<Severity>(req.query.severity, SEVERITIES),
    category: parseList<RuleCategory>(req.query.category, RULE_CATEGORIES),
    status: parseList<FindingStatus>(req.query.status, [
      'open',
      'acknowledged',
      'resolved',
      'false_positive',
    ]),
    repo: typeof req.query.repo === 'string' ? req.query.repo : undefined,
    ruleId: typeof req.query.rule === 'string' ? req.query.rule : undefined,
    q: typeof req.query.q === 'string' ? req.query.q : undefined,
    // Ignore non-numeric input and clamp numeric values to the score range.
    minScore:
      minScoreRaw !== undefined && Number.isFinite(minScoreRaw)
        ? Math.min(100, Math.max(0, minScoreRaw))
        : undefined,
    sort: sortRaw === 'firstSeen' ? 'firstSeen' : sortRaw === 'lastSeen' ? 'lastSeen' : 'score',
  };
}

function sendFindingsCsv(req: Request, res: Response): void {
  const { items, truncated } = db.listFindingsForExport(
    parseFindingsFilter(req),
    FINDINGS_EXPORT_MAX_ROWS,
  );
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="${csvFilename()}"`);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Export-Row-Limit', String(FINDINGS_EXPORT_MAX_ROWS));
  res.setHeader('X-Export-Truncated', truncated ? 'true' : 'false');
  res.status(200).send(findingsToCsv(items));
}

// ── Health / meta ───────────────────────────────────────────────────────────

apiRouter.get(
  '/health',
  h((req, res) => {
    const stats = db.stats();
    res.json({
      status: 'ok',
      name: 'CyberShield',
      tagline: 'Secure Every Commit. Protect Every Deployment.',
      version: '1.0.0',
      uptimeSeconds: Math.round(process.uptime()),
      aiMode: db.getSettings().aiMode,
      tables: stats.tables,
    });
  }),
);

// ── Dashboard ───────────────────────────────────────────────────────────────

apiRouter.get(
  '/stats',
  h((req, res) => {
    const days = Math.min(365, Math.max(7, Number(req.query.days) || 30));
    res.json(db.overview(days));
  }),
);

apiRouter.get(
  '/activity',
  h((req, res) => {
    const limit = Math.min(200, Math.max(1, Math.floor(Number(req.query.limit)) || 30));
    const offsetRaw = Number(req.query.offset);
    const offset = Number.isFinite(offsetRaw) && offsetRaw > 0 ? Math.floor(offsetRaw) : 0;
    res.json({ items: db.listActivity(limit, offset) });
  }),
);

apiRouter.get(
  '/trends',
  h((req, res) => {
    const days = Math.min(365, Math.max(7, Number(req.query.days) || 30));
    res.json({ days, points: db.trend(days) });
  }),
);

apiRouter.get(
  '/search',
  h((req, res) => {
    const q = String(req.query.q ?? '').slice(0, 80);
    res.json({ items: q ? db.search(q) : [] });
  }),
);

// ── Repositories ────────────────────────────────────────────────────────────

const REPO_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;

function parseRepoInput(body: unknown): { owner: string; repo: string } | null {
  if (!body || typeof body !== 'object') return null;
  const record = body as Record<string, unknown>;
  if (typeof record.fullName === 'string') {
    const parts = record.fullName.trim().split('/');
    if (parts.length === 2 && REPO_SEGMENT_RE.test(parts[0]) && REPO_SEGMENT_RE.test(parts[1])) {
      return { owner: parts[0], repo: parts[1] };
    }
    return null;
  }
  if (typeof record.owner === 'string' && typeof record.repo === 'string') {
    const owner = record.owner.trim();
    const repo = record.repo.trim();
    if (REPO_SEGMENT_RE.test(owner) && REPO_SEGMENT_RE.test(repo)) {
      return { owner, repo };
    }
  }
  return null;
}

async function connectOrSyncGitHubRepo(owner: string, repo: string) {
  const settings = db.getSettings();
  const token = settings.githubToken?.trim();
  if (!token) {
    throw new GitHubError(
      'GitHub token is required to connect or sync a repository.',
      400,
      'Add a personal access token in Settings (repo scope for private repos, public_repo for public repos).',
    );
  }

  const client = new GitHubClient(token);
  const ghRepo = await client.getRepo(owner, repo);
  const ghPulls = await client.listPulls(ghRepo.owner.login, ghRepo.name, 'open');

  const existed = Boolean(db.getRepository(ghRepo.full_name));
  const repository = db.upsertRepository({
    fullName: ghRepo.full_name,
    name: ghRepo.name,
    owner: ghRepo.owner.login,
    description: ghRepo.description,
    defaultBranch: ghRepo.default_branch,
    isPrivate: ghRepo.private,
    language: ghRepo.language,
    url: ghRepo.html_url,
    source: 'github',
  });

  const existingNumbers = new Set(
    db.listPullRequests({ repo: repository.fullName, limit: 1000 }).items.map((p) => p.number),
  );
  let created = 0;
  let updated = 0;
  const importedPulls = [];
  for (const p of ghPulls) {
    if (existingNumbers.has(p.number)) updated += 1;
    else created += 1;
    importedPulls.push(
      db.upsertPullRequest({
        repoId: repository.id,
        number: p.number,
        title: p.title,
        author: p.user?.login ?? 'unknown',
        state: p.merged_at ? 'merged' : p.state,
        headRef: p.head.ref,
        baseRef: p.base.ref,
        headSha: p.head.sha,
        baseSha: p.base.sha,
        url: p.html_url,
        additions: p.additions,
        deletions: p.deletions,
        changedFiles: p.changed_files,
        createdAt: p.created_at,
        updatedAt: p.updated_at,
        mergedAt: p.merged_at,
      }),
    );
  }

  if (!existed) {
    db.addActivity('repo.added', {
      repoFullName: repository.fullName,
      title: `Connected ${repository.fullName}`,
      message: `Imported ${ghPulls.length} open pull request${ghPulls.length === 1 ? '' : 's'}.`,
    });
  }

  const refreshed = db.getRepository(repository.fullName) ?? repository;
  return {
    existed,
    repository: refreshed,
    imported: ghPulls.length,
    created,
    updated,
    pulls: importedPulls,
  };
}

apiRouter.get(
  '/repos',
  h((req, res) => {
    res.json({ items: db.listRepositories() });
  }),
);

apiRouter.post(
  '/repos',
  h(async (req, res) => {
    const parsed = parseRepoInput(req.body);
    if (!parsed) {
      res.status(400).json({ error: 'Provide a valid repository as "owner/repo" or { owner, repo }.' });
      return;
    }
    try {
      const result = await connectOrSyncGitHubRepo(parsed.owner, parsed.repo);
      res.status(result.existed ? 200 : 201).json({
        repository: result.repository,
        imported: result.imported,
        created: result.created,
        updated: result.updated,
      });
    } catch (err) {
      if (err instanceof GitHubError) {
        const status = err.status === 0 ? 502 : err.status;
        res.status(status).json({
          error: err.hint ? `${err.message} ${err.hint}` : err.message,
        });
        return;
      }
      throw err;
    }
  }),
);

apiRouter.post(
  '/repos/:owner/:repo/sync',
  h(async (req, res) => {
    const owner = String(req.params.owner ?? '').trim();
    const repo = String(req.params.repo ?? '').trim();
    if (!REPO_SEGMENT_RE.test(owner) || !REPO_SEGMENT_RE.test(repo)) {
      res.status(400).json({ error: 'Invalid repository owner or name.' });
      return;
    }
    try {
      const result = await connectOrSyncGitHubRepo(owner, repo);
      res.json({
        repository: result.repository,
        imported: result.imported,
        created: result.created,
        updated: result.updated,
      });
    } catch (err) {
      if (err instanceof GitHubError) {
        const status = err.status === 0 ? 502 : err.status;
        res.status(status).json({
          error: err.hint ? `${err.message} ${err.hint}` : err.message,
        });
        return;
      }
      throw err;
    }
  }),
);

apiRouter.get(
  '/repos/:owner/:repo',
  h((req, res) => {
    const fullName = `${req.params.owner}/${req.params.repo}`;
    const repository = db.getRepository(fullName);
    if (!repository) {
      res.status(404).json({ error: `Repository not found: ${fullName}` });
      return;
    }
    const pulls = db.listPullRequests({ repo: fullName, limit: 50 }).items;
    res.json({
      repository,
      pulls,
      topRules: db.topRulesForRepo(repository.id),
      severityDist: repository.counts,
      recentScans: db.recentScans(10).filter((s) => s.repoFullName === fullName),
    });
  }),
);

apiRouter.delete(
  '/repos/:owner/:repo',
  h((req, res) => {
    const owner = String(req.params.owner ?? '');
    const repo = String(req.params.repo ?? '');
    if (!REPO_SEGMENT_RE.test(owner) || !REPO_SEGMENT_RE.test(repo)) {
      res.status(400).json({ error: 'Invalid repository owner or name.' });
      return;
    }
    const fullName = `${owner}/${repo}`;
    const deleted = db.deleteRepository(fullName);
    if (!deleted) {
      res.status(404).json({ error: `Repository not found: ${fullName}` });
      return;
    }
    db.addActivity('repo.removed', {
      repoFullName: fullName,
      title: `Removed ${fullName}`,
      message: 'Removed repository and its pull requests, scans, and findings from CyberShield.',
    });
    res.json({ ok: true, repository: fullName });
  }),
);

apiRouter.get(
  '/repos/:owner/:repo/pulls',
  h((req, res) => {
    const fullName = `${req.params.owner}/${req.params.repo}`;
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const state = typeof req.query.state === 'string' ? req.query.state : undefined;
    const stateFilter =
      state && state !== 'all' && ['open', 'closed', 'merged'].includes(state)
        ? (state as 'open' | 'closed' | 'merged')
        : undefined;
    const result = db.listPullRequests({
      repo: fullName,
      state: stateFilter,
      q: typeof req.query.q === 'string' ? req.query.q : undefined,
      limit,
      offset,
    });
    res.json(result);
  }),
);

// ── Pull requests ───────────────────────────────────────────────────────────

apiRouter.get(
  '/pulls',
  h((req, res) => {
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 25));
    const offset = Math.max(0, Number(req.query.offset) || 0);
    const state = typeof req.query.state === 'string' ? req.query.state : undefined;
    const stateFilter =
      state && state !== 'all' && ['open', 'closed', 'merged'].includes(state)
        ? (state as 'open' | 'closed' | 'merged')
        : undefined;
    res.json(
      db.listPullRequests({
        repo: typeof req.query.repo === 'string' ? req.query.repo : undefined,
        state: stateFilter,
        q: typeof req.query.q === 'string' ? req.query.q : undefined,
        limit,
        offset,
      }),
    );
  }),
);

apiRouter.get(
  '/pulls/:id',
  h((req, res) => {
    const pr = db.getPullRequest(String(req.params.id));
    if (!pr) {
      res.status(404).json({ error: 'Pull request not found' });
      return;
    }
    const findings = db.findingsForPullRequest(pr.id);
    const scans = db.listScansForPr(pr.id, 20);
    res.json({
      pullRequest: pr,
      scan: pr.latestScan ?? null,
      scans,
      findings,
      commentPreview: pr.latestScan?.commentBody ?? null,
    });
  }),
);

apiRouter.get(
  '/pulls/:id/scans',
  h((req, res) => {
    const pr = db.getPullRequest(String(req.params.id));
    if (!pr) {
      res.status(404).json({ error: 'Pull request not found' });
      return;
    }
    res.json({ items: db.listScansForPr(pr.id, 50) });
  }),
);

apiRouter.post(
  '/pulls/:id/scan',
  h(async (req, res) => {
    const pr = db.getPullRequest(String(req.params.id));
    if (!pr) {
      res.status(404).json({ error: 'Pull request not found' });
      return;
    }
    let outcome;
    try {
      outcome = await runScan(pr.id, { trigger: 'manual' });
    } catch (err) {
      if (err instanceof ScanAlreadyRunningError) {
        res.status(409).json({ error: 'A scan is already running for this pull request' });
        return;
      }
      throw err;
    }
    if (outcome.scan.status === 'failed') {
      res.status(502).json({ error: outcome.scan.error ?? 'Scan failed', ...outcome });
      return;
    }
    res.json(outcome);
  }),
);

apiRouter.post(
  '/pulls/:id/comment',
  h(async (req, res) => {
    const pr = db.getPullRequest(String(req.params.id));
    if (!pr) {
      res.status(404).json({ error: 'Pull request not found' });
      return;
    }
    const scan = pr.latestScan;
    if (!scan || scan.status !== 'completed') {
      res.status(400).json({ error: 'Run a scan first — there is no completed scan to publish.' });
      return;
    }
    const repo = db.getRepositoryById(pr.repoId)!;
    const settings = db.getSettings();
    const body = scan.commentBody ?? buildCommentBody(scan, db.findingsForScan(scan.id));

    if (repo.source === 'demo') {
      db.run('UPDATE scans SET comment_posted = 1, comment_simulated = 1 WHERE id = ?', scan.id);
      db.addActivity('comment.posted', {
        repoFullName: repo.fullName,
        prNumber: pr.number,
        title: 'Security summary published (demo)',
        message: 'CyberShield published the scan summary as a pull request comment.',
      });
      res.json({ posted: true, simulated: true, url: null, body });
      return;
    }
    if (!settings.githubToken) {
      res.status(400).json({ error: 'Connect a GitHub token in Settings before publishing comments.' });
      return;
    }
    try {
      const client = new GitHubClient(settings.githubToken);
      const url = await client.postPullComment(repo.owner, repo.name, pr.number, body);
      db.run('UPDATE scans SET comment_posted = 1, comment_url = ? WHERE id = ?', url, scan.id);
      db.addActivity('comment.posted', {
        repoFullName: repo.fullName,
        prNumber: pr.number,
        title: 'Security summary posted to GitHub',
        message: `Comment posted: ${url}`,
        meta: { url },
      });
      res.json({ posted: true, simulated: false, url, body });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      res.status(502).json({ error: message });
    }
  }),
);

// ── Scans ───────────────────────────────────────────────────────────────────

apiRouter.get(
  '/scans',
  h((req, res) => {
    const limit = Math.min(50, Math.max(1, Number(req.query.limit) || 8));
    res.json({ items: db.recentScans(limit) });
  }),
);

apiRouter.get(
  '/scans/:id',
  h((req, res) => {
    const scan = db.getScan(String(req.params.id));
    if (!scan) {
      res.status(404).json({ error: 'Scan not found' });
      return;
    }
    res.json({ scan, findings: db.findingsForScan(scan.id) });
  }),
);

// ── Findings ────────────────────────────────────────────────────────────────

apiRouter.get(
  '/findings',
  h((req, res) => {
    const result = db.listFindings({
      ...parseFindingsFilter(req),
      page: Number(req.query.page) || 1,
      limit: Number(req.query.limit) || 25,
    });
    res.json(result);
  }),
);

// Register export routes before `/findings/:id`, otherwise Express treats
// `export.csv` as a finding ID.
apiRouter.get(
  '/findings/export.csv',
  h((req, res) => {
    sendFindingsCsv(req, res);
  }),
);

apiRouter.get(
  '/findings/export',
  h((req, res) => {
    if (String(req.query.format ?? 'csv').toLowerCase() !== 'csv') {
      res.status(400).json({ error: 'Unsupported export format — use format=csv.' });
      return;
    }
    sendFindingsCsv(req, res);
  }),
);

apiRouter.get(
  '/findings/:id',
  h((req, res) => {
    const finding = db.getFinding(String(req.params.id));
    if (!finding) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    const rule = ALL_RULES.find((r) => r.id === finding.ruleId);
    res.json({
      finding: { ...finding, sourceUrl: db.findingSourceUrl(finding) },
      rule: rule ?? null,
    });
  }),
);

const FINDING_STATUSES: readonly FindingStatus[] = [
  'open',
  'acknowledged',
  'resolved',
  'false_positive',
];

const MAX_BULK_TRIAGE_IDS = 100;

// Register bulk triage before `/findings/:id`, otherwise Express treats `bulk`
// as a finding ID.
apiRouter.patch(
  '/findings/bulk',
  h((req, res) => {
    const status = req.body?.status as FindingStatus;
    if (!FINDING_STATUSES.includes(status)) {
      res.status(400).json({ error: 'Invalid status' });
      return;
    }
    const rawIds: unknown = req.body?.ids;
    if (!Array.isArray(rawIds) || rawIds.length === 0) {
      res.status(400).json({ error: 'ids must be a non-empty array' });
      return;
    }
    if (rawIds.length > MAX_BULK_TRIAGE_IDS) {
      res.status(400).json({ error: `Maximum batch size is ${MAX_BULK_TRIAGE_IDS} finding IDs` });
      return;
    }
    const normalizedIds: string[] = [];
    for (const entry of rawIds) {
      if (typeof entry !== 'string' || !entry.trim()) {
        res.status(400).json({ error: 'Each finding ID must be a non-empty string' });
        return;
      }
      normalizedIds.push(entry.trim());
    }
    const uniqueIds = Array.from(new Set(normalizedIds));
    const result = db.bulkUpdateFindingStatus(uniqueIds, status);
    res.json({
      status,
      requested: rawIds.length,
      unique: uniqueIds.length,
      updated: result.updated,
      skipped: result.skipped,
      updatedIds: result.updatedIds,
      skippedIds: result.skippedIds,
    });
  }),
);

apiRouter.patch(
  '/findings/:id',
  h((req, res) => {
    const status = req.body?.status as FindingStatus;
    if (!FINDING_STATUSES.includes(status)) {
      res.status(400).json({ error: 'Invalid status' });
      return;
    }
    const existing = db.getFinding(String(req.params.id));
    if (!existing) {
      res.status(404).json({ error: 'Finding not found' });
      return;
    }
    const updated = db.updateFindingStatus(existing.id, status)!;
    const labels: Record<FindingStatus, string> = {
      open: 'reopened',
      acknowledged: 'acknowledged',
      resolved: 'resolved',
      false_positive: 'marked as false positive',
    };
    db.addActivity(
      status === 'resolved'
        ? 'finding.resolved'
        : status === 'false_positive'
          ? 'finding.false_positive'
          : status === 'acknowledged'
            ? 'finding.acknowledged'
            : 'finding.reopened',
      {
        repoFullName: existing.repoFullName,
        prNumber: existing.prNumber,
        title: `${existing.ruleId} ${labels[status]}`,
        message: `${existing.ruleName} · ${existing.file}:${existing.lineStart}`,
        severity: existing.severity,
      },
    );
    res.json({ finding: updated });
  }),
);

// ── Rule catalog ────────────────────────────────────────────────────────────

apiRouter.get(
  '/rules',
  h((req, res) => {
    const openCounts = new Map<string, number>();
    for (const r of db.all<{ rule_id: string; n: number }>(
      `SELECT rule_id, COUNT(*) AS n FROM findings
       WHERE status IN ('open','acknowledged') GROUP BY rule_id`,
    )) {
      openCounts.set(String(r.rule_id), Number(r.n));
    }
    res.json({
      categories: RULE_CATEGORIES.map((c) => ({ id: c, label: CATEGORY_LABELS[c] })),
      items: ALL_RULES.map((rule) => ({
        id: rule.id,
        name: rule.name,
        category: rule.category,
        categoryLabel: CATEGORY_LABELS[rule.category],
        severity: rule.severity,
        confidence: rule.confidence,
        cwe: rule.cwe ?? null,
        owasp: rule.owasp ?? null,
        description: rule.description,
        impact: rule.impact,
        remediation: rule.remediation,
        references: rule.references ?? [],
        scope: rule.scope,
        languages: rule.languages ?? null,
        fixExample: rule.fixExample ?? null,
        openFindings: openCounts.get(rule.id) ?? 0,
      })),
    });
  }),
);

// ── Settings ────────────────────────────────────────────────────────────────

apiRouter.get(
  '/settings',
  h((req, res) => {
    const s = db.getSettings();
    res.json({
      githubToken: maskSecret(s.githubToken),
      githubTokenSet: Boolean(s.githubToken),
      githubWebhookSecret: maskSecret(s.githubWebhookSecret),
      githubWebhookSecretSet: Boolean(s.githubWebhookSecret),
      githubAutoScan: s.githubAutoScan,
      githubAllowedRepos: s.githubAllowedRepos,
      postComments: s.postComments,
      aiMode: s.aiMode,
      aiBaseUrl: s.aiBaseUrl,
      aiApiKey: maskSecret(s.aiApiKey),
      aiApiKeySet: Boolean(s.aiApiKey),
      aiModel: s.aiModel,
      aiMaxFindings: s.aiMaxFindings,
      minSeverity: s.minSeverity,
      maxFilesPerScan: s.maxFilesPerScan,
      connectedRepos: db.listRepositories().filter((r) => r.source === 'github').length,
      demoRepos: db.listRepositories().filter((r) => r.source === 'demo').length,
    });
  }),
);

apiRouter.put(
  '/settings',
  h((req, res) => {
    const body = req.body ?? {};
    const current = db.getSettings();
    const patch: Partial<AppSettings> = {};

    const takeSecret = (key: 'githubToken' | 'githubWebhookSecret' | 'aiApiKey', field: string): void => {
      if (typeof body[field] !== 'string') return;
      const value = (body[field] as string).trim();
      if (!value || value === maskSecret(current[key])) return; // untouched masked value
      patch[key] = value;
    };
    takeSecret('githubToken', 'githubToken');
    takeSecret('githubWebhookSecret', 'githubWebhookSecret');
    takeSecret('aiApiKey', 'aiApiKey');
    if (body.clearGithubToken === true) patch.githubToken = '';
    if (body.clearAiApiKey === true) patch.aiApiKey = '';
    if (body.clearWebhookSecret === true) patch.githubWebhookSecret = '';

    if (body.aiMode === 'offline' || body.aiMode === 'openai-compatible') patch.aiMode = body.aiMode;
    if (typeof body.aiBaseUrl === 'string' && /^https?:\/\//.test(body.aiBaseUrl)) {
      patch.aiBaseUrl = body.aiBaseUrl.trim().replace(/\/+$/, '');
    }
    if (typeof body.aiModel === 'string' && body.aiModel.trim()) patch.aiModel = body.aiModel.trim().slice(0, 120);
    if (body.aiMaxFindings !== undefined) patch.aiMaxFindings = Math.min(100, Math.max(1, Number(body.aiMaxFindings) || 25));
    if (body.maxFilesPerScan !== undefined)
      patch.maxFilesPerScan = Math.min(3000, Math.max(10, Number(body.maxFilesPerScan) || 300));
    if (typeof body.minSeverity === 'string' && (SEVERITIES as readonly string[]).includes(body.minSeverity)) {
      patch.minSeverity = body.minSeverity as Severity;
    }
    if (typeof body.githubAutoScan === 'boolean') patch.githubAutoScan = body.githubAutoScan;
    if (typeof body.postComments === 'boolean') patch.postComments = body.postComments;
    if (body.githubAllowedRepos !== undefined) {
      const { repos, invalid } = parseRepoList(body.githubAllowedRepos);
      if (invalid.length > 0) {
        res.status(400).json({
          error: `Allowed repositories must be "owner/repo": ${invalid.slice(0, 5).join(', ')}`,
        });
        return;
      }
      patch.githubAllowedRepos = repos;
    }

    const saved = db.saveSettings(patch);
    if (Object.keys(patch).length > 0) {
      db.addActivity('settings.updated', {
        repoFullName: 'cybershield',
        title: 'Settings updated',
        message: `Changed: ${Object.keys(patch).join(', ')}`,
      });
    }
    logger.info('settings updated', { keys: Object.keys(patch) });
    res.json({
      ok: true,
      githubToken: maskSecret(saved.githubToken),
      aiApiKey: maskSecret(saved.aiApiKey),
      githubWebhookSecret: maskSecret(saved.githubWebhookSecret),
    });
  }),
);

apiRouter.post(
  '/settings/test-github',
  h(async (req, res) => {
    const token =
      typeof req.body?.token === 'string' && req.body.token.trim() && !req.body.token.includes('•')
        ? req.body.token.trim()
        : db.getSettings().githubToken;
    if (!token) {
      res.json({ ok: false, error: 'No GitHub token configured.' });
      return;
    }
    try {
      const client = new GitHubClient(token);
      const user = await client.getUser();
      res.json({ ok: true, login: user.login, name: user.name ?? null });
    } catch (err) {
      res.json({
        ok: false,
        error: err instanceof GitHubError ? `${err.message}${err.hint ? ` — ${err.hint}` : ''}` : String(err),
      });
    }
  }),
);

apiRouter.post(
  '/settings/test-ai',
  h(async (req, res) => {
    const body = req.body ?? {};
    const current = db.getSettings();
    const apiKey =
      typeof body.apiKey === 'string' && body.apiKey.trim() && !body.apiKey.includes('•')
        ? body.apiKey.trim()
        : current.aiApiKey;
    const baseUrl =
      typeof body.baseUrl === 'string' && /^https?:\/\//.test(body.baseUrl)
        ? body.baseUrl.trim().replace(/\/+$/, '')
        : current.aiBaseUrl;
    const model = typeof body.model === 'string' && body.model.trim() ? body.model.trim() : current.aiModel;

    if (!apiKey) {
      res.json({ ok: false, error: 'No AI API key configured — CyberShield will use the built-in analysis engine.' });
      return;
    }
    const started = Date.now();
    try {
      const response = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${apiKey}` },
        body: JSON.stringify({
          model,
          max_tokens: 16,
          messages: [{ role: 'user', content: 'Reply with the single word: ready' }],
        }),
        signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok) {
        const text = (await response.text().catch(() => '')).slice(0, 300);
        res.json({ ok: false, error: `HTTP ${response.status}: ${text}` });
        return;
      }
      const data = (await response.json()) as { choices?: Array<{ message?: { content?: string } }> };
      res.json({
        ok: true,
        model,
        latencyMs: Date.now() - started,
        reply: data.choices?.[0]?.message?.content?.trim() ?? '',
      });
    } catch (err) {
      res.json({ ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  }),
);

// ── Platform info ───────────────────────────────────────────────────────────

apiRouter.get(
  '/overview',
  h((req, res) => {
    const severityOrder = [...SEVERITIES].sort((a, b) => SEVERITY_RANK[b] - SEVERITY_RANK[a]);
    res.json({
      severityOrder,
      categories: RULE_CATEGORIES.map((c) => ({ id: c, label: CATEGORY_LABELS[c] })),
      ruleCount: ALL_RULES.length,
      db: db.stats(),
    });
  }),
);
