/**
 * CyberShield demo seed — provisions the demo environment.
 *
 * The seed runs the REAL CyberShield scan pipeline over the fixtures in
 * `fixtures.ts`, backdating scans across the last three weeks so the
 * Security Center dashboard has authentic trend data. It then applies a few
 * analyst triage decisions (resolved / acknowledged / false positive) to
 * demonstrate vulnerability tracking.
 *
 * Usage:  npm run seed            (skips if already seeded)
 *         npm run seed -- --force (wipes demo data and reseeds)
 */
import { db } from '../db';
import { runScan } from '../pipeline';
import { DEMO_REPOS } from './fixtures';

const FORCE = process.argv.includes('--force');
const DAY = 86400_000;

function isoDaysAgo(days: number): string {
  return new Date(Date.now() - days * DAY).toISOString();
}

async function seed(): Promise<void> {
  const existing = db.listRepositories().filter((r) => r.source === 'demo');
  if (existing.length > 0 && !FORCE) {
    console.log(`✔ CyberShield demo environment already seeded (${existing.length} repositories).`);
    console.log('  Use `npm run seed -- --force` to rebuild it from scratch.');
    return;
  }

  if (FORCE) {
    for (const repo of existing) {
      db.run('DELETE FROM repositories WHERE id = ?', repo.id);
      db.run('DELETE FROM activity WHERE repo_full_name = ?', repo.fullName);
    }
    console.log('⟲ Cleared previous demo data.');
  }

  console.log('🛡️  Seeding CyberShield demo environment…');

  // 1. Repositories + pull requests.
  let prCount = 0;
  for (const [repoIndex, repo] of DEMO_REPOS.entries()) {
    const record = db.upsertRepository({
      fullName: repo.fullName,
      name: repo.name,
      owner: repo.owner,
      description: repo.description,
      defaultBranch: repo.defaultBranch,
      language: repo.language,
      isPrivate: repo.isPrivate,
      url: `https://github.com/${repo.fullName}`,
      source: 'demo',
    });
    for (const pull of repo.pulls) {
      const created = isoDaysAgo(pull.daysAgo);
      db.upsertPullRequest({
        repoId: record.id,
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
        additions: pull.files.reduce((acc, f) => acc + f.changed.length, 0),
        deletions: 0,
        createdAt: created,
        updatedAt: isoDaysAgo(Math.max(0, pull.daysAgo - 1)),
        mergedAt: pull.state === 'merged' ? isoDaysAgo(Math.max(0, pull.daysAgo - 2)) : null,
      });
      prCount += 1;
    }
    db.addActivity('repo.added', {
      repoFullName: repo.fullName,
      title: `Repository connected · ${repo.fullName}`,
      message: repo.description,
      createdAt: isoDaysAgo(23 + repoIndex),
    });
  }
  console.log(`  · ${DEMO_REPOS.length} repositories, ${prCount} pull requests`);

  // 2. Historical scans (real engine, backdated).
  let scanNo = 0;
  for (const repo of DEMO_REPOS) {
    for (const pull of repo.pulls) {
      const pr = db.getPullByKey(repo.fullName, pull.number);
      if (!pr) continue;
      const outcome = await runScan(pr.id, { trigger: 'demo', backdate: isoDaysAgo(pull.daysAgo) });
      scanNo += 1;
      console.log(
        `  · scanned ${repo.fullName} #${pull.number} → ${outcome.findings.length} findings, risk ${outcome.scan.riskScore}/100 (${outcome.scan.riskGrade})`,
      );
    }
  }

  // 3. Analyst triage decisions — demonstrate vulnerability tracking.
  const pr139 = db.getPullByKey('acme/payments-api', 139);
  if (pr139) {
    const firstSeen = Date.now() - 14 * DAY;
    db.run(
      `UPDATE findings SET status = 'resolved', resolved_at = ?
       WHERE pull_request_id = ? AND rule_id = 'CS4004'`,
      new Date(firstSeen + 2 * DAY).toISOString(),
      pr139.id,
    );
    db.addActivity('finding.resolved', {
      repoFullName: 'acme/payments-api',
      prNumber: 139,
      title: 'CS4004 resolved',
      message: 'Predictable reset token replaced with crypto.randomUUID() — verified by the latest scan.',
      severity: 'high',
      createdAt: isoDaysAgo(12),
    });
  }

  const pr87 = db.getPullByKey('acme/customer-portal', 87);
  if (pr87) {
    db.run(
      `UPDATE findings SET status = 'false_positive'
       WHERE pull_request_id = ? AND rule_id = 'CS5018'`,
      pr87.id,
    );
    db.addActivity('finding.false_positive', {
      repoFullName: 'acme/customer-portal',
      prNumber: 87,
      title: 'CS5018 marked false positive',
      message: 'Internal service-mesh endpoint intentionally speaks HTTP within the cluster network.',
      severity: 'medium',
      createdAt: isoDaysAgo(2),
    });
  }

  const pr31 = db.getPullByKey('acme/infrastructure', 31);
  if (pr31) {
    db.run(
      `UPDATE findings SET status = 'acknowledged'
       WHERE pull_request_id = ? AND rule_id = 'CS6006'`,
      pr31.id,
    );
    db.addActivity('finding.acknowledged', {
      repoFullName: 'acme/infrastructure',
      prNumber: 31,
      title: 'CS6006 acknowledged',
      message: 'Build runner requires elevated privileges until the self-hosted runner hardening lands.',
      severity: 'medium',
      createdAt: isoDaysAgo(0.5),
    });
  }

  // 4. Fresh rescans so the dashboard shows same-day activity + occurrence tracking.
  for (const [fullName, number] of [
    ['acme/payments-api', 142],
    ['acme/data-platform', 56],
  ] as const) {
    const pr = db.getPullByKey(fullName, number);
    if (!pr) continue;
    const outcome = await runScan(pr.id, { trigger: 'demo' });
    console.log(`  · rescanned ${fullName} #${number} → ${outcome.findings.length} findings (occurrences tracked)`);
  }

  const stats = db.stats();
  const overview = db.overview(30);
  console.log('');
  console.log('✔ CyberShield demo environment ready.');
  console.log(`  · ${stats.tables.repositories} repositories · ${stats.tables.pull_requests} pull requests`);
  console.log(`  · ${stats.tables.scans} scans · ${stats.tables.findings} findings recorded`);
  console.log(`  · platform risk ${overview.riskScore}/100 (grade ${overview.riskGrade})`);
  console.log('');
  console.log('  Start the server with `npm run dev` and open the CyberShield Security Center.');
}

seed().catch((err) => {
  console.error('Seed failed:', err instanceof Error ? err.stack ?? err.message : err);
  process.exitCode = 1;
});
