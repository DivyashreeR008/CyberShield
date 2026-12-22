/**
 * CyberShield scan pipeline — orchestrates one pull request scan end to end:
 * gather code → static analysis → AI analysis → persist & track → publish.
 */
import { analyzeFindings, type AnalysisTarget } from './ai/provider';
import { computeRiskScore, db, emptyCounts, gradeFor } from './db';
import { scanFiles } from './engine/scanner';
import { GitHubClient, splitRepo, type InlineReviewCommentInput } from './github/client';
import { loadDemoFiles } from './seed/fixtures';
import { contentFromPatch, parseUnifiedDiff } from './utils/diff';
import { logger } from './logger';
import {
  type Finding,
  type FileScanInput,
  type Scan,
  type ScanCounts,
  type ScanTrigger,
  type Severity,
  SEVERITIES,
} from './types';

export interface RunScanOptions {
  trigger: ScanTrigger;
  /** ISO timestamp to backdate the scan (used by the demo seed). */
  backdate?: string;
}

export interface ScanOutcome {
  scan: Scan;
  findings: Finding[];
  opened: number;
  reopened: number;
  closed: number;
  commentPosted: boolean;
  error?: string;
}

const SEVERITY_EMOJI: Record<Severity, string> = {
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '🔵',
  info: '⚪',
};

interface CommentFinding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  file: string;
  lineStart: number;
  score: number;
  message: string;
  ai?: { fixSuggestion: string } | null;
}

function tally(findings: Array<{ severity: Severity }>): ScanCounts {
  const counts = emptyCounts();
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

interface InlineCandidateFinding {
  ruleId: string;
  ruleName: string;
  severity: Severity;
  score: number;
  file: string;
  lineStart: number;
  message: string;
  remediation: string;
  fingerprint: string;
  ai?: { fixSuggestion: string } | null;
}

const MAX_INLINE_COMMENTS = 20;
const FINGERPRINT_MARKER_RE = /<!--\s*cybershield:fingerprint=([a-f0-9]+)\s*-->/i;

/** Select and format up to 20 highest-scoring findings anchored to changed PR lines. */
export function buildInlineReviewComments(
  files: FileScanInput[],
  findings: InlineCandidateFinding[],
  alreadyPosted: Set<string> = new Set(),
  maxComments = MAX_INLINE_COMMENTS,
): Array<{ comment: InlineReviewCommentInput; fingerprint: string }> {
  const changedByPath = new Map<string, Set<number>>();
  for (const f of files) {
    changedByPath.set(f.path, new Set(f.changedLines));
  }

  const eligible = findings
    .filter((f) => {
      if (alreadyPosted.has(f.fingerprint)) return false;
      const changed = changedByPath.get(f.file);
      return Boolean(changed && changed.has(f.lineStart));
    })
    .sort((a, b) => b.score - a.score)
    .slice(0, maxComments);

  return eligible.map((f) => {
    const fix = f.ai?.fixSuggestion?.trim() || f.remediation;
    const bodyLines = [
      `${SEVERITY_EMOJI[f.severity]} **${f.severity.toUpperCase()} · ${f.ruleId} (${f.ruleName})**`,
      '',
      f.message,
      '',
      `💡 **Fix:** ${fix}`,
      `<!-- cybershield:fingerprint=${f.fingerprint} -->`,
    ];
    return {
      fingerprint: f.fingerprint,
      comment: {
        path: f.file,
        line: f.lineStart,
        side: 'RIGHT',
        body: bodyLines.join('\n'),
      },
    };
  });
}

/** Markdown body published to the pull request. */
export function buildCommentBody(scan: Scan, findings: CommentFinding[]): string {
  const total = SEVERITIES.reduce((acc, s) => acc + scan.counts[s], 0);
  const parts = SEVERITIES.filter((s) => scan.counts[s] > 0)
    .map((s) => `${scan.counts[s]} ${s}`)
    .join(' · ');

  const lines: string[] = [];
  lines.push('## 🛡️ CyberShield Security Scan');
  lines.push('');
  lines.push(
    `**Risk score:** ${scan.riskScore}/100 (grade **${scan.riskGrade}**) · **${total} finding${total === 1 ? '' : 's'}**${parts ? ` (${parts})` : ''} · analysed ${scan.filesScanned} file${scan.filesScanned === 1 ? '' : 's'} in ${((scan.durationMs ?? 0) / 1000).toFixed(1)}s`,
  );
  lines.push('');

  if (total === 0) {
    lines.push('✅ **No issues found in the changed code.** CyberShield’s rule catalog and AI analysis found nothing to report for this pull request.');
  } else {
    lines.push('| Severity | Count |');
    lines.push('| --- | ---: |');
    for (const s of SEVERITIES) {
      if (scan.counts[s] > 0) lines.push(`| ${SEVERITY_EMOJI[s]} ${s[0].toUpperCase()}${s.slice(1)} | ${scan.counts[s]} |`);
    }
    lines.push('');
    lines.push('### Findings');
    lines.push('');
    for (const f of findings.slice(0, 12)) {
      lines.push(`${SEVERITY_EMOJI[f.severity]} **${f.ruleId} · ${f.ruleName}** \`${f.file}:${f.lineStart}\` · score ${f.score}/100`);
      lines.push(`   - ${f.message.split('. ').slice(0, 2).join('. ')}.`);
      if (f.ai?.fixSuggestion) {
        const firstLine = f.ai.fixSuggestion.split('\n').slice(0, 2).join(' ');
        lines.push(`   - 💡 _Fix:_ ${firstLine.replace(/`/g, "'")}`);
      }
      lines.push('');
    }
    if (findings.length > 12) lines.push(`_…and ${findings.length - 12} more findings — open the CyberShield Security Center for the full report._`, '');
  }

  lines.push('---');
  lines.push(
    `<sub>CyberShield · Secure Every Commit. Protect Every Deployment. · analysis: ${scan.analysisSource === 'llm' ? `AI model ${scan.aiMode}` : 'CyberShield AI semantic engine'} · <a href="#">Security Center</a></sub>`,
  );
  return lines.join('\n');
}

async function buildDemoFiles(repoFullName: string, prNumber: number): Promise<FileScanInput[]> {
  return loadDemoFiles(repoFullName, prNumber);
}

async function buildGitHubFiles(
  client: GitHubClient,
  fullName: string,
  prNumber: number,
  headSha: string,
  maxFiles: number,
): Promise<FileScanInput[]> {
  const { owner, repo } = splitRepo(fullName);
  const ghFiles = await client.getPullFiles(owner, repo, prNumber);
  const out: FileScanInput[] = [];
  for (const f of ghFiles.slice(0, maxFiles)) {
    if (f.status === 'removed') continue;
    if (!f.patch) continue; // binary file
    const wrapped = `diff --git a/${f.filename} b/${f.filename}\n--- a/${f.filename}\n+++ b/${f.filename}\n${f.patch}`;
    const parsed = parseUnifiedDiff(wrapped);
    const diffFile = parsed.files[0];
    if (!diffFile) continue;
    let content = await client.getFileContent(owner, repo, f.filename, headSha);
    if (content === null) content = contentFromPatch(parsed, f.filename);
    out.push({
      path: f.filename,
      content,
      changedLines: diffFile.changedLines,
      added: f.status === 'added',
    });
  }
  return out;
}

/** Run a full security scan for a stored pull request. */
export async function runScan(pullRequestId: string, opts: RunScanOptions): Promise<ScanOutcome> {
  const pr = db.getPullRequest(pullRequestId);
  if (!pr) throw new Error(`Pull request not found: ${pullRequestId}`);
  const repo = db.getRepositoryById(pr.repoId);
  if (!repo) throw new Error(`Repository not found for pull request ${pullRequestId}`);
  const settings = db.getSettings();
  const stamp = opts.backdate ?? new Date().toISOString();
  const backdated = Boolean(opts.backdate);

  /**
   * Completion timestamps are synthetic for backdated demo scans (so a scan
   * from nine days ago shows a realistic sub-second duration instead of a
   * nine-day one). Live scans use the real wall clock.
   */
  const finish = (): { completedAt: string; durationMs: number } => {
    if (backdated) {
      const durationMs = 140 + ((pr.number * 53) % 820);
      return { completedAt: new Date(Date.parse(stamp) + durationMs).toISOString(), durationMs };
    }
    const completedAt = new Date().toISOString();
    return { completedAt, durationMs: Math.max(1, Date.parse(completedAt) - Date.parse(stamp)) };
  };

  const scan = db.insertScan({
    pullRequestId: pr.id,
    status: 'running',
    trigger: opts.trigger,
    aiMode: settings.aiMode,
    headSha: pr.headSha,
    baseSha: pr.baseSha,
    startedAt: stamp,
  });

  try {
    // 1. Gather the changed code.
    let files: FileScanInput[];
    if (repo.source === 'demo') {
      files = await buildDemoFiles(repo.fullName, pr.number);
    } else {
      const client = new GitHubClient(settings.githubToken);
      files = await buildGitHubFiles(client, repo.fullName, pr.number, pr.headSha, settings.maxFilesPerScan);
    }
    if (files.length === 0) {
      throw new Error(
        repo.source === 'demo'
          ? 'No demo fixture available for this pull request.'
          : 'No scannable files in this pull request (binary files or missing token/permissions).',
      );
    }

    // 2. Static analysis.
    const scanResult = scanFiles(files, { minSeverity: settings.minSeverity });

    // 3. AI analysis (built-in engine or configured LLM).
    const targets: AnalysisTarget[] = scanResult.findings.map((f) => ({
      fingerprint: f.fingerprint,
      file: f.file,
      lineStart: f.lineStart,
      severity: f.rule.severity,
      taint: f.taint,
      score: f.score,
      matchedText: f.matchedText,
      snippetText: f.snippet.map((l) => `${l.num ?? ''} ${l.text}`).join('\n'),
      rule: f.rule,
    }));
    const analysis = await analyzeFindings(
      { repo: repo.fullName, pr: pr.number, title: pr.title },
      targets,
      settings,
    );
    logger.info('AI analysis cache stats', {
      cacheHits: analysis.cacheHits ?? 0,
      cacheMisses: analysis.cacheMisses ?? 0,
    });

    const findingsPayload = scanResult.findings.map((f) => ({
      ruleId: f.rule.id,
      ruleName: f.rule.name,
      category: f.rule.category,
      severity: f.rule.severity,
      score: f.score,
      confidence: f.rule.confidence,
      taint: f.taint,
      cwe: f.rule.cwe,
      owasp: f.rule.owasp,
      title: f.rule.name,
      message: f.message,
      impact: f.rule.impact,
      remediation: f.rule.remediation,
      file: f.file,
      lineStart: f.lineStart,
      lineEnd: f.lineEnd,
      snippet: f.snippet,
      status: 'open' as const,
      fingerprint: f.fingerprint,
      firstSeenAt: stamp,
      lastSeenAt: stamp,
      occurrences: 1,
      ai: analysis.analyses.get(f.fingerprint) ?? null,
    }));

    const counts = tally(findingsPayload);
    const riskScore = computeRiskScore(counts);

    // 4. Persist + vulnerability tracking.
    const upsert = db.upsertFindings({
      scanId: scan.id,
      pullRequestId: pr.id,
      repoId: repo.id,
      findings: findingsPayload,
      seenAt: stamp,
    });
    const seen = new Set(findingsPayload.map((f) => f.fingerprint));
    const closed = db.markMissingFindingsResolved(scan.id, pr.id, seen);

    // 5. Publish summary.
    const { completedAt, durationMs } = finish();
    const scanForComment: Scan = {
      ...scan,
      status: 'completed',
      counts,
      riskScore,
      riskGrade: gradeFor(riskScore),
      durationMs,
      analysisSource: analysis.source,
      aiMode: settings.aiMode,
    };
    const commentBody = buildCommentBody(scanForComment, findingsPayload);

    let commentPosted = false;
    let commentSimulated = false;
    let commentUrl: string | null = null;
    if (settings.postComments) {
      if (repo.source === 'demo') {
        commentPosted = true;
        commentSimulated = true;
      } else if (settings.githubToken) {
        const client = new GitHubClient(settings.githubToken);
        const { owner, repo: name } = splitRepo(repo.fullName);

        let inlinePosted = false;
        if (settings.postInlineComments && findingsPayload.length > 0) {
          const postedSet = db.getPostedInlineFingerprints(pr.id, pr.headSha);
          try {
            const existingComments = await client.listPullReviewComments(owner, name, pr.number);
            for (const c of existingComments) {
              if (c.commit_id && pr.headSha && c.commit_id !== pr.headSha) continue;
              const match = FINGERPRINT_MARKER_RE.exec(c.body ?? '');
              if (match?.[1]) postedSet.add(match[1]);
            }
          } catch {
            /* best-effort check; local DB tracking still guards against duplicates */
          }

          const inlineEntries = buildInlineReviewComments(files, findingsPayload, postedSet);
          if (inlineEntries.length > 0) {
            try {
              const review = await client.createPullReview(owner, name, pr.number, {
                commitId: pr.headSha || undefined,
                body: commentBody,
                event: 'COMMENT',
                comments: inlineEntries.map((e) => e.comment),
              });
              db.recordPostedInlineFingerprints(
                pr.id,
                pr.headSha,
                inlineEntries.map((e) => e.fingerprint),
              );
              commentUrl = review.html_url;
              commentPosted = true;
              inlinePosted = true;
            } catch (err) {
              logger.warn('failed to publish inline PR review; falling back to summary comment', {
                repo: repo.fullName,
                pr: pr.number,
                error: err instanceof Error ? err.message : String(err),
              });
            }
          } else if (postedSet.size > 0) {
            inlinePosted = true;
            commentPosted = true;
          }
        }

        if (!inlinePosted) {
          try {
            commentUrl = await client.postPullComment(owner, name, pr.number, commentBody);
            commentPosted = true;
          } catch (err) {
            logger.warn('failed to publish PR comment', {
              repo: repo.fullName,
              pr: pr.number,
              error: err instanceof Error ? err.message : String(err),
            });
          }
        }
      }
    }

    // 6. Finalise.
    const totalAdditions = files.reduce((acc, f) => acc + f.changedLines.length, 0);
    db.run(
      'UPDATE pull_requests SET additions = ?, changed_files = ?, updated_at = ? WHERE id = ?',
      Math.max(pr.additions, totalAdditions),
      Math.max(pr.changedFiles, files.length),
      completedAt,
      pr.id,
    );
    db.run('UPDATE repositories SET last_scan_at = ? WHERE id = ?', stamp, repo.id);
    db.completeScan(scan.id, {
      status: 'completed',
      filesScanned: scanResult.filesScanned,
      linesScanned: scanResult.linesScanned,
      additions: totalAdditions,
      deletions: 0,
      riskScore,
      counts,
      analysisSource: analysis.source,
      commentPosted,
      commentSimulated,
      commentUrl,
      commentBody,
      error: analysis.error ? `AI provider fallback: ${analysis.error}` : null,
      completedAt,
      durationMs,
    });

    const finalScan = db.getScan(scan.id)!;
    const storedFindings = db.findingsForScan(scan.id).filter((f) => f.status !== 'false_positive');

    // 7. Activity feed.
    db.addActivity('scan.completed', {
      repoFullName: repo.fullName,
      prNumber: pr.number,
      title: `Scan completed · ${repo.fullName} #${pr.number}`,
      message: `${scanResult.findings.length} finding${scanResult.findings.length === 1 ? '' : 's'} · risk ${riskScore}/100 (${finalScan.riskGrade})`,
      severity: highestSeverity(counts),
      meta: { riskScore, counts, scanId: scan.id },
      createdAt: completedAt,
    });
    if (upsert.opened > 0 || upsert.reopened > 0) {
      db.addActivity(upsert.reopened > 0 ? 'finding.reopened' : 'finding.opened', {
        repoFullName: repo.fullName,
        prNumber: pr.number,
        title: `${upsert.opened} new finding${upsert.opened === 1 ? '' : 's'}${upsert.reopened ? `, ${upsert.reopened} reopened` : ''}`,
        message: topFindingSummary(findingsPayload),
        severity: highestSeverity(counts),
        createdAt: completedAt,
      });
    }
    if (closed > 0) {
      db.addActivity('finding.resolved', {
        repoFullName: repo.fullName,
        prNumber: pr.number,
        title: `${closed} finding${closed === 1 ? '' : 's'} resolved`,
        message: 'Issues no longer present in the latest revision were auto-resolved.',
        severity: null,
        createdAt: completedAt,
      });
    }
    if (commentPosted) {
      db.addActivity('comment.posted', {
        repoFullName: repo.fullName,
        prNumber: pr.number,
        title: commentSimulated ? 'Security summary published (demo)' : 'Security summary posted to GitHub',
        message: commentSimulated
          ? 'CyberShield published the scan summary as a pull request comment.'
          : `Comment posted: ${commentUrl}`,
        severity: null,
        meta: commentUrl ? { url: commentUrl } : null,
        createdAt: completedAt,
      });
    }

    return {
      scan: finalScan,
      findings: storedFindings,
      opened: upsert.opened,
      reopened: upsert.reopened,
      closed,
      commentPosted,
      error: analysis.error ? `AI provider fell back to the built-in engine: ${analysis.error}` : undefined,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const { completedAt, durationMs } = finish();
    logger.error('scan failed', { scanId: scan.id, error: message });
    db.completeScan(scan.id, {
      status: 'failed',
      filesScanned: 0,
      linesScanned: 0,
      additions: 0,
      deletions: 0,
      riskScore: 0,
      counts: emptyCounts(),
      analysisSource: 'cybershield-ai',
      error: message,
      completedAt,
      durationMs,
    });
    db.addActivity('scan.failed', {
      repoFullName: repo.fullName,
      prNumber: pr.number,
      title: `Scan failed · ${repo.fullName} #${pr.number}`,
      message,
      severity: 'info',
      createdAt: completedAt,
    });
    return {
      scan: db.getScan(scan.id)!,
      findings: [],
      opened: 0,
      reopened: 0,
      closed: 0,
      commentPosted: false,
      error: message,
    };
  }
}

function highestSeverity(counts: ScanCounts): Severity | null {
  for (const s of SEVERITIES) if (counts[s] > 0) return s;
  return null;
}

function topFindingSummary(findings: Array<{ ruleId: string; ruleName: string; severity: Severity }>): string {
  const top = [...findings].sort((a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity)).slice(0, 3);
  return top.map((f) => `${f.ruleId} ${f.ruleName}`).join(' · ') || 'Security findings recorded';
}
