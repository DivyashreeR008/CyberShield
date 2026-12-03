/** Pull request security analysis — findings, code context, scan history, summary publishing. */
import { useMemo, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  ArrowUpRight,
  ChevronRight,
  FileCode2,
  GitPullRequest,
  History,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useToast } from '../lib/hooks';
import {
  CATEGORY_LABEL,
  SEVERITY_META,
  SEVERITY_ORDER,
  TRIGGER_LABEL,
  formatDateTime,
  formatDuration,
  initials,
  shortSha,
  timeAgo,
} from '../lib/format';
import type { Finding, Scan, ScanCounts, Severity } from '../lib/types';
import { RiskGauge } from '../components/RiskGauge';
import { SeverityDonut } from '../components/charts';
import { CodeSnippet } from '../components/CodeSnippet';
import { FindingDetail } from '../components/FindingDetail';
import {
  CopyButton,
  EmptyState,
  ErrorPanel,
  GradeBadge,
  LoadingPage,
  Modal,
  PageHeader,
  PrStateBadge,
  ScorePill,
  SectionCard,
  SeverityBadge,
  SeverityCounts,
  Spinner,
  StatusBadge,
  TaintBadge,
} from '../components/ui';

type Tab = 'findings' | 'changes' | 'scans';

const EMPTY_COUNTS = (): ScanCounts => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

function FindingCard({ finding, onClick }: { finding: Finding; onClick: () => void }) {
  const meta = SEVERITY_META[finding.severity];
  return (
    <button
      onClick={onClick}
      className="group w-full rounded-lg border border-white/[0.06] bg-white/[0.015] p-3.5 text-left transition hover:border-cyan-400/20 hover:bg-white/[0.03]"
    >
      <div className="flex items-start gap-3">
        <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${meta.dot}`} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-[13px] font-medium text-slate-100">{finding.ruleName}</p>
            <span className="font-mono text-[9px] text-slate-600">{finding.ruleId}</span>
            <StatusBadge status={finding.status} />
          </div>
          <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-slate-500">{finding.message}</p>
          <div className="mt-2 flex flex-wrap items-center gap-2 font-mono text-[10px] text-slate-500">
            <span className="break-all">
              {finding.file}:{finding.lineStart}
            </span>
            <span className="text-slate-700">·</span>
            <span>{CATEGORY_LABEL[finding.category]}</span>
            <TaintBadge taint={finding.taint} />
          </div>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1.5">
          <SeverityBadge severity={finding.severity} />
          <ScorePill score={finding.score} />
          <ChevronRight className="h-4 w-4 text-slate-600 transition group-hover:translate-x-0.5 group-hover:text-cyan-300" />
        </div>
      </div>
    </button>
  );
}

function DetailRow({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3">
      <dt className="shrink-0 text-slate-500">{label}</dt>
      <dd className="min-w-0 break-all text-right text-slate-300">{value}</dd>
    </div>
  );
}

export function PullDetailPage() {
  const { id } = useParams<{ id: string }>();
  const detail = useApi(() => api.pull(id ?? ''), [id]);
  const [tab, setTab] = useState<Tab>('findings');
  const [severity, setSeverity] = useState<Severity | 'all'>('all');
  const [selected, setSelected] = useState<Finding | null>(null);
  const [busy, setBusy] = useState<'scan' | 'comment' | null>(null);
  const [commentOpen, setCommentOpen] = useState(false);
  const [commentText, setCommentText] = useState<string | null>(null);
  const { toast } = useToast();

  const findings = detail.data?.findings ?? [];

  const severityCounts = useMemo(() => {
    const counts = EMPTY_COUNTS();
    for (const finding of findings) counts[finding.severity] += 1;
    return counts;
  }, [findings]);

  const visibleFindings = useMemo(
    () => (severity === 'all' ? findings : findings.filter((f) => f.severity === severity)),
    [findings, severity],
  );

  const byFile = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const finding of findings) {
      const list = map.get(finding.file) ?? [];
      list.push(finding);
      map.set(finding.file, list);
    }
    return Array.from(map.entries()).sort((a, b) => a[0].localeCompare(b[0]));
  }, [findings]);

  const categories = useMemo(() => {
    const map = new Map<string, number>();
    for (const finding of findings) {
      if (finding.status !== 'open' && finding.status !== 'acknowledged') continue;
      map.set(finding.category, (map.get(finding.category) ?? 0) + 1);
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
  }, [findings]);

  if (!id) {
    return <ErrorPanel message="Missing pull request identifier." />;
  }
  if (detail.loading && !detail.data) return <LoadingPage />;
  if (detail.error || !detail.data) {
    return (
      <div>
        <PageHeader eyebrow="Pull request" title="Pull request analysis" backTo="/pulls" backLabel="All pull requests" />
        <ErrorPanel message={detail.error ?? 'Pull request not found.'} onRetry={detail.refetch} />
      </div>
    );
  }

  const { pullRequest: pr, scan, scans, commentPreview } = detail.data;

  const rescan = async () => {
    setBusy('scan');
    try {
      const result = await api.rescan(id);
      toast(
        `Scan complete — ${result.findings.length} findings · ${result.opened} new, ${result.reopened} reopened, ${result.closed} resolved`,
      );
      detail.refetch();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setBusy(null);
    }
  };

  const openComment = (body?: string | null) => {
    setCommentText(body ?? commentPreview ?? scan?.commentBody ?? null);
    setCommentOpen(true);
  };

  const publish = async () => {
    setBusy('comment');
    try {
      const result = await api.publishComment(id);
      toast(
        result.simulated
          ? 'Demo mode: security summary recorded (not posted to GitHub)'
          : 'Security summary published to the pull request',
      );
      setCommentOpen(false);
      detail.refetch();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setBusy(null);
    }
  };

  const openCount = pr.findingCounts.critical + pr.findingCounts.high + pr.findingCounts.medium + pr.findingCounts.low + pr.findingCounts.info;
  const scanError = scan?.status === 'failed' ? scan.error : null;
  const aiWarning = scan?.status === 'completed' && scan.error ? scan.error : null;

  const tabs: Array<{ id: Tab; label: ReactNode; count: number; icon: ReactNode }> = [
    { id: 'findings', label: 'Findings', count: findings.length, icon: <ShieldCheck className="h-3.5 w-3.5" /> },
    {
      id: 'changes',
      label: (
        <>
          <span className="sm:hidden">Changes</span>
          <span className="hidden sm:inline">Code changes</span>
        </>
      ),
      count: byFile.length,
      icon: <FileCode2 className="h-3.5 w-3.5" />,
    },
    {
      id: 'scans',
      label: (
        <>
          <span className="sm:hidden">History</span>
          <span className="hidden sm:inline">Scan history</span>
        </>
      ),
      count: scans.length,
      icon: <History className="h-3.5 w-3.5" />,
    },
  ];

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Pull request analysis"
        backTo="/pulls"
        backLabel="All pull requests"
        title={pr.title}
        description={
          <div className="flex flex-wrap items-center gap-2">
            <Link
              to={`/repos/${pr.repoFullName}`}
              className="font-mono text-xs text-cyan-300 transition hover:text-cyan-200"
            >
              {pr.repoFullName}
            </Link>
            <span className="font-mono text-xs text-slate-500">#{pr.number}</span>
            <PrStateBadge state={pr.state} />
            <span className="inline-flex items-center gap-1.5 text-xs text-slate-500">
              <span className="flex h-5 w-5 items-center justify-center rounded-full border border-white/10 bg-white/[0.04] text-[7px] font-semibold text-slate-400">
                {initials(pr.author)}
              </span>
              {pr.author}
            </span>
            <span className="chip border-white/10 bg-white/[0.03] font-mono text-slate-400">
              {pr.headRef} → {pr.baseRef}
            </span>
            <span className="font-mono text-[10px] text-slate-600">{shortSha(pr.headSha)}</span>
          </div>
        }
        actions={
          <>
            {pr.url && (
              <a href={pr.url} target="_blank" rel="noreferrer noopener" className="btn btn-sm">
                GitHub <ArrowUpRight className="h-3.5 w-3.5" />
              </a>
            )}
            <button className="btn btn-sm" onClick={() => void rescan()} disabled={busy !== null}>
              {busy === 'scan' ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
              {scan ? 'Rescan' : 'Run scan'}
            </button>
            <button
              className="btn btn-primary btn-sm"
              onClick={() => openComment()}
              disabled={!scan || scan.status !== 'completed' || busy !== null}
            >
              <MessageSquare className="h-3.5 w-3.5" />
              {scan?.commentPosted ? 'Publish again' : 'Publish comment'}
            </button>
          </>
        }
      />

      {!scan && (
        <div className="panel flex flex-col gap-3 border-cyan-400/20 bg-cyan-400/[0.03] p-4 sm:flex-row sm:items-center">
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-400/10">
            <Sparkles className="h-4 w-4 text-cyan-300" />
          </span>
          <div className="min-w-0">
            <p className="text-xs font-medium text-cyan-100">This pull request has not been scanned yet</p>
            <p className="mt-0.5 text-[11px] text-slate-400">
              Run CyberShield to analyze the diff for secrets, injection flaws, and insecure patterns.
            </p>
          </div>
          <button
            className="btn btn-primary btn-sm sm:ml-auto"
            onClick={() => void rescan()}
            disabled={busy !== null}
          >
            {busy === 'scan' ? <Spinner className="h-3.5 w-3.5" /> : <Sparkles className="h-3.5 w-3.5" />}
            Run first scan
          </button>
        </div>
      )}

      {scanError && (
        <div className="panel border-rose-400/25 bg-rose-400/[0.04] p-4">
          <p className="text-xs font-medium text-rose-200">Latest scan failed</p>
          <p className="mt-1 break-all text-[11px] text-rose-300/80">{scanError}</p>
        </div>
      )}
      {aiWarning && (
        <div className="rounded-lg border border-amber-400/20 bg-amber-400/[0.04] px-4 py-2.5 text-[11px] text-amber-200/90">
          {aiWarning}
        </div>
      )}

      <div className="panel grid gap-4 p-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="flex items-center gap-3">
          <RiskGauge score={pr.riskScore} size={96} label="PR risk" />
          <div>
            <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Risk grade</p>
            <p className="mt-1 flex items-center gap-1.5 text-sm text-slate-200">
              <GradeBadge grade={pr.riskGrade} />
              <span className="font-mono text-[11px] text-slate-500">{pr.riskScore}/100</span>
            </p>
            <p className="mt-1 text-[10px] text-slate-500">{openCount} open findings</p>
          </div>
        </div>
        <div>
          <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Findings</p>
          <div className="mt-2">
            <SeverityCounts counts={pr.findingCounts} />
          </div>
        </div>
        <div>
          <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Change size</p>
          <p className="mt-2 font-mono text-sm">
            <span className="text-emerald-300">+{pr.additions}</span>{' '}
            <span className="text-rose-300">−{pr.deletions}</span>
          </p>
          <p className="mt-1 text-[10px] text-slate-500">{pr.changedFiles} changed files</p>
        </div>
        <div>
          <p className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">Latest scan</p>
          <p className="mt-2 text-sm text-slate-200">
            {scan ? timeAgo(scan.startedAt) : 'Not scanned'}
          </p>
          <p className="mt-1 text-[10px] text-slate-500">
            {scan
              ? `${formatDuration(scan.durationMs)} · ${scan.filesScanned} files · ${TRIGGER_LABEL[scan.trigger] ?? scan.trigger}`
              : 'Run a scan to populate results'}
          </p>
        </div>
      </div>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="panel overflow-hidden">
          <div className="flex items-center gap-1 overflow-x-auto border-b border-white/[0.06] px-2 pt-2">
            {tabs.map((t) => (
              <button
                key={t.id}
                onClick={() => setTab(t.id)}
                className={`relative flex shrink-0 items-center gap-2 rounded-t-lg px-3 py-2 text-xs font-medium transition sm:px-3.5 ${
                  tab === t.id ? 'text-cyan-100' : 'text-slate-500 hover:text-slate-300'
                }`}
              >
                <span className="hidden sm:inline-flex">{t.icon}</span>
                {t.label}
                <span
                  className={`rounded-full border px-1.5 py-px font-mono text-[9px] ${
                    tab === t.id
                      ? 'border-cyan-400/25 bg-cyan-400/10 text-cyan-200'
                      : 'border-white/10 bg-white/[0.03] text-slate-500'
                  }`}
                >
                  {t.count}
                </span>
                {tab === t.id && <span className="absolute inset-x-2 -bottom-px h-px bg-cyan-300/70" />}
              </button>
            ))}
          </div>

          <div className="p-4">
            {tab === 'findings' && (
              <>
                {findings.length === 0 ? (
                  <div className="flex flex-col items-center gap-3 py-14 text-center">
                    <span className="flex h-14 w-14 items-center justify-center rounded-full border border-emerald-400/25 bg-emerald-400/10">
                      <ShieldCheck className="h-7 w-7 text-emerald-300" />
                    </span>
                    <div>
                      <p className="text-sm font-medium text-emerald-200">No vulnerabilities detected</p>
                      <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-slate-500">
                        CyberShield AI reviewed {scan?.filesScanned ?? 0} changed files across{' '}
                        {scan?.linesScanned ?? 0} lines of code. This pull request is clear to ship.
                      </p>
                    </div>
                  </div>
                ) : (
                  <>
                    <div className="mb-3 flex flex-wrap items-center gap-1.5">
                      <button
                        onClick={() => setSeverity('all')}
                        className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                          severity === 'all'
                            ? 'border-cyan-400/30 bg-cyan-400/10 text-cyan-100'
                            : 'border-white/10 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                        }`}
                      >
                        All {findings.length}
                      </button>
                      {SEVERITY_ORDER.filter((s) => severityCounts[s] > 0).map((s) => (
                        <button
                          key={s}
                          onClick={() => setSeverity(s)}
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                            severity === s
                              ? SEVERITY_META[s].badge
                              : 'border-white/10 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                          }`}
                        >
                          <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_META[s].dot}`} />
                          {SEVERITY_META[s].label} {severityCounts[s]}
                        </button>
                      ))}
                    </div>
                    <div className="space-y-2">
                      {visibleFindings.map((finding) => (
                        <FindingCard key={finding.id} finding={finding} onClick={() => setSelected(finding)} />
                      ))}
                    </div>
                    {visibleFindings.length === 0 && (
                      <EmptyState
                        title="No findings at this severity"
                        message="Choose a different severity filter to see other results."
                      />
                    )}
                  </>
                )}
              </>
            )}

            {tab === 'changes' && (
              <>
                {byFile.length === 0 ? (
                  <EmptyState
                    icon={<FileCode2 className="h-5 w-5" />}
                    title="No vulnerable code changes"
                    message="CyberShield only renders diff context for findings. This pull request has none."
                  />
                ) : (
                  <div className="space-y-6">
                    {byFile.map(([file, items]) => (
                      <div key={file}>
                        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                          <p className="break-all font-mono text-[11px] text-slate-300">{file}</p>
                          <span className="chip border-white/10 bg-white/[0.03] text-slate-500">
                            {items.length} finding{items.length === 1 ? '' : 's'}
                          </span>
                        </div>
                        <div className="space-y-3">
                          {items.map((finding) => (
                            <div key={finding.id}>
                              <div className="mb-1.5 flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                                <SeverityBadge severity={finding.severity} />
                                <span>{finding.ruleName}</span>
                                <span className="font-mono">line {finding.lineStart}</span>
                                <button
                                  onClick={() => setSelected(finding)}
                                  className="ml-auto text-[10px] text-cyan-300/80 transition hover:text-cyan-200"
                                >
                                  Open analysis
                                </button>
                              </div>
                              <CodeSnippet
                                lines={finding.snippet}
                                file={finding.file}
                                severity={finding.severity}
                                highlightStart={finding.lineStart}
                                highlightEnd={finding.lineEnd}
                              />
                            </div>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </>
            )}

            {tab === 'scans' && (
              <div className="space-y-2">
                {scans.map((item) => (
                  <ScanHistoryRow key={item.id} scan={item} onViewComment={openComment} />
                ))}
                {scans.length === 0 && (
                  <EmptyState title="No scans yet" message="Run the first CyberShield scan for this pull request." />
                )}
              </div>
            )}
          </div>
        </div>

        <aside className="space-y-4 xl:sticky xl:top-[84px] xl:self-start">
          <SectionCard title="Risk breakdown" subtitle="Open findings">
            <SeverityDonut counts={pr.findingCounts} />
          </SectionCard>

          <SectionCard title="Scan details" subtitle={scan ? `Scan ${scan.id.slice(-8)}` : 'No scan'}>
            {scan ? (
              <dl className="space-y-2.5 text-[11px]">
                <DetailRow
                  label="Trigger"
                  value={TRIGGER_LABEL[scan.trigger] ?? scan.trigger}
                />
                <DetailRow
                  label="Analysis"
                  value={scan.analysisSource === 'llm' ? 'LLM assisted' : 'CyberShield AI'}
                />
                <DetailRow label="Files scanned" value={scan.filesScanned} />
                <DetailRow label="Lines scanned" value={scan.linesScanned.toLocaleString()} />
                <DetailRow label="Duration" value={formatDuration(scan.durationMs)} />
                <DetailRow label="Started" value={formatDateTime(scan.startedAt)} />
                <DetailRow label="Head" value={<span className="font-mono">{shortSha(scan.headSha)}</span>} />
                <DetailRow label="Base" value={<span className="font-mono">{shortSha(scan.baseSha)}</span>} />
                <DetailRow
                  label="Comment"
                  value={
                    scan.commentPosted ? (
                      <span className="text-violet-300">
                        {scan.commentSimulated ? 'Published (demo)' : 'Published'}
                      </span>
                    ) : (
                      'Not published'
                    )
                  }
                />
              </dl>
            ) : (
              <p className="text-xs text-slate-500">Run a scan to populate scan metadata.</p>
            )}
          </SectionCard>

          <SectionCard title="Findings by category" subtitle="Open findings">
            {categories.length === 0 ? (
              <p className="text-xs text-slate-500">No open findings in this pull request.</p>
            ) : (
              <div className="space-y-2">
                {categories.map(([category, count]) => {
                  const max = categories[0][1];
                  return (
                    <Link
                      key={category}
                      to={`/findings?repo=${encodeURIComponent(pr.repoFullName)}&category=${category}`}
                      className="block rounded-md px-1 py-1 transition hover:bg-white/[0.03]"
                    >
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="truncate text-slate-400">
                          {CATEGORY_LABEL[category as keyof typeof CATEGORY_LABEL] ?? category}
                        </span>
                        <span className="font-mono text-slate-300">{count}</span>
                      </div>
                      <div className="mt-1 h-1 overflow-hidden rounded-full bg-white/[0.05]">
                        <div
                          className="h-full rounded-full bg-cyan-400/70"
                          style={{ width: `${(count / max) * 100}%` }}
                        />
                      </div>
                    </Link>
                  );
                })}
              </div>
            )}
          </SectionCard>

          <SectionCard title="Security summary" subtitle="Pull request comment">
            <p className="text-[11px] leading-relaxed text-slate-500">
              CyberShield publishes a Markdown summary with the risk grade, severity breakdown, and
              remediation guidance for every finding.
            </p>
            <button
              className="btn btn-sm mt-3 w-full"
              onClick={() => openComment()}
              disabled={!scan || scan.status !== 'completed'}
            >
              <MessageSquare className="h-3.5 w-3.5" /> Preview summary
            </button>
            {scan?.commentPosted && (
              <p className="mt-2 text-center text-[10px] text-violet-300/80">
                Published {timeAgo(scan.completedAt)}
                {scan.commentUrl && (
                  <a
                    href={scan.commentUrl}
                    target="_blank"
                    rel="noreferrer noopener"
                    className="ml-1 inline-flex items-center gap-0.5 text-cyan-300 hover:text-cyan-200"
                  >
                    view <ArrowUpRight className="h-2.5 w-2.5" />
                  </a>
                )}
              </p>
            )}
          </SectionCard>
        </aside>
      </div>

      <Modal
        open={commentOpen}
        onClose={() => setCommentOpen(false)}
        title="Pull request security summary"
        subtitle={`${pr.repoFullName} #${pr.number} · ${pr.title}`}
        size="lg"
        footer={
          <>
            <button className="btn btn-sm" onClick={() => setCommentOpen(false)}>
              Cancel
            </button>
            <button
              className="btn btn-primary btn-sm"
              onClick={() => void publish()}
              disabled={!scan || scan.status !== 'completed' || busy !== null}
            >
              {busy === 'comment' ? <Spinner className="h-3.5 w-3.5" /> : <Send className="h-3.5 w-3.5" />}
              {scan?.commentPosted ? 'Publish again' : 'Publish comment'}
            </button>
          </>
        }
      >
        <div className="space-y-3 p-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-[11px] text-slate-500">
              This is exactly the Markdown CyberShield posts to the pull request.
            </p>
            {commentText && <CopyButton value={commentText} label="Copy Markdown" />}
          </div>
          {commentText ? (
            <pre className="max-h-[52vh] overflow-auto whitespace-pre-wrap rounded-lg border border-white/[0.07] bg-[#060d17] px-4 py-3.5 font-mono text-[11px] leading-relaxed text-slate-300">
              {commentText}
            </pre>
          ) : (
            <EmptyState
              icon={<MessageSquare className="h-5 w-5" />}
              title="No summary available"
              message="Run a scan first to generate the pull request summary."
            />
          )}
          {scan?.commentSimulated && (
            <p className="rounded-lg border border-amber-400/20 bg-amber-400/[0.04] px-3 py-2 text-[10px] leading-relaxed text-amber-200/80">
              Demo repository: publishing records the comment locally and simulates GitHub delivery.
              Connect a real repository with a GitHub token to publish for real.
            </p>
          )}
          {scan?.commentUrl && (
            <a
              href={scan.commentUrl}
              target="_blank"
              rel="noreferrer noopener"
              className="inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:text-cyan-200"
            >
              View published comment <ArrowUpRight className="h-3 w-3" />
            </a>
          )}
        </div>
      </Modal>

      <FindingDetail
        findingId={selected?.id ?? null}
        initial={selected}
        onClose={() => setSelected(null)}
        onChanged={detail.refetch}
      />
    </div>
  );
}

function ScanHistoryRow({ scan, onViewComment }: { scan: Scan; onViewComment: (body?: string | null) => void }) {
  const dot =
    scan.status === 'completed' ? 'bg-emerald-400' : scan.status === 'failed' ? 'bg-rose-400' : 'bg-cyan-400';
  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.015] p-3.5">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />
        <p className="text-xs font-medium capitalize text-slate-200">{scan.status}</p>
        <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
          {TRIGGER_LABEL[scan.trigger] ?? scan.trigger}
        </span>
        <GradeBadge grade={scan.riskGrade} />
        <span className="ml-auto font-mono text-[10px] text-slate-500">{timeAgo(scan.startedAt)}</span>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[10px] text-slate-500">
        <span>{formatDuration(scan.durationMs)}</span>
        <span>{scan.filesScanned} files</span>
        <span>{scan.linesScanned.toLocaleString()} lines</span>
        <SeverityCounts counts={scan.counts} />
        {scan.commentPosted && <span className="text-violet-300/80">summary published</span>}
      </div>
      {scan.error && (
        <p className={`mt-2 text-[10px] ${scan.status === 'failed' ? 'text-rose-300' : 'text-amber-300/80'}`}>
          {scan.error}
        </p>
      )}
      {scan.commentBody && (
        <button
          onClick={() => onViewComment(scan.commentBody)}
          className="mt-2 inline-flex items-center gap-1 text-[10px] text-cyan-300/80 transition hover:text-cyan-200"
        >
          <MessageSquare className="h-3 w-3" /> View summary
        </button>
      )}
    </div>
  );
}
