/** Single repository posture and pull request history. */
import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowUpRight,
  GitBranch,
  GitPullRequest,
  Globe2,
  Lock,
  RefreshCw,
  ScanLine,
  Trash2,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useToast } from '../lib/hooks';
import { GRADE_META, TRIGGER_LABEL, formatDuration, riskLabel, timeAgo } from '../lib/format';
import { RiskGauge } from '../components/RiskGauge';
import { BarList, SeverityDonut } from '../components/charts';
import { PullsTable } from '../components/PullsTable';
import {
  ErrorPanel,
  GradeBadge,
  InlineLink,
  LoadingPage,
  Modal,
  PageHeader,
  SectionCard,
  SeverityCounts,
  Spinner,
  StatCard,
} from '../components/ui';

export function RepositoryPage() {
  const { owner, repo } = useParams<{ owner: string; repo: string }>();
  const navigate = useNavigate();
  const fullName = `${owner ?? ''}/${repo ?? ''}`;
  const detail = useApi(() => api.repo(fullName), [fullName]);
  const { toast } = useToast();
  const [syncing, setSyncing] = useState(false);
  const [removeOpen, setRemoveOpen] = useState(false);
  const [removing, setRemoving] = useState(false);

  const handleSync = async () => {
    setSyncing(true);
    try {
      const res = await api.syncRepo(fullName);
      toast(`Synced ${res.imported} open PRs (${res.created} new, ${res.updated} updated)`, 'success');
      detail.refetch();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSyncing(false);
    }
  };

  const handleRemove = async () => {
    if (removing) return;
    setRemoving(true);
    try {
      const res = await api.disconnectRepo(fullName);
      setRemoveOpen(false);
      toast(`Removed ${res.repository}`, 'success');
      navigate('/repos');
    } catch (err) {
      const message =
        err instanceof Error && err.message.trim() ? err.message : 'Failed to remove repository.';
      toast(message, 'error');
      setRemoving(false);
    }
  };

  if (detail.loading && !detail.data) return <LoadingPage />;
  if (detail.error || !detail.data) {
    return (
      <div>
        <PageHeader eyebrow="Repository" title={fullName} backTo="/repos" backLabel="Repositories" />
        <ErrorPanel message={detail.error ?? 'Repository not found.'} onRetry={detail.refetch} />
      </div>
    );
  }

  const { repository, pulls, topRules, recentScans } = detail.data;
  const openFindings = repository.counts.critical + repository.counts.high + repository.counts.medium + repository.counts.low + repository.counts.info;

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Repository"
        backTo="/repos"
        backLabel="All repositories"
        title={<span className="font-mono text-[22px] sm:text-[26px]">{repository.fullName}</span>}
        description={
          <div>
            <p>{repository.description ?? 'No description provided.'}</p>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                {repository.source === 'demo' ? 'Demo repository' : 'GitHub connected'}
              </span>
              {repository.language && (
                <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                  {repository.language}
                </span>
              )}
              <span className="chip border-white/10 bg-white/[0.03] font-mono text-slate-400">
                <GitBranch className="h-3 w-3" /> {repository.defaultBranch}
              </span>
              <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                {repository.isPrivate ? <Lock className="h-3 w-3" /> : <Globe2 className="h-3 w-3" />}
                {repository.isPrivate ? 'Private' : 'Public'}
              </span>
            </div>
          </div>
        }
        actions={
          <>
            {repository.source === 'github' && (
              <button className="btn btn-sm" onClick={handleSync} disabled={syncing}>
                <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
                {syncing ? 'Syncing...' : 'Sync PRs'}
              </button>
            )}
            {repository.url && (
              <a
                href={repository.url}
                target="_blank"
                rel="noreferrer noopener"
                className="btn btn-sm"
              >
                GitHub <ArrowUpRight className="h-3.5 w-3.5" />
              </a>
            )}
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={() => setRemoveOpen(true)}
            >
              <Trash2 className="h-3.5 w-3.5" /> Remove repository
            </button>
            <Link to={`/pulls?repo=${encodeURIComponent(repository.fullName)}`} className="btn btn-primary btn-sm">
              <GitPullRequest className="h-3.5 w-3.5" /> Pull requests
            </Link>
          </>
        }
      />

      <div className="grid gap-4 xl:grid-cols-12">
        <section className="panel flex flex-col items-center gap-5 p-5 sm:flex-row xl:col-span-4">
          <RiskGauge score={repository.riskScore} size={132} />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-500">
                Repository risk
              </p>
              <GradeBadge grade={repository.riskGrade} />
            </div>
            <p className={`mt-1 text-base font-semibold ${GRADE_META[repository.riskGrade].text}`}>
              {riskLabel(repository.riskScore)} exposure
            </p>
            <div className="mt-2">
              <SeverityCounts counts={repository.counts} />
            </div>
            <p className="mt-3 text-[10px] text-slate-500">
              Last scan {repository.lastScanAt ? timeAgo(repository.lastScanAt) : 'not yet run'}
            </p>
          </div>
        </section>

        <div className="grid gap-3 sm:grid-cols-2 xl:col-span-8">
          <StatCard
            label="Open findings"
            value={openFindings}
            sub={`${repository.counts.critical} critical · ${repository.counts.high} high severity`}
            icon={<ScanLine className="h-4 w-4" />}
            tone="rose"
            href={`/findings?repo=${encodeURIComponent(repository.fullName)}`}
          />
          <StatCard
            label="Open pull requests"
            value={repository.openPrs}
            sub={`${pulls.length} pull request${pulls.length === 1 ? '' : 's'} analyzed in total`}
            icon={<GitPullRequest className="h-4 w-4" />}
            tone="cyan"
            href={`/pulls?repo=${encodeURIComponent(repository.fullName)}`}
          />
          <StatCard
            label="Completed scans"
            value={repository.scans}
            sub={`Default branch ${repository.defaultBranch}`}
            icon={<ScanLine className="h-4 w-4" />}
            tone="emerald"
          />
          <StatCard
            label="Repository grade"
            value={<span className={GRADE_META[repository.riskGrade].text}>{repository.riskGrade}</span>}
            sub={`Risk score ${repository.riskScore}/100 · weighted by open findings`}
            icon={<GitBranch className="h-4 w-4" />}
            tone="amber"
          />
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <SectionCard title="Top rules in this repository" subtitle="Open findings by rule">
          <BarList
            items={topRules.map((rule) => ({
              key: rule.ruleId,
              label: rule.ruleName,
              sub: rule.ruleId,
              value: rule.count,
              severity: rule.severity,
              href: `/findings?repo=${encodeURIComponent(repository.fullName)}&rule=${encodeURIComponent(rule.ruleId)}`,
            }))}
            emptyLabel="No open findings in this repository."
          />
        </SectionCard>

        <SectionCard title="Open findings by severity" subtitle="Open or acknowledged">
          <SeverityDonut counts={repository.counts} />
        </SectionCard>

        <SectionCard title="Recent scans" subtitle="Latest pull request analyses">
          <div className="space-y-0.5">
            {recentScans.slice(0, 6).map((scan) => (
              <Link
                key={scan.id}
                to={`/pulls/${scan.pullRequestId}`}
                className="flex items-center gap-2.5 rounded-lg px-2 py-2 transition hover:bg-white/[0.035]"
              >
                <span
                  className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                    scan.status === 'completed'
                      ? 'bg-emerald-400'
                      : scan.status === 'failed'
                        ? 'bg-rose-400'
                        : 'bg-cyan-400'
                  }`}
                />
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[11.5px] text-slate-200">
                    #{scan.prNumber} {scan.prTitle}
                  </p>
                  <p className="truncate text-[9px] text-slate-500">
                    {TRIGGER_LABEL[scan.trigger] ?? scan.trigger} · {timeAgo(scan.startedAt)} ·{' '}
                    {formatDuration(scan.durationMs)}
                  </p>
                </div>
                <GradeBadge grade={scan.riskGrade} />
              </Link>
            ))}
            {recentScans.length === 0 && (
              <p className="py-6 text-center text-xs text-slate-500">No scans recorded yet.</p>
            )}
          </div>
        </SectionCard>
      </div>

      <SectionCard
        title="Pull requests"
        subtitle={`${pulls.length} scanned pull requests`}
        action={<InlineLink to={`/pulls?repo=${encodeURIComponent(repository.fullName)}`}>Open explorer</InlineLink>}
        bodyClassName=""
      >
        <PullsTable pulls={pulls} showRepo={false} />
      </SectionCard>

      <Modal
        open={removeOpen}
        onClose={() => {
          if (!removing) setRemoveOpen(false);
        }}
        title="Remove repository"
        subtitle={repository.fullName}
        size="sm"
        footer={
          <>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setRemoveOpen(false)}
              disabled={removing}
            >
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger btn-sm"
              onClick={() => void handleRemove()}
              disabled={removing}
            >
              {removing ? <Spinner className="h-3.5 w-3.5" /> : <Trash2 className="h-3.5 w-3.5" />}
              {removing ? 'Removing...' : 'Remove repository'}
            </button>
          </>
        }
      >
        <div className="space-y-3 p-5 text-[13px] leading-relaxed text-slate-300">
          <p>
            Removing <span className="font-mono text-white">{repository.fullName}</span> will
            permanently delete this repository, its pull requests, scans, and findings from
            CyberShield.
          </p>
          <p className="text-slate-400">Your repository on GitHub will not be changed.</p>
          <p className="text-xs text-slate-500">
            Demo repositories can be restored with{' '}
            <code className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[11px] text-slate-300">
              npm run seed -- --force
            </code>
            .
          </p>
        </div>
      </Modal>
    </div>
  );
}
