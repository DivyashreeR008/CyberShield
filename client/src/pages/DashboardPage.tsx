/** CyberShield Security Center — platform overview. */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2,
  Clock3,
  GitPullRequest,
  MessageSquare,
  Radar,
  RefreshCw,
  ScanLine,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Timer,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi } from '../lib/hooks';
import {
  GRADE_META,
  SEVERITY_META,
  SEVERITY_ORDER,
  TRIGGER_LABEL,
  formatDuration,
  initials,
  riskLabel,
  timeAgo,
} from '../lib/format';
import type { ActivityEvent } from '../lib/types';
import { RiskGauge } from '../components/RiskGauge';
import { BarList, SeverityDonut, TrendChart } from '../components/charts';
import {
  ErrorPanel,
  GradeBadge,
  InlineLink,
  LoadingPage,
  PageHeader,
  SectionCard,
  SeverityBadge,
  SeverityCounts,
  Spinner,
  StatCard,
} from '../components/ui';

function activityIcon(type: string) {
  const cls = 'h-3.5 w-3.5';
  if (type === 'finding.resolved') return <CheckCircle2 className={`${cls} text-emerald-300`} />;
  if (type === 'finding.false_positive') return <ShieldCheck className={`${cls} text-slate-400`} />;
  if (type.startsWith('comment')) return <MessageSquare className={`${cls} text-violet-300`} />;
  if (type.startsWith('settings')) return <Settings2 className={`${cls} text-slate-400`} />;
  if (type.startsWith('scan')) return <ScanLine className={`${cls} text-cyan-300`} />;
  return <ShieldAlert className={`${cls} text-rose-300`} />;
}

function activityLine(event: ActivityEvent): string {
  const where = event.prNumber ? `${event.repoFullName} #${event.prNumber}` : event.repoFullName;
  return `${where} · ${timeAgo(event.createdAt)}`;
}

export function DashboardPage() {
  const [days, setDays] = useState(30);
  const stats = useApi(() => api.stats(days), [days]);
  const activity = useApi(() => api.activity(9), []);
  const scans = useApi(() => api.recentScans(7), []);

  if (stats.loading && !stats.data) return <LoadingPage />;
  if (stats.error && !stats.data) {
    return (
      <div>
        <PageHeader eyebrow="Security Center" title="Security overview" />
        <ErrorPanel message={stats.error} onRetry={stats.refetch} />
      </div>
    );
  }
  if (!stats.data) return null;

  const data = stats.data;
  const { totals, coverage } = data;
  const newFindings = data.trend.reduce((acc, point) => acc + point.total, 0);
  const mttr =
    data.meanTimeToRemediateHours === null
      ? '—'
      : data.meanTimeToRemediateHours >= 24
        ? `${(data.meanTimeToRemediateHours / 24).toFixed(1)}d`
        : `${data.meanTimeToRemediateHours}h`;

  const refreshAll = () => {
    stats.refetch();
    activity.refetch();
    scans.refetch();
  };

  return (
    <div className="space-y-5">
      <PageHeader
        eyebrow="Security Center"
        title="Security overview"
        description={`Continuous pull request security posture across ${totals.repositories} repositories — analyzed by CyberShield AI on every scan.`}
        actions={
          <>
            <div className="flex rounded-lg border border-white/10 bg-white/[0.03] p-0.5">
              {[7, 30, 90].map((d) => (
                <button
                  key={d}
                  onClick={() => setDays(d)}
                  className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                    days === d
                      ? 'bg-cyan-400/15 text-cyan-100 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.2)]'
                      : 'text-slate-500 hover:text-slate-300'
                  }`}
                >
                  {d}d
                </button>
              ))}
            </div>
            <button className="btn btn-sm" onClick={refreshAll} disabled={stats.loading}>
              {stats.loading ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
              Refresh
            </button>
          </>
        }
      />

      <div className="grid gap-4 xl:grid-cols-12">
        <section className="panel flex flex-col items-center gap-5 p-5 sm:flex-row xl:col-span-4">
          <RiskGauge score={data.riskScore} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <p className="text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-500">
                Platform risk
              </p>
              <GradeBadge grade={data.riskGrade} />
            </div>
            <p className={`mt-1 text-lg font-semibold ${GRADE_META[data.riskGrade].text}`}>
              {riskLabel(data.riskScore)} exposure
            </p>
            <p className="mt-1 text-[11px] leading-relaxed text-slate-500">
              Weighted across {totals.openFindings} open findings in {totals.repositories} repositories.
            </p>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {SEVERITY_ORDER.filter((s) => data.severityDist[s] > 0).map((s) => (
                <SeverityBadge key={s} severity={s} count={data.severityDist[s]} />
              ))}
              {totals.openFindings === 0 && (
                <span className="chip border-emerald-400/25 bg-emerald-500/[0.08] text-emerald-300">
                  <ShieldCheck className="h-3 w-3" /> All clear
                </span>
              )}
            </div>
            <div className="mt-3.5 flex items-center gap-1.5 border-t border-white/[0.05] pt-2.5 text-[10px] text-slate-500">
              <Sparkles className="h-3 w-3 text-cyan-400/70" />
              {totals.criticalOpen} critical · {totals.resolvedFindings} resolved · {totals.falsePositives} dismissed
            </div>
          </div>
        </section>

        <div className="grid gap-3 sm:grid-cols-2 xl:col-span-8">
          <StatCard
            label="Open findings"
            value={totals.openFindings}
            sub={
              <span className="inline-flex flex-wrap items-center gap-1.5">
                <span className="text-rose-300/90">{totals.criticalOpen} critical</span>
                <span className="text-slate-600">·</span>
                <span>
                  {totals.falsePositives} false positive{totals.falsePositives === 1 ? '' : 's'}
                </span>
              </span>
            }
            icon={<ShieldAlert className="h-4 w-4" />}
            tone="rose"
            href="/findings"
          />
          <StatCard
            label="Pull requests protected"
            value={totals.pullRequests}
            sub={`${coverage.commentsPosted} security summaries published`}
            icon={<GitPullRequest className="h-4 w-4" />}
            tone="cyan"
            href="/pulls"
          />
          <StatCard
            label="Scans completed"
            value={totals.scans}
            sub={`${coverage.webhookScans} webhook · ${coverage.manualScans} manual · ${coverage.demoScans} demo`}
            icon={<Radar className="h-4 w-4" />}
            tone="emerald"
          />
          <StatCard
            label="Mean time to remediate"
            value={mttr}
            sub={`${totals.resolvedFindings} finding${totals.resolvedFindings === 1 ? '' : 's'} resolved · ${totals.findings} detected all-time`}
            icon={<Timer className="h-4 w-4" />}
            tone="amber"
          />
        </div>
      </div>

      <div className="grid gap-4 xl:grid-cols-12">
        <SectionCard
          className="xl:col-span-8"
          title="Findings over time"
          subtitle={`New findings by severity · last ${days} days`}
          action={
            <span className="chip border-white/10 bg-white/[0.03] font-mono text-slate-400">
              {newFindings} new
            </span>
          }
        >
          <TrendChart points={data.trend} />
        </SectionCard>

        <SectionCard
          className="xl:col-span-4"
          title="Open findings by severity"
          subtitle="Open or acknowledged"
          action={<InlineLink to="/findings">View all</InlineLink>}
        >
          <SeverityDonut counts={data.severityDist} />
        </SectionCard>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <SectionCard
          title="Top detection rules"
          subtitle="Most frequent open findings"
          action={<InlineLink to="/rules">Catalog</InlineLink>}
        >
          <BarList
            items={data.topRules.slice(0, 6).map((rule) => ({
              key: rule.ruleId,
              label: rule.ruleName,
              sub: `${rule.ruleId} · ${SEVERITY_META[rule.severity].label}`,
              value: rule.count,
              severity: rule.severity,
              href: `/findings?rule=${encodeURIComponent(rule.ruleId)}`,
            }))}
            emptyLabel="No open findings across the fleet."
          />
        </SectionCard>

        <SectionCard
          title="Riskiest repositories"
          subtitle="Ranked by open risk"
          action={<InlineLink to="/repos">All repos</InlineLink>}
        >
          <div className="space-y-0.5">
            {data.topRepos.map((repo) => (
              <Link
                key={repo.fullName}
                to={`/repos/${repo.fullName}`}
                className="flex items-center gap-2.5 rounded-lg px-2 py-2 transition hover:bg-white/[0.035]"
              >
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-white/10 bg-gradient-to-br from-cyan-400/15 to-transparent text-[9px] font-semibold text-cyan-100/80">
                  {initials(repo.fullName.split('/')[1] ?? repo.fullName)}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="truncate text-[12px] text-slate-200">{repo.fullName}</p>
                  <p className="text-[10px] text-slate-500">
                    {repo.openFindings} open · {repo.scans} scans
                  </p>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <span className="font-mono text-[10px] text-slate-500">{repo.riskScore}</span>
                  <GradeBadge grade={repo.riskGrade} />
                </div>
              </Link>
            ))}
            {data.topRepos.length === 0 && (
              <p className="py-6 text-center text-xs text-slate-500">No repositories yet.</p>
            )}
          </div>
        </SectionCard>

        <SectionCard
          title="Recent activity"
          subtitle="Scans, triage, and integrations"
          action={<Clock3 className="h-3.5 w-3.5 text-slate-600" />}
        >
          {activity.loading && !activity.data ? (
            <div className="space-y-2 py-2">
              {Array.from({ length: 4 }).map((_, i) => (
                <div key={i} className="h-10 animate-pulse rounded-lg bg-white/[0.03]" />
              ))}
            </div>
          ) : (
            <div className="space-y-0.5">
              {activity.data?.items.slice(0, 6).map((event) => (
                <div key={event.id} className="flex gap-2.5 rounded-lg px-1 py-1.5">
                  <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-white/[0.07] bg-white/[0.03]">
                    {activityIcon(event.type)}
                  </span>
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-[11.5px] font-medium text-slate-200">{event.title}</p>
                    <p className="truncate text-[10px] text-slate-500">{event.message}</p>
                    <p className="mt-0.5 truncate text-[9px] text-slate-600">{activityLine(event)}</p>
                  </div>
                </div>
              ))}
              {activity.data?.items.length === 0 && (
                <p className="py-6 text-center text-xs text-slate-500">No activity recorded yet.</p>
              )}
            </div>
          )}
        </SectionCard>
      </div>

      <SectionCard
        title="Recent scans"
        subtitle="Latest pull request analyses"
        action={<InlineLink to="/pulls">All pull requests</InlineLink>}
        bodyClassName=""
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] border-collapse">
            <thead>
              <tr className="border-b border-white/[0.06]">
                <th className="table-head px-5 py-2.5">Scan</th>
                <th className="table-head px-4 py-2.5">Trigger</th>
                <th className="table-head px-4 py-2.5">Findings</th>
                <th className="table-head px-4 py-2.5">Risk</th>
                <th className="table-head hidden px-4 py-2.5 md:table-cell">Duration</th>
                <th className="table-head hidden px-4 py-2.5 sm:table-cell">When</th>
              </tr>
            </thead>
            <tbody>
              {scans.data?.items.map((scan) => (
                <tr key={scan.id} className="group border-b border-white/[0.04] transition last:border-0 hover:bg-white/[0.025]">
                  <td className="px-5 py-3">
                    <Link to={`/pulls/${scan.pullRequestId}`} className="block">
                      <p className="flex items-center gap-1.5 font-mono text-[10px] text-slate-500">
                        {scan.repoFullName}
                        <span className="text-slate-600">#{scan.prNumber}</span>
                        {scan.status === 'failed' && (
                          <span className="chip border-rose-400/25 bg-rose-500/10 text-[9px] text-rose-300">
                            failed
                          </span>
                        )}
                        {scan.commentPosted && (
                          <span title="Security summary published">
                            <MessageSquare className="h-3 w-3 text-violet-400/80" />
                          </span>
                        )}
                      </p>
                      <p className="mt-0.5 max-w-[380px] truncate text-[12.5px] text-slate-200 group-hover:text-white">
                        {scan.prTitle}
                      </p>
                    </Link>
                  </td>
                  <td className="px-4 py-3">
                    <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                      {TRIGGER_LABEL[scan.trigger] ?? scan.trigger}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <SeverityCounts counts={scan.counts} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <GradeBadge grade={scan.riskGrade} />
                      <span className="font-mono text-[10px] text-slate-500">{scan.riskScore}</span>
                    </div>
                  </td>
                  <td className="hidden px-4 py-3 font-mono text-[10px] text-slate-500 md:table-cell">
                    {formatDuration(scan.durationMs)}
                  </td>
                  <td className="hidden px-4 py-3 text-[11px] text-slate-500 sm:table-cell">
                    {timeAgo(scan.startedAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {scans.data?.items.length === 0 && (
            <p className="px-5 py-10 text-center text-xs text-slate-500">No scans recorded yet.</p>
          )}
        </div>
      </SectionCard>
    </div>
  );
}
