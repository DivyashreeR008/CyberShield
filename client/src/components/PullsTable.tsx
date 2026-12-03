/** Pull request table used on the PR list and repository detail pages. */
import { Link } from 'react-router-dom';
import { ChevronRight, GitPullRequest } from 'lucide-react';
import type { PullRequest } from '../lib/types';
import { initials, timeAgo, totalFindings } from '../lib/format';
import { EmptyState, GradeBadge, PrStateBadge, SeverityCounts } from './ui';

export function PullsTable({ pulls, showRepo = true }: { pulls: PullRequest[]; showRepo?: boolean }) {
  if (!pulls.length) {
    return (
      <EmptyState
        icon={<GitPullRequest className="h-5 w-5" />}
        title="No pull requests found"
        message="Open pull requests will appear here once CyberShield scans them."
      />
    );
  }

  return (
    <>
      {/* Mobile: stacked pull request cards */}
      <div className="divide-y divide-white/[0.04] md:hidden">
        {pulls.map((pr) => {
          const total = totalFindings(pr.findingCounts);
          return (
            <Link
              key={pr.id}
              to={`/pulls/${pr.id}`}
              className="block px-4 py-3.5 transition active:bg-white/[0.03]"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="truncate text-[13px] font-medium text-slate-200">{pr.title}</p>
                  <p className="mt-0.5 flex items-center gap-1.5 truncate font-mono text-[10px] text-slate-500">
                    <GitPullRequest className="h-3 w-3 shrink-0" />
                    {showRepo && <span>{pr.repoFullName}</span>}
                    <span className="text-slate-600">#{pr.number}</span>
                  </p>
                </div>
                <ChevronRight className="mt-1 h-4 w-4 shrink-0 text-slate-600" />
              </div>
              <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-2">
                <div className="flex items-center gap-1.5">
                  <GradeBadge grade={pr.riskGrade} />
                  <span className="font-mono text-[10px] text-slate-500">{pr.riskScore}</span>
                </div>
                {total > 0 ? (
                  <SeverityCounts counts={pr.findingCounts} />
                ) : (
                  <span className="text-xs text-emerald-300/80">Clean</span>
                )}
                <PrStateBadge state={pr.state} />
                <span className="ml-auto text-[10px] text-slate-500">{timeAgo(pr.updatedAt)}</span>
              </div>
            </Link>
          );
        })}
      </div>

      {/* Desktop: data table */}
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full min-w-[700px] border-collapse">
        <thead>
          <tr className="border-b border-white/[0.06]">
            <th className="table-head px-4 py-2.5">Pull request</th>
            <th className="table-head hidden px-4 py-2.5 md:table-cell">Author</th>
            <th className="table-head px-4 py-2.5">Risk</th>
            <th className="table-head px-4 py-2.5">Findings</th>
            <th className="table-head hidden px-4 py-2.5 sm:table-cell">State</th>
            <th className="table-head hidden px-4 py-2.5 lg:table-cell">Updated</th>
            <th className="w-8 px-2 py-2.5" />
          </tr>
        </thead>
        <tbody>
          {pulls.map((pr) => {
            const total = totalFindings(pr.findingCounts);
            return (
              <tr
                key={pr.id}
                className="group border-b border-white/[0.04] transition last:border-0 hover:bg-white/[0.025]"
              >
                <td className="px-4 py-3">
                  <Link to={`/pulls/${pr.id}`} className="block min-w-0">
                    <p className="max-w-[460px] truncate text-[13px] font-medium text-slate-200 group-hover:text-white">
                      {pr.title}
                    </p>
                    <p className="mt-0.5 flex items-center gap-1.5 truncate font-mono text-[10px] text-slate-500">
                      <GitPullRequest className="h-3 w-3 shrink-0" />
                      {showRepo && <span>{pr.repoFullName}</span>}
                      <span className="text-slate-600">#{pr.number}</span>
                      <span className="hidden text-slate-700 sm:inline">·</span>
                      <span className="hidden truncate sm:inline">
                        {pr.headRef} → {pr.baseRef}
                      </span>
                    </p>
                  </Link>
                </td>
                <td className="hidden px-4 py-3 md:table-cell">
                  <div className="flex items-center gap-2">
                    <span className="flex h-6 w-6 items-center justify-center rounded-full border border-white/10 bg-white/[0.04] text-[8px] font-semibold text-slate-400">
                      {initials(pr.author)}
                    </span>
                    <span className="text-xs text-slate-400">{pr.author}</span>
                  </div>
                </td>
                <td className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <GradeBadge grade={pr.riskGrade} />
                    <span className="font-mono text-[10px] text-slate-500">{pr.riskScore}</span>
                  </div>
                </td>
                <td className="px-4 py-3">
                  {total > 0 ? (
                    <SeverityCounts counts={pr.findingCounts} />
                  ) : (
                    <span className="text-xs text-emerald-300/80">Clean</span>
                  )}
                </td>
                <td className="hidden px-4 py-3 sm:table-cell">
                  <PrStateBadge state={pr.state} />
                </td>
                <td className="hidden px-4 py-3 text-xs text-slate-500 lg:table-cell">
                  {timeAgo(pr.updatedAt)}
                </td>
                <td className="px-2 py-3 text-right">
                  <Link
                    to={`/pulls/${pr.id}`}
                    className="inline-flex text-slate-600 transition group-hover:text-cyan-300"
                    aria-label={`Open pull request ${pr.number}`}
                  >
                    <ChevronRight className="h-4 w-4" />
                  </Link>
                </td>
              </tr>
            );
          })}
          </tbody>
        </table>
      </div>
    </>
  );
}
