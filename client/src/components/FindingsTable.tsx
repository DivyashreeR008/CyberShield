/** Findings table shared by the PR detail page and the findings explorer. */
import { ChevronRight, ShieldCheck } from 'lucide-react';
import type { Finding } from '../lib/types';
import { CATEGORY_LABEL, timeAgo } from '../lib/format';
import { EmptyState, ScorePill, SeverityBadge, StatusBadge } from './ui';

export function FindingsTable({
  findings,
  onSelect,
  showRepo = true,
  emptyTitle = 'No findings match these filters',
  emptyMessage = 'Try widening the severity or status filters.',
}: {
  findings: Finding[];
  onSelect: (finding: Finding) => void;
  showRepo?: boolean;
  emptyTitle?: string;
  emptyMessage?: string;
}) {
  if (!findings.length) {
    return (
      <EmptyState
        icon={<ShieldCheck className="h-5 w-5 text-emerald-400/80" />}
        title={emptyTitle}
        message={emptyMessage}
      />
    );
  }

  return (
    <>
      {/* Mobile: stacked finding cards */}
      <div className="divide-y divide-white/[0.04] md:hidden">
        {findings.map((finding) => (
          <button
            key={finding.id}
            type="button"
            onClick={() => onSelect(finding)}
            className="flex w-full flex-col gap-2 px-4 py-3.5 text-left transition active:bg-white/[0.03]"
          >
            <div className="flex items-center justify-between gap-2">
              <SeverityBadge severity={finding.severity} />
              <StatusBadge status={finding.status} />
            </div>
            <div className="min-w-0">
              <p className="truncate text-[13px] font-medium text-slate-200">{finding.ruleName}</p>
              <p className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] text-slate-500">
                <span>
                  {finding.file}:{finding.lineStart}
                </span>
                {showRepo && (
                  <>
                    <span className="text-slate-700">·</span>
                    <span>
                      {finding.repoFullName} #{finding.prNumber}
                    </span>
                  </>
                )}
                {finding.taint === 'confirmed' && (
                  <span className="text-fuchsia-300/90">taint confirmed</span>
                )}
              </p>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ScorePill score={finding.score} />
                <span className="text-[10px] text-slate-500">{CATEGORY_LABEL[finding.category]}</span>
              </div>
              <span className="text-[10px] text-slate-500">{timeAgo(finding.lastSeenAt)}</span>
            </div>
          </button>
        ))}
      </div>

      {/* Desktop: data table */}
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full min-w-[640px] border-collapse">
        <thead>
          <tr className="border-b border-white/[0.06]">
            <th className="table-head px-4 py-2.5">Severity</th>
            <th className="table-head px-4 py-2.5">Finding</th>
            <th className="table-head hidden px-4 py-2.5 xl:table-cell">Category</th>
            <th className="table-head hidden px-4 py-2.5 lg:table-cell">Score</th>
            <th className="table-head px-4 py-2.5">Status</th>
            <th className="table-head hidden px-4 py-2.5 xl:table-cell">Last seen</th>
            <th className="w-8 px-2 py-2.5" />
          </tr>
        </thead>
        <tbody>
          {findings.map((finding) => (
            <tr
              key={finding.id}
              tabIndex={0}
              onClick={() => onSelect(finding)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelect(finding);
                }
              }}
              className="group cursor-pointer border-b border-white/[0.04] transition last:border-0 hover:bg-white/[0.025] focus:bg-white/[0.03] focus:outline-none"
            >
              <td className="px-4 py-3 align-top">
                <SeverityBadge severity={finding.severity} />
              </td>
              <td className="px-4 py-3 align-top">
                <p className="max-w-[430px] truncate text-[13px] font-medium text-slate-200 group-hover:text-white">
                  {finding.ruleName}
                </p>
                <p className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] text-slate-500">
                  <span>
                    {finding.file}:{finding.lineStart}
                  </span>
                  {showRepo && (
                    <>
                      <span className="text-slate-700">·</span>
                      <span>
                        {finding.repoFullName} #{finding.prNumber}
                      </span>
                    </>
                  )}
                  {finding.taint === 'confirmed' && (
                    <span className="text-fuchsia-300/90">taint confirmed</span>
                  )}
                </p>
              </td>
              <td className="hidden px-4 py-3 align-top text-xs text-slate-400 xl:table-cell">
                {CATEGORY_LABEL[finding.category]}
              </td>
              <td className="hidden px-4 py-3 align-top lg:table-cell">
                <ScorePill score={finding.score} />
              </td>
              <td className="px-4 py-3 align-top">
                <StatusBadge status={finding.status} />
              </td>
              <td className="hidden px-4 py-3 align-top text-xs text-slate-500 xl:table-cell">
                {timeAgo(finding.lastSeenAt)}
              </td>
              <td className="px-2 py-3 align-top text-right">
                <ChevronRight className="ml-auto h-4 w-4 text-slate-600 transition group-hover:text-cyan-300" />
              </td>
            </tr>
          ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
