/** Findings table shared by the PR detail page and the findings explorer. */
import { useEffect, useRef } from 'react';
import { CheckSquare, ChevronRight, ShieldCheck, Square } from 'lucide-react';
import type { Finding } from '../lib/types';
import { CATEGORY_LABEL, timeAgo } from '../lib/format';
import { EmptyState, ScorePill, SeverityBadge, StatusBadge } from './ui';

export function FindingsTable({
  findings,
  onSelect,
  showRepo = true,
  emptyTitle = 'No findings match these filters',
  emptyMessage = 'Try widening the severity or status filters.',
  selectable = false,
  selectedIds,
  onToggleSelect,
  onToggleSelectAll,
  selectionMode = false,
  selectionDisabled = false,
}: {
  findings: Finding[];
  onSelect: (finding: Finding) => void;
  showRepo?: boolean;
  emptyTitle?: string;
  emptyMessage?: string;
  selectable?: boolean;
  selectedIds?: ReadonlySet<string>;
  onToggleSelect?: (id: string) => void;
  onToggleSelectAll?: () => void;
  selectionMode?: boolean;
  selectionDisabled?: boolean;
}) {
  const selectAllRef = useRef<HTMLInputElement>(null);
  const selectedCount = selectable
    ? findings.filter((f) => selectedIds?.has(f.id)).length
    : 0;
  const allSelected = selectable && findings.length > 0 && selectedCount === findings.length;
  const someSelected = selectable && selectedCount > 0 && !allSelected;

  useEffect(() => {
    if (selectAllRef.current) {
      selectAllRef.current.indeterminate = someSelected;
    }
  }, [someSelected]);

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
        {findings.map((finding) => {
          const isSelected = Boolean(selectedIds?.has(finding.id));
          const tapSelects = selectable && selectionMode;
          return (
            <button
              key={finding.id}
              type="button"
              aria-pressed={tapSelects ? isSelected : undefined}
              disabled={tapSelects && selectionDisabled}
              onClick={() => (tapSelects ? onToggleSelect?.(finding.id) : onSelect(finding))}
              className={`flex w-full flex-col gap-2 px-4 py-3.5 text-left transition active:bg-white/[0.03] disabled:cursor-not-allowed disabled:opacity-60 ${
                isSelected ? 'bg-cyan-500/[0.06]' : ''
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {tapSelects && (
                    isSelected ? (
                      <CheckSquare className="h-4 w-4 shrink-0 text-cyan-300" aria-hidden="true" />
                    ) : (
                      <Square className="h-4 w-4 shrink-0 text-slate-500" aria-hidden="true" />
                    )
                  )}
                  <SeverityBadge severity={finding.severity} />
                </div>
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
          );
        })}
      </div>

      {/* Desktop: data table */}
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full min-w-[640px] border-collapse">
        <thead>
          <tr className="border-b border-white/[0.06]">
            {selectable && (
              <th className="w-10 px-4 py-2.5">
                <input
                  ref={selectAllRef}
                  type="checkbox"
                  checked={allSelected}
                  disabled={selectionDisabled}
                  onChange={() => onToggleSelectAll?.()}
                  aria-label="Select all visible findings"
                  className="h-3.5 w-3.5 cursor-pointer rounded border-white/20 bg-slate-900 accent-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
                />
              </th>
            )}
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
          {findings.map((finding) => {
            const isSelected = Boolean(selectedIds?.has(finding.id));
            return (
              <tr
                key={finding.id}
                tabIndex={0}
                onClick={() => onSelect(finding)}
                onKeyDown={(e) => {
                  if (e.target !== e.currentTarget) return;
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelect(finding);
                  }
                }}
                className={`group cursor-pointer border-b border-white/[0.04] transition last:border-0 hover:bg-white/[0.025] focus:bg-white/[0.03] focus:outline-none ${
                  isSelected ? 'bg-cyan-500/[0.06]' : ''
                }`}
              >
                {selectable && (
                  <td
                    className="w-10 px-4 py-3 align-top"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <input
                      type="checkbox"
                      checked={isSelected}
                      disabled={selectionDisabled}
                      onChange={() => onToggleSelect?.(finding.id)}
                      aria-label={`Select ${finding.ruleName} at ${finding.file}:${finding.lineStart}`}
                      className="h-3.5 w-3.5 cursor-pointer rounded border-white/20 bg-slate-900 accent-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
                    />
                  </td>
                )}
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
            );
          })}
          </tbody>
        </table>
      </div>
    </>
  );
}
