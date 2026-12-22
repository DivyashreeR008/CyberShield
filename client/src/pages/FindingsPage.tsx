/** Global vulnerability explorer with URL-persisted filters. */
import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { CheckSquare, Download, RefreshCw, Search, ShieldAlert, X } from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useDebouncedValue } from '../lib/hooks';
import { CATEGORY_LABEL, SEVERITY_META, SEVERITY_ORDER } from '../lib/format';
import type { FindingStatus, Severity } from '../lib/types';
import { FindingDetail } from '../components/FindingDetail';
import { FindingsTable } from '../components/FindingsTable';
import {
  ErrorPanel,
  LoadingPanel,
  PageHeader,
  Pagination,
  Spinner,
} from '../components/ui';

const PAGE_SIZE = 25;

export function FindingsPage() {
  const [params, setParams] = useSearchParams();

  const q = params.get('q') ?? '';
  const severityParam = params.get('severity') ?? '';
  const status = params.get('status') ?? '';
  const category = params.get('category') ?? '';
  const repo = params.get('repo') ?? '';
  const rule = params.get('rule') ?? '';
  const sort = params.get('sort') ?? 'score';
  const page = Math.max(1, Number(params.get('page') ?? '1') || 1);
  const selectedId = params.get('f');

  const severities = severityParam.split(',').filter(Boolean) as Severity[];

  const [searchInput, setSearchInput] = useState(q);
  const debounced = useDebouncedValue(searchInput, 250);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [mobileSelectMode, setMobileSelectMode] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const bulkInFlightRef = useRef(false);
  const [bulkFeedback, setBulkFeedback] = useState<{
    kind: 'success' | 'warning' | 'error';
    message: string;
  } | null>(null);

  useEffect(() => {
    setSearchInput(q);
  }, [q]);

  // Clear selection when filters or page change so hidden findings are never updated by accident.
  useEffect(() => {
    setSelectedIds(new Set());
    setMobileSelectMode(false);
  }, [q, severityParam, status, category, repo, rule, sort, page]);

  useEffect(() => {
    const trimmed = debounced.trim();
    if (trimmed === q) return;
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (trimmed) next.set('q', trimmed);
        else next.delete('q');
        next.delete('page');
        return next;
      },
      { replace: true },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [debounced]);

  const repos = useApi(() => api.repos(), []);
  const findings = useApi(
    () =>
      api.findings({
        q: q || undefined,
        severity: severities.length ? severities : undefined,
        status: status || undefined,
        category: category || undefined,
        repo: repo || undefined,
        rule: rule || undefined,
        sort,
        page,
        limit: PAGE_SIZE,
      }),
    [q, severityParam, status, category, repo, rule, sort, page],
  );

  const update = (patch: Record<string, string | undefined>, resetPage = true) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        for (const [key, value] of Object.entries(patch)) {
          if (value === undefined || value === '') next.delete(key);
          else next.set(key, value);
        }
        if (resetPage) next.delete('page');
        return next;
      },
      { replace: true },
    );
  };

  const toggleSeverity = (severity: Severity) => {
    const set = new Set(severities);
    if (set.has(severity)) set.delete(severity);
    else set.add(severity);
    update({ severity: Array.from(set).join(',') || undefined });
  };

  const clearAll = () => {
    setSearchInput('');
    setParams(new URLSearchParams(), { replace: true });
  };

  const hasFilters = Boolean(q || severities.length || status || category || repo || rule);

  // Export the full filtered result set — never the current page.
  const exportParams: Record<string, string> = {};
  for (const key of ['q', 'severity', 'status', 'category', 'repo', 'rule', 'minScore', 'sort']) {
    const value = params.get(key);
    if (value) exportParams[key] = value;
  }

  const total = findings.data?.total ?? 0;
  const limit = findings.data?.limit ?? PAGE_SIZE;
  const visibleItems = findings.data?.items ?? [];
  const selected = visibleItems.find((f) => f.id === selectedId) ?? null;
  const allVisibleSelected =
    visibleItems.length > 0 && visibleItems.every((f) => selectedIds.has(f.id));

  const toggleSelect = (id: string) => {
    if (bulkInFlightRef.current) return;
    setBulkFeedback(null);
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllVisible = () => {
    if (bulkInFlightRef.current) return;
    setBulkFeedback(null);
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allVisibleSelected) {
        for (const item of visibleItems) next.delete(item.id);
      } else {
        for (const item of visibleItems) next.add(item.id);
      }
      return next;
    });
  };

  const clearSelection = () => {
    if (bulkInFlightRef.current) return;
    setSelectedIds(new Set());
    setMobileSelectMode(false);
  };

  const applyBulkStatus = async (nextStatus: FindingStatus) => {
    if (bulkInFlightRef.current || selectedIds.size === 0) return;
    bulkInFlightRef.current = true;
    setBulkBusy(true);
    setBulkFeedback(null);
    const statusLabels: Record<FindingStatus, string> = {
      open: 'Open',
      acknowledged: 'Acknowledged',
      resolved: 'Resolved',
      false_positive: 'False positive',
    };
    try {
      const ids = Array.from(selectedIds);
      const res = await api.bulkUpdateFindingStatus(ids, nextStatus);
      if (res.skipped > 0 && res.updated > 0) {
        setBulkFeedback({
          kind: 'warning',
          message: `Updated ${res.updated} finding${res.updated === 1 ? '' : 's'}; ${res.skipped} skipped (not found).`,
        });
      } else if (res.skipped > 0) {
        setBulkFeedback({
          kind: 'warning',
          message: `No findings updated; ${res.skipped} skipped (not found).`,
        });
      } else {
        setBulkFeedback({
          kind: 'success',
          message: `Updated ${res.updated} finding${res.updated === 1 ? '' : 's'} to ${statusLabels[nextStatus]}.`,
        });
      }
      setSelectedIds(new Set());
      setMobileSelectMode(false);
      findings.refetch();
    } catch (err) {
      setBulkFeedback({
        kind: 'error',
        message: err instanceof Error ? err.message : 'Bulk update failed.',
      });
    } finally {
      bulkInFlightRef.current = false;
      setBulkBusy(false);
    }
  };

  return (
    <div>
      <PageHeader
        eyebrow="Vulnerability management"
        title="Findings"
        description="Every secret, injection flaw, and insecure pattern detected across your pull requests — with AI explanations, remediation, and triage state."
        actions={
          <div className="flex items-center gap-2">
            <a
              className="btn btn-sm"
              href={api.findingsExportUrl(exportParams)}
              download
              title="Export up to 10,000 findings matching the current filters"
            >
              <Download className="h-3.5 w-3.5" />
              Export CSV
            </a>
            <button className="btn btn-sm" onClick={findings.refetch} disabled={findings.loading}>
              {findings.loading ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
              Refresh
            </button>
          </div>
        }
      />

      <div className="panel mb-4 space-y-3 p-3">
        <div className="flex flex-col gap-2 md:flex-row md:items-center">
          <div className="relative min-w-0 flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search rule, file, message, repository…"
              className="input pl-8"
              aria-label="Search findings"
            />
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 md:flex">
            <select
              value={status}
              onChange={(e) => update({ status: e.target.value || undefined })}
              className="input md:w-36"
              aria-label="Filter by status"
            >
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False positive</option>
            </select>
            <select
              value={category}
              onChange={(e) => update({ category: e.target.value || undefined })}
              className="input md:w-44"
              aria-label="Filter by category"
            >
              <option value="">All categories</option>
              {Object.entries(CATEGORY_LABEL).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
            <select
              value={repo}
              onChange={(e) => update({ repo: e.target.value || undefined })}
              className="input md:w-48"
              aria-label="Filter by repository"
            >
              <option value="">All repositories</option>
              {repos.data?.items.map((r) => (
                <option key={r.id} value={r.fullName}>
                  {r.fullName}
                </option>
              ))}
            </select>
            <select
              value={sort}
              onChange={(e) => update({ sort: e.target.value })}
              className="input md:w-36"
              aria-label="Sort findings"
            >
              <option value="score">Highest risk</option>
              <option value="firstSeen">Newest first</option>
              <option value="lastSeen">Recently seen</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
            Severity
          </span>
          {SEVERITY_ORDER.map((severity) => {
            const active = severities.includes(severity);
            return (
              <button
                key={severity}
                onClick={() => toggleSeverity(severity)}
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                  active
                    ? SEVERITY_META[severity].badge
                    : 'border-white/10 bg-white/[0.02] text-slate-500 hover:text-slate-300'
                }`}
                aria-pressed={active}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${SEVERITY_META[severity].dot}`} />
                {SEVERITY_META[severity].label}
              </button>
            );
          })}
          {rule && (
            <span className="chip border-cyan-400/25 bg-cyan-400/10 text-cyan-200">
              Rule {rule}
              <button
                onClick={() => update({ rule: undefined })}
                className="ml-0.5 text-cyan-300/70 hover:text-cyan-100"
                aria-label="Clear rule filter"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          )}
          {repo && (
            <span className="chip border-white/10 bg-white/[0.03] text-slate-300">
              {repo}
              <button
                onClick={() => update({ repo: undefined })}
                className="ml-0.5 text-slate-500 hover:text-slate-200"
                aria-label="Clear repository filter"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          )}
          {hasFilters && (
            <button
              onClick={clearAll}
              className="ml-auto inline-flex items-center gap-1 rounded-md px-2 py-1 text-[10px] text-slate-500 transition hover:bg-white/[0.04] hover:text-slate-300"
            >
              <X className="h-3 w-3" /> Clear all
            </button>
          )}
        </div>
      </div>

      <div className="panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] px-4 py-2.5">
          <p className="text-[11px] text-slate-500">
            <span className="font-mono text-slate-300">{total}</span> finding{total === 1 ? '' : 's'}
            {rule ? (
              <>
                {' '}
                for <span className="font-mono text-slate-400">{rule}</span>
              </>
            ) : null}
            {repo ? (
              <>
                {' '}
                in <span className="font-mono text-slate-400">{repo}</span>
              </>
            ) : null}
          </p>
          <div className="flex items-center gap-2">
            {visibleItems.length > 0 && (
              <>
                <button
                  type="button"
                  disabled={bulkBusy}
                  onClick={() => {
                    if (mobileSelectMode) {
                      clearSelection();
                    } else {
                      setMobileSelectMode(true);
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded-md border border-white/10 bg-white/[0.03] px-2 py-1 text-[10px] font-medium text-slate-300 transition hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:opacity-50 md:hidden"
                  aria-pressed={mobileSelectMode}
                >
                  <CheckSquare className="h-3 w-3" />
                  {mobileSelectMode ? 'Cancel' : 'Select'}
                </button>
                {mobileSelectMode && (
                  <button
                    type="button"
                    disabled={bulkBusy}
                    onClick={toggleSelectAllVisible}
                    className="rounded-md border border-white/10 bg-white/[0.03] px-2 py-1 text-[10px] font-medium text-slate-300 transition hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:opacity-50 md:hidden"
                  >
                    {allVisibleSelected ? 'Deselect all' : 'Select all'}
                  </button>
                )}
              </>
            )}
            <span className="inline-flex items-center gap-1.5 text-[10px] text-slate-600">
              {findings.loading && findings.data && (
                <>
                  <Spinner className="h-3 w-3" /> Updating
                </>
              )}
              {!findings.loading && (
                <>
                  <ShieldAlert className="h-3 w-3" />
                  {sort === 'score' ? 'Sorted by risk' : sort === 'firstSeen' ? 'Newest first' : 'Recently seen'}
                </>
              )}
            </span>
          </div>
        </div>

        {bulkFeedback && (
          <div
            role={bulkFeedback.kind === 'error' ? 'alert' : 'status'}
            aria-live="polite"
            className={`flex items-center justify-between gap-2 border-b border-white/[0.06] px-4 py-2 text-xs ${
              bulkFeedback.kind === 'error'
                ? 'bg-rose-500/[0.08] text-rose-200'
                : bulkFeedback.kind === 'warning'
                  ? 'bg-amber-500/[0.08] text-amber-200'
                  : 'bg-emerald-500/[0.08] text-emerald-200'
            }`}
          >
            <span>{bulkFeedback.message}</span>
            <button
              type="button"
              onClick={() => setBulkFeedback(null)}
              aria-label="Dismiss bulk triage message"
              className="text-current opacity-70 hover:opacity-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        {findings.error && findings.data && (
          <div
            role="alert"
            className="flex items-center justify-between gap-2 border-b border-white/[0.06] bg-rose-500/[0.08] px-4 py-2 text-xs text-rose-200"
          >
            <span>Could not refresh findings: {findings.error}</span>
            <button
              type="button"
              onClick={findings.refetch}
              className="rounded border border-rose-300/30 px-2 py-0.5 text-[11px] font-medium hover:bg-rose-400/10"
            >
              Retry
            </button>
          </div>
        )}

        {findings.loading && !findings.data ? (
          <div className="p-4">
            <LoadingPanel rows={6} />
          </div>
        ) : findings.error && !findings.data ? (
          <div className="p-4">
            <ErrorPanel message={findings.error} onRetry={findings.refetch} />
          </div>
        ) : findings.data ? (
          <>
            <FindingsTable
              findings={visibleItems}
              onSelect={(finding) => update({ f: finding.id }, false)}
              selectable
              selectedIds={selectedIds}
              onToggleSelect={toggleSelect}
              onToggleSelectAll={toggleSelectAllVisible}
              selectionMode={mobileSelectMode}
              selectionDisabled={bulkBusy}
              emptyTitle={hasFilters ? 'No findings match these filters' : 'No findings recorded yet'}
              emptyMessage={
                hasFilters
                  ? 'Try clearing severity, status, or repository filters.'
                  : 'Run a scan on a pull request to populate the vulnerability feed.'
              }
            />
            <Pagination
              page={page}
              total={total}
              limit={limit}
              onChange={(next) => update({ page: String(next) }, false)}
            />
          </>
        ) : null}
      </div>

      {selectedIds.size > 0 && (
        <div
          role="region"
          aria-label="Bulk triage actions"
          className="sticky bottom-3 z-20 mt-4 flex flex-col gap-2 rounded-xl border border-cyan-400/25 bg-slate-950/95 px-4 py-3 shadow-lg shadow-black/40 backdrop-blur sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-center gap-2 text-xs text-slate-200" aria-live="polite">
            {bulkBusy && <Spinner className="h-3.5 w-3.5 text-cyan-300" />}
            <span>
              <span className="font-mono font-semibold text-cyan-300">{selectedIds.size}</span>{' '}
              finding{selectedIds.size === 1 ? '' : 's'} selected
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              className="btn btn-sm"
              disabled={bulkBusy}
              onClick={() => void applyBulkStatus('acknowledged')}
            >
              Acknowledge
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={bulkBusy}
              onClick={() => void applyBulkStatus('resolved')}
            >
              Resolve
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={bulkBusy}
              onClick={() => void applyBulkStatus('false_positive')}
            >
              False positive
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={bulkBusy}
              onClick={() => void applyBulkStatus('open')}
            >
              Reopen
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={bulkBusy}
              onClick={clearSelection}
            >
              Clear
            </button>
          </div>
        </div>
      )}

      <FindingDetail
        findingId={selectedId}
        initial={selected}
        onClose={() => update({ f: undefined }, false)}
        onChanged={findings.refetch}
      />
    </div>
  );
}
