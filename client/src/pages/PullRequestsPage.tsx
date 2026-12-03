/** Pull request explorer with repository, state, and free-text filters. */
import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { GitPullRequest, RefreshCw, Search, X } from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useDebouncedValue } from '../lib/hooks';
import { PullsTable } from '../components/PullsTable';
import {
  EmptyState,
  ErrorPanel,
  LoadingPanel,
  PageHeader,
  Spinner,
} from '../components/ui';

const STATES = [
  { value: 'all', label: 'All' },
  { value: 'open', label: 'Open' },
  { value: 'merged', label: 'Merged' },
  { value: 'closed', label: 'Closed' },
];

export function PullRequestsPage() {
  const [params, setParams] = useSearchParams();
  const [repo, setRepo] = useState(() => params.get('repo') ?? '');
  const [state, setState] = useState(() => params.get('state') ?? 'all');
  const [query, setQuery] = useState('');
  const debouncedQuery = useDebouncedValue(query, 250);

  const repos = useApi(() => api.repos(), []);
  const pulls = useApi(
    () =>
      api.pulls({
        repo: repo || undefined,
        state: state === 'all' ? undefined : state,
        q: debouncedQuery || undefined,
        limit: 100,
      }),
    [repo, state, debouncedQuery],
  );

  useEffect(() => {
    const next = new URLSearchParams();
    if (repo) next.set('repo', repo);
    if (state !== 'all') next.set('state', state);
    setParams(next, { replace: true });
  }, [repo, state, setParams]);

  const hasFilters = Boolean(repo) || state !== 'all' || Boolean(query);

  return (
    <div>
      <PageHeader
        eyebrow="Pull requests"
        title="Pull request analysis"
        description="Every scanned pull request with its risk grade, open findings, and CyberShield AI assessment."
        actions={
          <button className="btn btn-sm" onClick={pulls.refetch} disabled={pulls.loading}>
            {pulls.loading ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
            Refresh
          </button>
        }
      />

      <div className="panel mb-4 flex flex-col gap-3 p-3 lg:flex-row lg:items-center">
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search title, author, or repository…"
            className="input pl-8"
            aria-label="Search pull requests"
          />
        </div>
        <select
          value={repo}
          onChange={(e) => setRepo(e.target.value)}
          className="input lg:w-56"
          aria-label="Filter by repository"
        >
          <option value="">All repositories</option>
          {repos.data?.items.map((r) => (
            <option key={r.id} value={r.fullName}>
              {r.fullName}
            </option>
          ))}
        </select>
        <div className="flex rounded-lg border border-white/10 bg-white/[0.03] p-0.5">
          {STATES.map((s) => (
            <button
              key={s.value}
              onClick={() => setState(s.value)}
              className={`rounded-md px-2.5 py-1 text-[11px] font-medium transition ${
                state === s.value
                  ? 'bg-cyan-400/15 text-cyan-100 shadow-[inset_0_0_0_1px_rgba(34,211,238,0.2)]'
                  : 'text-slate-500 hover:text-slate-300'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>
        {hasFilters && (
          <button
            className="btn btn-sm shrink-0"
            onClick={() => {
              setRepo('');
              setState('all');
              setQuery('');
            }}
          >
            <X className="h-3.5 w-3.5" /> Clear
          </button>
        )}
      </div>

      <div className="panel overflow-hidden">
        <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-2.5">
          <p className="text-[11px] text-slate-500">
            <span className="font-mono text-slate-300">{pulls.data?.total ?? 0}</span> pull request
            {(pulls.data?.total ?? 0) === 1 ? '' : 's'}
            {repo ? (
              <>
                {' '}
                in <span className="font-mono text-slate-400">{repo}</span>
              </>
            ) : null}
          </p>
          {pulls.loading && pulls.data && (
            <span className="inline-flex items-center gap-1.5 text-[10px] text-slate-500">
              <Spinner className="h-3 w-3" /> Updating
            </span>
          )}
        </div>

        {pulls.loading && !pulls.data ? (
          <div className="p-4">
            <LoadingPanel rows={5} />
          </div>
        ) : pulls.error && !pulls.data ? (
          <div className="p-4">
            <ErrorPanel message={pulls.error} onRetry={pulls.refetch} />
          </div>
        ) : pulls.data && pulls.data.items.length > 0 ? (
          <PullsTable pulls={pulls.data.items} />
        ) : (
          <div className="p-4">
            <EmptyState
              icon={<GitPullRequest className="h-5 w-5" />}
              title="No pull requests match these filters"
              message="Try clearing the repository, state, or search filters."
            />
          </div>
        )}
      </div>
    </div>
  );
}
