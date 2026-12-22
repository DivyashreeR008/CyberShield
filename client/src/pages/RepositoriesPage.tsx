/** Repository fleet overview. */
import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ChevronRight,
  GitPullRequest,
  Globe2,
  Lock,
  Plus,
  Search,
  ScanLine,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useToast } from '../lib/hooks';
import type { Repository } from '../lib/types';
import { filterRepos, initials, isRepositorySort, sortRepos, timeAgo } from '../lib/format';
import {
  EmptyState,
  ErrorPanel,
  GradeBadge,
  LoadingPage,
  PageHeader,
  SeverityCounts,
} from '../components/ui';

const GRADIENTS = [
  'from-cyan-400/30 to-teal-500/10 text-cyan-100',
  'from-violet-400/30 to-fuchsia-500/10 text-violet-100',
  'from-amber-400/30 to-orange-500/10 text-amber-100',
  'from-emerald-400/30 to-teal-500/10 text-emerald-100',
  'from-sky-400/30 to-blue-500/10 text-sky-100',
];

function avatarGradient(name: string): string {
  let hash = 0;
  for (const ch of name) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  return GRADIENTS[hash % GRADIENTS.length];
}

export function RepositoriesPage() {
  const repos = useApi(() => api.repos(), []);
  const { toast } = useToast();
  const [params, setParams] = useSearchParams();
  const query = params.get('q') ?? '';
  const sortParam = params.get('sort');
  const sort = isRepositorySort(sortParam) ? sortParam : 'risk';
  const [searchInput, setSearchInput] = useState(query);
  const [connectInput, setConnectInput] = useState('');
  const [connecting, setConnecting] = useState(false);
  const [connectError, setConnectError] = useState<string | null>(null);
  const [connectedResult, setConnectedResult] = useState<{
    repository: Repository;
    imported: number;
  } | null>(null);

  const handleConnect = async (event: React.FormEvent) => {
    event.preventDefault();
    const target = connectInput.trim();
    if (!target) {
      setConnectError('Enter a repository as owner/repo.');
      return;
    }
    setConnecting(true);
    setConnectError(null);
    setConnectedResult(null);
    try {
      const res = await api.connectRepo(target);
      setConnectedResult({ repository: res.repository, imported: res.imported });
      setConnectInput('');
      toast(`Connected ${res.repository.fullName} (${res.imported} open PRs)`, 'success');
      repos.refetch();
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : String(err));
    } finally {
      setConnecting(false);
    }
  };

  useEffect(() => setSearchInput(query), [query]);

  useEffect(() => {
    if (sortParam === null || isRepositorySort(sortParam)) return;
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.delete('sort');
        return next;
      },
      { replace: true },
    );
  }, [setParams, sortParam]);

  const updateParam = (key: string, value: string | undefined) => {
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        if (value) next.set(key, value);
        else next.delete(key);
        return next;
      },
      { replace: true },
    );
  };

  const clearFilters = () => {
    setSearchInput('');
    setParams(
      (previous) => {
        const next = new URLSearchParams(previous);
        next.delete('q');
        next.delete('sort');
        return next;
      },
      { replace: true },
    );
  };

  const allRepos = repos.data?.items ?? [];
  const visibleRepos = sortRepos(filterRepos(allRepos, query), sort);

  if (repos.loading && !repos.data) return <LoadingPage />;

  return (
    <div>
      <PageHeader
        eyebrow="Codebases"
        title="Repositories"
        description="Every repository protected by CyberShield pull request scanning, ranked by current open risk."
        actions={
          <Link to="/settings" className="btn btn-sm">
            GitHub settings
          </Link>
        }
      />

      <form onSubmit={handleConnect} className="panel mb-4 p-4">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="min-w-0 flex-1">
            <label htmlFor="connect-repo-input" className="sr-only">
              GitHub repository (owner/repo)
            </label>
            <input
              id="connect-repo-input"
              value={connectInput}
              onChange={(event) => setConnectInput(event.target.value)}
              placeholder="owner/repo (e.g. acme/web-app)"
              className="input font-mono text-[12px]"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
          <button type="submit" className="btn btn-primary btn-sm shrink-0" disabled={connecting}>
            <Plus className="h-3.5 w-3.5" />
            {connecting ? 'Connecting...' : 'Connect repository'}
          </button>
        </div>
        {connectError && (
          <p className="mt-2 text-[11.5px] text-rose-300" role="alert">
            {connectError}
          </p>
        )}
        {connectedResult && (
          <p className="mt-2 text-[11.5px] text-emerald-300">
            Connected{' '}
            <Link
              to={`/repos/${connectedResult.repository.fullName}`}
              className="font-mono underline hover:text-emerald-200"
            >
              {connectedResult.repository.fullName}
            </Link>{' '}
            and imported {connectedResult.imported} open pull request
            {connectedResult.imported === 1 ? '' : 's'}. Open a pull request to run a scan.
          </p>
        )}
      </form>

      {repos.error && !repos.data ? (
        <ErrorPanel message={repos.error} onRetry={repos.refetch} />
      ) : repos.data?.items.length === 0 ? (
        <EmptyState
          title="No repositories connected"
          message="Connect a GitHub repository and CyberShield will start scanning pull requests automatically."
          action={
            <Link to="/settings" className="btn btn-primary btn-sm">
              Open settings
            </Link>
          }
        />
      ) : (
        <>
          <div className="panel mb-4 flex flex-col gap-3 p-3 sm:flex-row sm:items-center">
            <div className="relative min-w-0 flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                id="repository-search"
                value={searchInput}
                onChange={(event) => {
                  setSearchInput(event.target.value);
                  updateParam('q', event.target.value || undefined);
                }}
                placeholder="Search repositories..."
                className="input pl-8"
                aria-label="Search repositories"
              />
            </div>
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <label htmlFor="repository-sort" className="text-[11px] text-slate-500">
                Sort by
              </label>
              <select
                id="repository-sort"
                value={sort}
                onChange={(event) =>
                  updateParam('sort', event.target.value === 'risk' ? undefined : event.target.value)
                }
                className="input sm:w-44"
                aria-label="Sort repositories"
              >
                <option value="risk">Highest risk</option>
                <option value="name">Name (A-Z)</option>
                <option value="lastScan">Last scan (newest)</option>
                <option value="findings">Open findings</option>
              </select>
            </div>
            <p className="text-[11px] text-slate-500 sm:ml-auto" aria-live="polite">
              Showing {visibleRepos.length} of {allRepos.length} repositories
            </p>
          </div>

          {visibleRepos.length === 0 ? (
            <EmptyState
              title="No repositories match these filters"
              message="Try a different search, or clear your search and sort selection."
              action={
                <button className="btn btn-sm" onClick={clearFilters}>
                  <X className="h-3.5 w-3.5" /> Clear filters
                </button>
              }
            />
          ) : (
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {visibleRepos.map((repo, index) => (
                <Link
                  key={repo.id}
                  to={`/repos/${repo.fullName}`}
                  className="panel panel-hover group flex flex-col p-5 animate-rise"
                  style={{ animationDelay: `${Math.min(index, 8) * 40}ms` }}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <span
                        className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-white/10 bg-gradient-to-br font-mono text-[11px] font-semibold ${avatarGradient(repo.name)}`}
                      >
                        {initials(repo.name)}
                      </span>
                      <div className="min-w-0">
                        <p className="truncate text-[13px] font-semibold text-white group-hover:text-cyan-100">
                          {repo.fullName}
                        </p>
                        <p className="mt-0.5 flex items-center gap-1.5 text-[10px] text-slate-500">
                          {repo.isPrivate ? <Lock className="h-2.5 w-2.5" /> : <Globe2 className="h-2.5 w-2.5" />}
                          {repo.isPrivate ? 'Private' : 'Public'}
                          {repo.language && (
                            <>
                              <span className="text-slate-700">·</span>
                              {repo.language}
                            </>
                          )}
                          {repo.source === 'demo' && (
                            <span className="rounded border border-white/10 px-1 text-[8px] uppercase tracking-wider text-slate-500">
                              demo
                            </span>
                          )}
                        </p>
                      </div>
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <GradeBadge grade={repo.riskGrade} />
                      <span className="font-mono text-[10px] text-slate-500">{repo.riskScore}/100</span>
                    </div>
                  </div>

                  <p className="mt-3 line-clamp-2 min-h-[32px] text-[11.5px] leading-relaxed text-slate-500">
                    {repo.description ?? 'No description provided.'}
                  </p>

                  <div className="mt-3">
                    <SeverityCounts counts={repo.counts} />
                  </div>

                  <div className="mt-4 flex items-center justify-between gap-2 border-t border-white/[0.05] pt-3 text-[10px] text-slate-500">
                    <span className="inline-flex items-center gap-1">
                      <GitPullRequest className="h-3 w-3" /> {repo.openPrs} open
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <ScanLine className="h-3 w-3" /> {repo.scans} scans
                    </span>
                    <span className="ml-auto inline-flex items-center gap-1 text-slate-600">
                      {repo.lastScanAt ? timeAgo(repo.lastScanAt) : 'never scanned'}
                      <ChevronRight className="h-3 w-3 transition group-hover:translate-x-0.5 group-hover:text-cyan-300" />
                    </span>
                  </div>
                </Link>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}
