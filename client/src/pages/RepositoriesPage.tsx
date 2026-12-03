/** Repository fleet overview. */
import { Link } from 'react-router-dom';
import {
  ChevronRight,
  GitPullRequest,
  Globe2,
  Lock,
  Plus,
  ScanLine,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi } from '../lib/hooks';
import { initials, timeAgo } from '../lib/format';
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

  if (repos.loading && !repos.data) return <LoadingPage />;

  return (
    <div>
      <PageHeader
        eyebrow="Codebases"
        title="Repositories"
        description="Every repository protected by CyberShield pull request scanning, ranked by current open risk."
        actions={
          <Link to="/settings" className="btn btn-primary btn-sm">
            <Plus className="h-3.5 w-3.5" /> Connect repository
          </Link>
        }
      />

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
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {repos.data?.items.map((repo, index) => (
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
    </div>
  );
}
