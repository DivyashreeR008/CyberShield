/** Display helpers: severity/status theming, dates, formatting. */
import type { FindingStatus, Repository, RiskGrade, RuleCategory, Severity } from './types';

export type RepositorySort = 'risk' | 'name' | 'lastScan' | 'findings';

export function isRepositorySort(value: string | null): value is RepositorySort {
  return value === 'risk' || value === 'name' || value === 'lastScan' || value === 'findings';
}

export function filterRepos(repos: Repository[], query: string): Repository[] {
  const search = query.trim().toLowerCase();
  if (!search) return repos;

  return repos.filter((repo) =>
    [repo.fullName, repo.description, repo.language]
      .some((value) => value?.toLowerCase().includes(search)),
  );
}

export function sortRepos(repos: Repository[], sort: RepositorySort): Repository[] {
  const byName = (left: Repository, right: Repository) =>
    left.fullName.localeCompare(right.fullName) || left.id.localeCompare(right.id);
  const scanTime = (repo: Repository) => {
    if (!repo.lastScanAt) return null;
    const time = Date.parse(repo.lastScanAt);
    return Number.isNaN(time) ? null : time;
  };

  return [...repos].sort((left, right) => {
    if (sort === 'name') return byName(left, right);

    let comparison = 0;
    if (sort === 'risk') {
      comparison = (right.riskScore ?? 0) - (left.riskScore ?? 0);
    } else if (sort === 'findings') {
      comparison = totalFindings(right.counts ?? {}) - totalFindings(left.counts ?? {});
    } else {
      const leftTime = scanTime(left);
      const rightTime = scanTime(right);
      comparison = leftTime === null ? (rightTime === null ? 0 : 1)
        : rightTime === null ? -1
          : rightTime - leftTime;
    }
    return comparison || byName(left, right);
  });
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export interface SeverityMeta {
  label: string;
  hex: string;
  badge: string;
  dot: string;
  text: string;
  bar: string;
  ring: string;
}

export const SEVERITY_META: Record<Severity, SeverityMeta> = {
  critical: {
    label: 'Critical',
    hex: '#fb7185',
    badge: 'border-rose-400/30 bg-rose-500/10 text-rose-300',
    dot: 'bg-rose-400',
    text: 'text-rose-300',
    bar: 'bg-rose-400',
    ring: 'ring-rose-400/30',
  },
  high: {
    label: 'High',
    hex: '#fb923c',
    badge: 'border-orange-400/30 bg-orange-500/10 text-orange-300',
    dot: 'bg-orange-400',
    text: 'text-orange-300',
    bar: 'bg-orange-400',
    ring: 'ring-orange-400/30',
  },
  medium: {
    label: 'Medium',
    hex: '#fbbf24',
    badge: 'border-amber-400/30 bg-amber-500/10 text-amber-300',
    dot: 'bg-amber-400',
    text: 'text-amber-300',
    bar: 'bg-amber-400',
    ring: 'ring-amber-400/30',
  },
  low: {
    label: 'Low',
    hex: '#38bdf8',
    badge: 'border-sky-400/30 bg-sky-500/10 text-sky-300',
    dot: 'bg-sky-400',
    text: 'text-sky-300',
    bar: 'bg-sky-400',
    ring: 'ring-sky-400/30',
  },
  info: {
    label: 'Info',
    hex: '#94a3b8',
    badge: 'border-slate-400/30 bg-slate-500/10 text-slate-300',
    dot: 'bg-slate-400',
    text: 'text-slate-300',
    bar: 'bg-slate-400',
    ring: 'ring-slate-400/30',
  },
};

export const STATUS_META: Record<FindingStatus, { label: string; className: string }> = {
  open: { label: 'Open', className: 'border-rose-400/25 bg-rose-500/[0.08] text-rose-300' },
  acknowledged: { label: 'Acknowledged', className: 'border-amber-400/25 bg-amber-500/[0.08] text-amber-300' },
  resolved: { label: 'Resolved', className: 'border-emerald-400/25 bg-emerald-500/[0.08] text-emerald-300' },
  false_positive: { label: 'False positive', className: 'border-slate-400/25 bg-slate-500/[0.08] text-slate-400' },
};

export const GRADE_META: Record<RiskGrade, { text: string; ring: string; hex: string }> = {
  A: { text: 'text-emerald-300', ring: 'border-emerald-400/30 bg-emerald-500/10', hex: '#34d399' },
  B: { text: 'text-teal-300', ring: 'border-teal-400/30 bg-teal-500/10', hex: '#2dd4bf' },
  C: { text: 'text-amber-300', ring: 'border-amber-400/30 bg-amber-500/10', hex: '#fbbf24' },
  D: { text: 'text-orange-300', ring: 'border-orange-400/30 bg-orange-500/10', hex: '#fb923c' },
  F: { text: 'text-rose-300', ring: 'border-rose-400/30 bg-rose-500/10', hex: '#fb7185' },
};

export const CATEGORY_LABEL: Record<RuleCategory, string> = {
  secrets: 'Exposed Secrets',
  injection: 'Injection',
  authentication: 'Authentication',
  cryptography: 'Cryptography',
  configuration: 'Configuration',
  dependencies: 'Dependencies',
  'data-exposure': 'Data Exposure',
};

export const TRIGGER_LABEL: Record<string, string> = {
  webhook: 'Webhook',
  manual: 'Manual',
  demo: 'Demo',
  api: 'API',
};

export function formatDate(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatDateTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function timeAgo(iso?: string | null): string {
  if (!iso) return '—';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '—';
  const seconds = Math.round((Date.now() - then) / 1000);
  if (seconds < 45) return 'just now';
  if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)}h ago`;
  if (seconds < 86400 * 30) return `${Math.round(seconds / 86400)}d ago`;
  return formatDate(iso);
}

export function formatDuration(ms?: number | null): string {
  if (ms === undefined || ms === null) return '—';
  if (ms < 1000) return `${ms}ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)}s`;
  const totalSeconds = Math.round(s);
  const m = Math.floor(totalSeconds / 60);
  return `${m}m ${totalSeconds % 60}s`;
}

export function pluralize(count: number, singular: string, plural?: string): string {
  return `${count} ${count === 1 ? singular : (plural ?? `${singular}s`)}`;
}

export function totalFindings(counts: Record<string, number>): number {
  return SEVERITY_ORDER.reduce((acc, s) => acc + (counts[s] ?? 0), 0);
}

export function shortSha(sha?: string | null): string {
  return sha ? sha.slice(0, 7) : '—';
}

export function riskLabel(score: number): string {
  if (score < 10) return 'Minimal';
  if (score < 30) return 'Low';
  if (score < 55) return 'Moderate';
  if (score < 80) return 'Elevated';
  return 'Severe';
}

export function riskHex(score: number): string {
  if (score >= 80) return '#fb7185';
  if (score >= 55) return '#fb923c';
  if (score >= 30) return '#fbbf24';
  if (score > 0) return '#38bdf8';
  return '#34d399';
}

export function scoreClass(score: number): string {
  if (score >= 85) return 'text-rose-300';
  if (score >= 70) return 'text-orange-300';
  if (score >= 50) return 'text-amber-300';
  if (score >= 30) return 'text-sky-300';
  return 'text-slate-400';
}

export function initials(name: string): string {
  return name
    .split(/[\/\-_. ]/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]?.toUpperCase() ?? '')
    .join('');
}
