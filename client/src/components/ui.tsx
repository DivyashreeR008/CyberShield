/** Shared CyberShield UI primitives. */
import { useEffect, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  Check,
  Copy,
  Loader2,
  RotateCw,
  SearchX,
  ShieldCheck,
  TriangleAlert,
  X,
} from 'lucide-react';
import type {
  FindingStatus,
  RiskGrade,
  ScanCounts,
  Severity,
  TaintState,
} from '../lib/types';
import {
  GRADE_META,
  SEVERITY_META,
  SEVERITY_ORDER,
  STATUS_META,
  scoreClass,
} from '../lib/format';
import { useCopy, useToast } from '../lib/hooks';

// ── Badges ──────────────────────────────────────────────────────────────────

export function SeverityBadge({
  severity,
  count,
  className = '',
}: {
  severity: Severity;
  count?: number;
  className?: string;
}) {
  const meta = SEVERITY_META[severity];
  return (
    <span className={`chip ${meta.badge} ${className}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dot}`} />
      {meta.label}
      {count !== undefined && <span className="font-mono opacity-80">{count}</span>}
    </span>
  );
}

export function StatusBadge({ status }: { status: FindingStatus }) {
  const meta = STATUS_META[status];
  return <span className={`chip ${meta.className}`}>{meta.label}</span>;
}

export function PrStateBadge({ state }: { state: 'open' | 'closed' | 'merged' }) {
  const meta = {
    open: 'border-emerald-400/25 bg-emerald-500/[0.08] text-emerald-300',
    merged: 'border-violet-400/25 bg-violet-500/[0.08] text-violet-300',
    closed: 'border-slate-400/25 bg-slate-500/[0.08] text-slate-400',
  }[state];
  return (
    <span className={`chip capitalize ${meta}`}>
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          state === 'open' ? 'bg-emerald-400' : state === 'merged' ? 'bg-violet-400' : 'bg-slate-400'
        }`}
      />
      {state}
    </span>
  );
}

export function GradeBadge({ grade, className = '' }: { grade: RiskGrade; className?: string }) {
  const meta = GRADE_META[grade];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${meta.ring} ${meta.text} ${className}`}
    >
      {grade}
    </span>
  );
}

export function TaintBadge({ taint }: { taint: TaintState }) {
  if (taint === 'confirmed') {
    return (
      <span className="chip border-fuchsia-400/25 bg-fuchsia-500/[0.08] text-fuchsia-300">
        <span className="h-1.5 w-1.5 rounded-full bg-fuchsia-400" />
        Taint confirmed
      </span>
    );
  }
  if (taint === 'suspected') {
    return (
      <span className="chip border-amber-400/20 bg-amber-500/[0.06] text-amber-200/90">
        <span className="h-1.5 w-1.5 rounded-full bg-amber-400" />
        Taint suspected
      </span>
    );
  }
  return null;
}

export function ScorePill({ score, className = '' }: { score: number; className?: string }) {
  return (
    <span className={`font-mono text-xs font-semibold ${scoreClass(score)} ${className}`}>
      {score}
      <span className="ml-0.5 text-[9px] font-normal text-slate-600">/100</span>
    </span>
  );
}

export function SeverityCounts({
  counts,
  className = '',
}: {
  counts: ScanCounts;
  className?: string;
}) {
  const present = SEVERITY_ORDER.filter((s) => (counts[s] ?? 0) > 0);
  if (!present.length) {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs text-emerald-300/80">
        <ShieldCheck className="h-3.5 w-3.5" />
        Clean
      </span>
    );
  }
  return (
    <div className={`flex flex-wrap items-center gap-1 ${className}`}>
      {present.map((s) => (
        <SeverityBadge key={s} severity={s} count={counts[s]} />
      ))}
    </div>
  );
}

// ── Layout helpers ──────────────────────────────────────────────────────────

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  backTo,
  backLabel = 'Back',
}: {
  eyebrow?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  backTo?: string;
  backLabel?: string;
}) {
  return (
    <div className="mb-6 animate-rise">
      {backTo && (
        <Link
          to={backTo}
          className="mb-3 inline-flex items-center gap-1 text-xs font-medium text-slate-500 transition hover:text-cyan-300"
        >
          <ChevronLeft className="h-3.5 w-3.5" />
          {backLabel}
        </Link>
      )}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="min-w-0">
          {eyebrow && (
            <div className="mb-1.5 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.18em] text-cyan-300/80">
              <span className="h-px w-5 bg-cyan-400/50" />
              {eyebrow}
            </div>
          )}
          <h1 className="text-balance text-2xl font-semibold tracking-tight text-white sm:text-[28px]">
            {title}
          </h1>
          {description && (
            <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">{description}</p>
          )}
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </div>
  );
}

export function SectionCard({
  title,
  subtitle,
  action,
  children,
  className = '',
  bodyClassName = 'p-5',
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`panel overflow-hidden ${className}`}>
      {(title || action) && (
        <header className="flex items-center justify-between gap-3 border-b border-white/[0.05] px-5 py-3.5">
          <div className="min-w-0">
            {title && <h2 className="text-[13px] font-semibold text-slate-100">{title}</h2>}
            {subtitle && <p className="mt-0.5 text-[11px] text-slate-500">{subtitle}</p>}
          </div>
          {action}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  sub,
  icon,
  tone = 'cyan',
  href,
}: {
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  icon: ReactNode;
  tone?: 'cyan' | 'rose' | 'amber' | 'emerald';
  href?: string;
}) {
  const tones: Record<string, string> = {
    cyan: 'border-cyan-400/15 bg-cyan-400/[0.07] text-cyan-300',
    rose: 'border-rose-400/15 bg-rose-400/[0.07] text-rose-300',
    amber: 'border-amber-400/15 bg-amber-400/[0.07] text-amber-300',
    emerald: 'border-emerald-400/15 bg-emerald-400/[0.07] text-emerald-300',
  };
  const body = (
    <div className="flex h-full items-start justify-between gap-3 p-4">
      <div className="min-w-0">
        <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">{label}</p>
        <div className="mt-2.5 font-mono text-[26px] font-semibold leading-none tracking-tight text-white">
          {value}
        </div>
        {sub && <div className="mt-2 text-[11px] leading-snug text-slate-500">{sub}</div>}
      </div>
      <span className={`inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border ${tones[tone]}`}>
        {icon}
      </span>
    </div>
  );
  return href ? (
    <Link to={href} className="panel panel-hover block h-full">
      {body}
    </Link>
  ) : (
    <div className="panel h-full">{body}</div>
  );
}

// ── States ──────────────────────────────────────────────────────────────────

export function Spinner({ className = 'h-4 w-4' }: { className?: string }) {
  return <Loader2 className={`animate-spin ${className}`} />;
}

export function LoadingPanel({ label = 'Loading', rows = 3 }: { label?: string; rows?: number }) {
  return (
    <div className="panel p-5" aria-busy="true" aria-label={label}>
      <div className="mb-4 h-3 w-32 animate-pulse rounded bg-white/[0.06]" />
      <div className="space-y-3">
        {Array.from({ length: rows }).map((_, i) => (
          <div
            key={i}
            className="h-9 animate-pulse rounded-lg bg-white/[0.035]"
            style={{ animationDelay: `${i * 90}ms` }}
          />
        ))}
      </div>
    </div>
  );
}

export function LoadingPage() {
  return (
    <div className="space-y-6">
      <div className="h-8 w-64 animate-pulse rounded-lg bg-white/[0.05]" />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="panel h-28 animate-pulse bg-white/[0.02]" />
        ))}
      </div>
      <LoadingPanel rows={5} />
    </div>
  );
}

export function ErrorPanel({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="panel flex flex-col items-center gap-3 border-rose-400/15 px-6 py-12 text-center">
      <span className="flex h-11 w-11 items-center justify-center rounded-full border border-rose-400/20 bg-rose-400/[0.08]">
        <TriangleAlert className="h-5 w-5 text-rose-300" />
      </span>
      <div>
        <p className="text-sm font-medium text-slate-100">Something went wrong</p>
        <p className="mx-auto mt-1 max-w-md text-xs leading-relaxed text-slate-500">{message}</p>
      </div>
      {onRetry && (
        <button className="btn btn-sm mt-1" onClick={onRetry}>
          <RotateCw className="h-3.5 w-3.5" /> Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  message,
  action,
  className = '',
}: {
  icon?: ReactNode;
  title: string;
  message?: string;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`flex flex-col items-center justify-center gap-3 rounded-xl border border-dashed border-white/10 px-6 py-12 text-center ${className}`}
    >
      <span className="flex h-11 w-11 items-center justify-center rounded-full border border-white/10 bg-white/[0.03] text-slate-500">
        {icon ?? <SearchX className="h-5 w-5" />}
      </span>
      <div>
        <p className="text-sm font-medium text-slate-200">{title}</p>
        {message && <p className="mx-auto mt-1 max-w-sm text-xs leading-relaxed text-slate-500">{message}</p>}
      </div>
      {action}
    </div>
  );
}

// ── Controls ────────────────────────────────────────────────────────────────

export function CopyButton({ value, label = 'Copy' }: { value: string; label?: string }) {
  const copy = useCopy();
  const { toast } = useToast();
  return (
    <button
      type="button"
      className="inline-flex items-center gap-1.5 rounded-md px-1.5 py-1 text-[11px] text-slate-500 transition hover:bg-white/[0.05] hover:text-slate-200"
      onClick={() => {
        void copy(value);
        toast('Copied to clipboard', 'info');
      }}
      title={label}
    >
      <Copy className="h-3 w-3" />
      {label}
    </button>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-4 py-2">
      <div className="min-w-0">
        <p className="text-[13px] font-medium text-slate-200">{label}</p>
        {description && <p className="mt-0.5 text-[11px] leading-relaxed text-slate-500">{description}</p>}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={disabled}
        onClick={() => onChange(!checked)}
        className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition ${
          checked ? 'border-cyan-400/40 bg-cyan-400/70' : 'border-white/10 bg-white/[0.07]'
        } disabled:opacity-50`}
      >
        <span
          className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform ${
            checked ? 'translate-x-[18px]' : 'translate-x-[3px]'
          }`}
        />
      </button>
    </div>
  );
}

export function Pagination({
  page,
  total,
  limit,
  onChange,
}: {
  page: number;
  total: number;
  limit: number;
  onChange: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / limit));
  if (pages <= 1) return null;
  return (
    <div className="flex items-center justify-between gap-3 border-t border-white/[0.06] px-4 py-3 text-[11px] text-slate-500">
      <span>
        Page <span className="font-mono text-slate-300">{page}</span> of {pages} · {total} total
      </span>
      <div className="flex items-center gap-2">
        <button className="btn btn-sm" disabled={page <= 1} onClick={() => onChange(page - 1)}>
          <ChevronLeft className="h-3.5 w-3.5" /> Prev
        </button>
        <button className="btn btn-sm" disabled={page >= pages} onClick={() => onChange(page + 1)}>
          Next <ChevronRight className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}

export function InlineLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <Link
      to={to}
      className="inline-flex items-center gap-1 text-xs font-medium text-cyan-300/90 transition hover:text-cyan-200"
    >
      {children}
      <ArrowRight className="h-3 w-3" />
    </Link>
  );
}

// ── Modal ───────────────────────────────────────────────────────────────────

const MODAL_SIZES = {
  sm: 'max-w-md',
  md: 'max-w-xl',
  lg: 'max-w-3xl',
  xl: 'max-w-5xl',
};

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  size = 'md',
}: {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  size?: keyof typeof MODAL_SIZES;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = previous;
    };
  }, [open, onClose]);

  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-[80] flex items-end justify-center p-0 sm:items-center sm:p-6">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm animate-fade" onClick={onClose} />
      <div
        role="dialog"
        aria-modal="true"
        className={`relative flex max-h-[92vh] w-full ${MODAL_SIZES[size]} flex-col overflow-hidden rounded-t-2xl border border-white/10 bg-[#0a1320] shadow-2xl shadow-black/60 animate-rise sm:rounded-2xl`}
      >
        {(title || subtitle) && (
          <header className="flex items-start justify-between gap-4 border-b border-white/[0.07] px-5 py-4">
            <div className="min-w-0">
              {title && <h2 className="text-base font-semibold text-white">{title}</h2>}
              {subtitle && <p className="mt-0.5 text-xs leading-relaxed text-slate-500">{subtitle}</p>}
            </div>
            <button
              onClick={onClose}
              className="rounded-md p-1 text-slate-500 transition hover:bg-white/[0.06] hover:text-slate-200"
              aria-label="Close dialog"
            >
              <X className="h-4 w-4" />
            </button>
          </header>
        )}
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
        {footer && (
          <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-white/[0.07] bg-[#08101b] px-5 py-3.5">
            {footer}
          </footer>
        )}
      </div>
    </div>,
    document.body,
  );
}

export function CheckLine({ children }: { children: ReactNode }) {
  return (
    <li className="flex items-start gap-2.5 text-[13px] leading-relaxed text-slate-300">
      <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
      <span>{children}</span>
    </li>
  );
}
