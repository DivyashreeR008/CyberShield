/** Detection rule catalog with implementation guidance. */
import { useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  ArrowRight,
  BookOpenCheck,
  ExternalLink,
  Layers,
  Search,
  ShieldAlert,
  Wrench,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi } from '../lib/hooks';
import { CATEGORY_LABEL, SEVERITY_META, SEVERITY_ORDER } from '../lib/format';
import type { RuleInfo, Severity } from '../lib/types';
import {
  EmptyState,
  ErrorPanel,
  LoadingPage,
  Modal,
  PageHeader,
  SectionCard,
  SeverityBadge,
  StatCard,
} from '../components/ui';

export function RulesPage() {
  const rules = useApi(() => api.rules(), []);
  const [searchParams] = useSearchParams();
  const [query, setQuery] = useState(() => searchParams.get('rule') ?? '');
  const [category, setCategory] = useState('all');
  const [severity, setSeverity] = useState<'all' | Severity>('all');
  const [selected, setSelected] = useState<RuleInfo | null>(null);

  const items = rules.data?.items ?? [];

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((rule) => {
      const matchesQuery =
        !q ||
        rule.name.toLowerCase().includes(q) ||
        rule.id.toLowerCase().includes(q) ||
        rule.description.toLowerCase().includes(q) ||
        (rule.cwe ?? '').toLowerCase().includes(q);
      return (
        matchesQuery &&
        (category === 'all' || rule.category === category) &&
        (severity === 'all' || rule.severity === severity)
      );
    });
  }, [items, query, category, severity]);

  const openMapped = items.reduce((acc, rule) => acc + rule.openFindings, 0);
  const categoryCount = new Set(items.map((rule) => rule.category)).size;

  if (rules.loading && !rules.data) return <LoadingPage />;
  if (rules.error && !rules.data) {
    return (
      <div>
        <PageHeader eyebrow="Detection" title="Detection rules" />
        <ErrorPanel message={rules.error} onRetry={rules.refetch} />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        eyebrow="Detection"
        title="Detection rules"
        description="The static-analysis and AI-assisted rule set CyberShield applies to every changed line — mapped to CWE and OWASP guidance."
        actions={
          <Link to="/findings" className="btn btn-sm">
            <ShieldAlert className="h-3.5 w-3.5" /> Open findings
          </Link>
        }
      />

      <div className="mb-4 grid gap-3 sm:grid-cols-3">
        <StatCard
          label="Detection rules"
          value={items.length}
          sub={`${filtered.length} shown with current filters`}
          icon={<BookOpenCheck className="h-4 w-4" />}
          tone="cyan"
        />
        <StatCard
          label="Categories"
          value={categoryCount}
          sub="Secrets, injection, auth, crypto, config, deps, exposure"
          icon={<Layers className="h-4 w-4" />}
          tone="emerald"
        />
        <StatCard
          label="Mapped open findings"
          value={openMapped}
          sub="Open or acknowledged findings across the fleet"
          icon={<ShieldAlert className="h-4 w-4" />}
          tone="rose"
        />
      </div>

      <div className="panel mb-4 space-y-3 p-3">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative min-w-0 flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search rules by name, ID, description, or CWE…"
              className="input pl-8"
              aria-label="Search detection rules"
            />
          </div>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as 'all' | Severity)}
            className="input sm:w-44"
            aria-label="Filter by severity"
          >
            <option value="all">All severities</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_META[s].label}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={() => setCategory('all')}
            className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
              category === 'all'
                ? 'border-cyan-400/30 bg-cyan-400/10 text-cyan-100'
                : 'border-white/10 bg-white/[0.02] text-slate-500 hover:text-slate-300'
            }`}
          >
            All categories
          </button>
          {rules.data?.categories.map((cat) => (
            <button
              key={cat.id}
              onClick={() => setCategory(cat.id)}
              className={`rounded-full border px-2.5 py-1 text-[11px] font-medium transition ${
                category === cat.id
                  ? 'border-cyan-400/30 bg-cyan-400/10 text-cyan-100'
                  : 'border-white/10 bg-white/[0.02] text-slate-500 hover:text-slate-300'
              }`}
            >
              {cat.label}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <EmptyState
          icon={<BookOpenCheck className="h-5 w-5" />}
          title="No rules match these filters"
          message="Try a broader search or a different category or severity."
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((rule, index) => (
            <button
              key={rule.id}
              onClick={() => setSelected(rule)}
              className="panel panel-hover group flex flex-col p-4 text-left animate-rise"
              style={{ animationDelay: `${Math.min(index, 10) * 25}ms` }}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] text-slate-500">{rule.id}</span>
                <SeverityBadge severity={rule.severity} />
              </div>
              <p className="mt-2 text-[13px] font-medium leading-snug text-slate-100 group-hover:text-white">
                {rule.name}
              </p>
              <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-slate-500">
                {rule.description}
              </p>
              <div className="mt-3 flex flex-wrap items-center gap-1.5">
                <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                  {CATEGORY_LABEL[rule.category]}
                </span>
                {rule.cwe && (
                  <span className="chip border-white/10 bg-white/[0.03] font-mono text-slate-500">
                    {rule.cwe}
                  </span>
                )}
                <span className="ml-auto text-[10px] text-slate-500">
                  {rule.openFindings > 0 ? (
                    <span className="text-rose-300/90">{rule.openFindings} open</span>
                  ) : (
                    <span className="text-slate-600">no open findings</span>
                  )}
                </span>
              </div>
            </button>
          ))}
        </div>
      )}

      <Modal
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={selected?.name}
        subtitle={selected ? `${selected.id} · ${selected.categoryLabel}` : undefined}
        size="lg"
        footer={
          selected ? (
            <>
              <button className="btn btn-sm" onClick={() => setSelected(null)}>
                Close
              </button>
              <Link
                to={`/findings?rule=${encodeURIComponent(selected.id)}`}
                className="btn btn-primary btn-sm"
                onClick={() => setSelected(null)}
              >
                View findings <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </>
          ) : null
        }
      >
        {selected && (
          <div className="space-y-5 p-5">
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={selected.severity} />
              <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                Confidence: {selected.confidence}
              </span>
              <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                Scope: {selected.scope}
              </span>
              {selected.cwe && (
                <span className="chip border-white/10 bg-white/[0.03] font-mono text-slate-400">
                  {selected.cwe}
                </span>
              )}
              {selected.owasp && (
                <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                  {selected.owasp}
                </span>
              )}
              {selected.openFindings > 0 && (
                <Link
                  to={`/findings?rule=${encodeURIComponent(selected.id)}`}
                  onClick={() => setSelected(null)}
                  className="chip border-rose-400/25 bg-rose-500/[0.08] text-rose-300 transition hover:bg-rose-500/15"
                >
                  {selected.openFindings} open
                </Link>
              )}
            </div>

            <section>
              <h3 className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                Description
              </h3>
              <p className="text-[13px] leading-relaxed text-slate-300">{selected.description}</p>
            </section>

            <div className="flex items-start gap-2.5 rounded-lg border border-orange-400/15 bg-orange-400/[0.04] px-3.5 py-3">
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-300" />
              <div>
                <p className="text-[9px] font-semibold uppercase tracking-[0.14em] text-orange-300/80">
                  Impact
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{selected.impact}</p>
              </div>
            </div>

            <div className="flex items-start gap-2.5 rounded-lg border border-emerald-400/15 bg-emerald-400/[0.035] px-3.5 py-3">
              <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
              <div>
                <p className="text-[9px] font-semibold uppercase tracking-[0.14em] text-emerald-300/80">
                  Remediation
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-400">{selected.remediation}</p>
              </div>
            </div>

            {selected.fixExample && (
              <section>
                <h3 className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                  Secure example
                </h3>
                <pre className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-white/[0.06] bg-[#060d17] px-3.5 py-3 font-mono text-[11px] leading-relaxed text-emerald-200/80">
                  {selected.fixExample}
                </pre>
              </section>
            )}

            {selected.languages && selected.languages.length > 0 && (
              <section>
                <h3 className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                  Languages
                </h3>
                <div className="flex flex-wrap gap-1.5">
                  {selected.languages.map((language) => (
                    <span key={language} className="chip border-white/10 bg-white/[0.03] text-slate-400">
                      {language}
                    </span>
                  ))}
                </div>
              </section>
            )}

            {selected.references.length > 0 && (
              <section>
                <h3 className="mb-1.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                  References
                </h3>
                <ul className="space-y-1.5">
                  {selected.references.map((reference) => (
                    <li key={reference}>
                      <a
                        href={reference}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="inline-flex items-start gap-1.5 break-all text-[11px] text-cyan-300/80 transition hover:text-cyan-200"
                      >
                        <ExternalLink className="mt-0.5 h-3 w-3 shrink-0" />
                        {reference}
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>
        )}
      </Modal>
    </div>
  );
}
