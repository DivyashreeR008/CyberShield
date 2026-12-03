/** Slide-over finding detail with AI analysis and triage actions. */
import { useEffect, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link } from 'react-router-dom';
import {
  Ban,
  CheckCircle2,
  ExternalLink,
  Eye,
  GitPullRequest,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  TriangleAlert,
  Wrench,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useToast } from '../lib/hooks';
import { CATEGORY_LABEL, formatDateTime, timeAgo } from '../lib/format';
import type { Finding, FindingStatus } from '../lib/types';
import { CodeSnippet } from './CodeSnippet';
import { ExploitabilityMeter } from './charts';
import {
  CopyButton,
  ScorePill,
  SeverityBadge,
  Spinner,
  StatusBadge,
  TaintBadge,
} from './ui';

const STATUS_LABEL: Record<FindingStatus, string> = {
  open: 'Open',
  acknowledged: 'Acknowledged',
  resolved: 'Resolved',
  false_positive: 'False positive',
};

function Meta({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2">
      <p className="text-[9px] font-semibold uppercase tracking-[0.14em] text-slate-500">{label}</p>
      <div className="mt-1 text-[12px] text-slate-300">{value}</div>
    </div>
  );
}

function SectionTitle({ children }: { children: ReactNode }) {
  return (
    <h3 className="mb-2.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">
      {children}
    </h3>
  );
}

export function FindingDetail({
  findingId,
  initial,
  onClose,
  onChanged,
}: {
  findingId: string | null;
  initial?: Finding | null;
  onClose: () => void;
  onChanged?: () => void;
}) {
  const detail = useApi(
    () => (findingId ? api.finding(findingId) : Promise.resolve(null)),
    [findingId],
  );
  const [busy, setBusy] = useState<FindingStatus | null>(null);
  const { toast } = useToast();

  useEffect(() => {
    if (!findingId) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = previous;
      document.removeEventListener('keydown', onKey);
    };
  }, [findingId, onClose]);

  if (!findingId) return null;

  const fetched = detail.data && detail.data.finding.id === findingId ? detail.data.finding : null;
  const finding = fetched ?? (initial && initial.id === findingId ? initial : null);
  const rule = detail.data && detail.data.finding.id === findingId ? detail.data.rule : null;

  const updateStatus = async (status: FindingStatus) => {
    if (!finding) return;
    setBusy(status);
    try {
      await api.updateFindingStatus(finding.id, status);
      toast(`Finding marked ${STATUS_LABEL[status].toLowerCase()}`, 'success');
      detail.refetch();
      onChanged?.();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setBusy(null);
    }
  };

  return createPortal(
    <div className="fixed inset-0 z-[85]">
      <div className="absolute inset-0 bg-black/65 backdrop-blur-sm animate-fade" onClick={onClose} />
      <aside
        className="absolute inset-y-0 right-0 flex w-full max-w-[700px] flex-col border-l border-white/10 bg-[#08111d] shadow-2xl shadow-black/70 animate-slide-in"
        role="dialog"
        aria-modal="true"
        aria-label="Finding details"
      >
        <header className="flex items-start justify-between gap-4 border-b border-white/[0.07] bg-[#08111d]/95 px-5 py-4 backdrop-blur">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {finding ? (
                <>
                  <SeverityBadge severity={finding.severity} />
                  <span className="font-mono text-[10px] text-slate-500">{finding.ruleId}</span>
                  <StatusBadge status={finding.status} />
                </>
              ) : (
                <span className="text-[10px] uppercase tracking-wider text-slate-500">Finding</span>
              )}
            </div>
            <h2 className="mt-2 text-[17px] font-semibold leading-tight text-white">
              {finding?.ruleName ?? 'Loading finding…'}
            </h2>
            {finding && (
              <p className="mt-1 truncate font-mono text-[10px] text-slate-500">
                {finding.repoFullName} · {finding.file}:{finding.lineStart}
              </p>
            )}
          </div>
          <button
            onClick={onClose}
            className="rounded-md p-1 text-slate-500 transition hover:bg-white/[0.06] hover:text-slate-200"
            aria-label="Close finding details"
          >
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto">
          {!finding ? (
            detail.error ? (
              <div className="flex h-full flex-col items-center justify-center gap-3 px-8 text-center">
                <TriangleAlert className="h-6 w-6 text-rose-300" />
                <p className="text-sm text-slate-300">Unable to load this finding</p>
                <p className="max-w-sm text-xs text-slate-500">{detail.error}</p>
              </div>
            ) : (
              <div className="flex h-full items-center justify-center">
                <Spinner className="h-6 w-6 text-cyan-300" />
              </div>
            )
          ) : (
            <div className="space-y-6 px-5 py-5">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge status={finding.status} />
                <TaintBadge taint={finding.taint} />
                <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                  {CATEGORY_LABEL[finding.category]}
                </span>
                <span className="ml-auto flex items-center gap-1 text-[10px] text-slate-500">
                  <ScorePill score={finding.score} />
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                <Meta label="Confidence" value={<span className="capitalize">{finding.confidence}</span>} />
                <Meta label="Occurrences" value={`${finding.occurrences}×`} />
                <Meta label="Last seen" value={timeAgo(finding.lastSeenAt)} />
                <Meta label="First seen" value={formatDateTime(finding.firstSeenAt)} />
                <Meta
                  label="CWE"
                  value={<span className="font-mono text-[11px]">{finding.cwe ?? '—'}</span>}
                />
                <Meta
                  label="OWASP"
                  value={
                    <span className="text-[11px]" title={finding.owasp}>
                      {finding.owasp ?? '—'}
                    </span>
                  }
                />
              </div>

              <div className="rounded-lg border border-white/[0.07] bg-white/[0.02] px-3.5 py-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Link
                    to={`/pulls/${finding.pullRequestId}`}
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-cyan-300 transition hover:text-cyan-200"
                  >
                    <GitPullRequest className="h-3.5 w-3.5" />
                    {finding.repoFullName} #{finding.prNumber}
                  </Link>
                  <CopyButton value={`${finding.file}:${finding.lineStart}`} label="Copy path" />
                </div>
                <p className="mt-1.5 break-all font-mono text-[11px] text-slate-400">
                  {finding.file}:{finding.lineStart}
                  {finding.lineEnd !== finding.lineStart ? `–${finding.lineEnd}` : ''}
                </p>
              </div>

              {finding.snippet.length > 0 && (
                <section>
                  <SectionTitle>Vulnerable code</SectionTitle>
                  <CodeSnippet
                    lines={finding.snippet}
                    file={finding.file}
                    severity={finding.severity}
                    highlightStart={finding.lineStart}
                    highlightEnd={finding.lineEnd}
                  />
                </section>
              )}

              <section>
                <SectionTitle>Analysis</SectionTitle>
                <p className="text-[13px] leading-relaxed text-slate-300">{finding.message}</p>
                <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-orange-400/15 bg-orange-400/[0.04] px-3.5 py-3">
                  <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-300" />
                  <div>
                    <p className="text-[9px] font-semibold uppercase tracking-[0.14em] text-orange-300/80">
                      Impact
                    </p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-400">{finding.impact}</p>
                  </div>
                </div>
              </section>

              <section>
                <SectionTitle>AI analysis</SectionTitle>
                {finding.ai ? (
                  <div className="rounded-xl border border-cyan-400/20 bg-gradient-to-br from-cyan-400/[0.06] via-transparent to-violet-400/[0.04] p-4">
                    <div className="flex items-center gap-2.5">
                      <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-400/25 bg-cyan-400/10">
                        <Sparkles className="h-4 w-4 text-cyan-300" />
                      </span>
                      <div>
                        <p className="text-xs font-semibold text-slate-100">
                          {finding.ai.source === 'llm' ? 'LLM analysis' : 'CyberShield AI'}
                        </p>
                        <p className="text-[10px] text-slate-500">
                          {finding.ai.source === 'llm'
                            ? finding.ai.model ?? 'OpenAI-compatible model'
                            : 'Deterministic security reasoning engine'}
                        </p>
                      </div>
                      <span className="ml-auto text-[9px] uppercase tracking-[0.14em] text-slate-500">
                        Exploitability
                      </span>
                    </div>
                    <p className="mt-3 text-[13px] leading-relaxed text-slate-300">{finding.ai.summary}</p>
                    <div className="mt-3">
                      <ExploitabilityMeter value={finding.ai.exploitability} />
                    </div>
                    <div className="mt-3 rounded-lg border border-white/[0.06] bg-black/20 px-3.5 py-3">
                      <p className="text-[9px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                        Attack scenario
                      </p>
                      <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                        {finding.ai.exploitScenario}
                      </p>
                    </div>
                    <div className="mt-3">
                      <p className="mb-1.5 text-[9px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                        Suggested fix
                      </p>
                      <pre className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-white/[0.06] bg-[#060d17] px-3.5 py-3 font-mono text-[11px] leading-relaxed text-emerald-200/80">
                        {finding.ai.fixSuggestion}
                      </pre>
                    </div>
                  </div>
                ) : (
                  <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-4 py-4 text-xs text-slate-500">
                    No AI narrative is attached to this finding. Re-run the scan to generate one.
                  </div>
                )}
              </section>

              <section>
                <SectionTitle>Remediation</SectionTitle>
                <div className="flex items-start gap-2.5 rounded-lg border border-emerald-400/15 bg-emerald-400/[0.035] px-3.5 py-3">
                  <Wrench className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-300" />
                  <p className="text-xs leading-relaxed text-slate-300">{finding.remediation}</p>
                </div>
              </section>

              {rule && (
                <section>
                  <SectionTitle>Rule context</SectionTitle>
                  <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-4 py-3.5">
                    <p className="text-xs leading-relaxed text-slate-400">{rule.description}</p>
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      <span className="chip border-white/10 bg-white/[0.03] text-slate-400">
                        Scope: {rule.scope}
                      </span>
                      {rule.languages?.map((lang) => (
                        <span key={lang} className="chip border-white/10 bg-white/[0.03] text-slate-400">
                          {lang}
                        </span>
                      ))}
                    </div>
                    {rule.fixExample && (
                      <pre className="mt-3 overflow-x-auto whitespace-pre-wrap rounded-lg border border-white/[0.06] bg-[#060d17] px-3.5 py-3 font-mono text-[11px] leading-relaxed text-slate-300">
                        {rule.fixExample}
                      </pre>
                    )}
                    {rule.references.length > 0 && (
                      <ul className="mt-3 space-y-1.5 border-t border-white/[0.06] pt-3">
                        {rule.references.map((ref) => (
                          <li key={ref}>
                            <a
                              href={ref}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="inline-flex items-start gap-1.5 break-all text-[11px] text-cyan-300/80 transition hover:text-cyan-200"
                            >
                              <ExternalLink className="mt-0.5 h-3 w-3 shrink-0" />
                              {ref}
                            </a>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </section>
              )}
            </div>
          )}
        </div>

        {finding && (
          <footer className="border-t border-white/[0.07] bg-[#070f19] px-5 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">
                <ShieldAlert className="h-3 w-3" /> Triage
              </span>
              <div className="ml-auto flex flex-wrap items-center gap-1.5">
                <button
                  className="btn btn-sm"
                  disabled={busy !== null || finding.status === 'acknowledged'}
                  onClick={() => void updateStatus('acknowledged')}
                >
                  {busy === 'acknowledged' ? <Spinner className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
                  Acknowledge
                </button>
                <button
                  className="btn btn-sm border-emerald-400/25 bg-emerald-400/10 text-emerald-200 hover:bg-emerald-400/20 hover:text-white"
                  disabled={busy !== null || finding.status === 'resolved'}
                  onClick={() => void updateStatus('resolved')}
                >
                  {busy === 'resolved' ? <Spinner className="h-3 w-3" /> : <CheckCircle2 className="h-3 w-3" />}
                  Resolve
                </button>
                <button
                  className="btn btn-sm"
                  disabled={busy !== null || finding.status === 'false_positive'}
                  onClick={() => void updateStatus('false_positive')}
                >
                  {busy === 'false_positive' ? <Spinner className="h-3 w-3" /> : <Ban className="h-3 w-3" />}
                  False positive
                </button>
                {finding.status !== 'open' && (
                  <button
                    className="btn btn-sm"
                    disabled={busy !== null}
                    onClick={() => void updateStatus('open')}
                  >
                    {busy === 'open' ? <Spinner className="h-3 w-3" /> : <RotateCcw className="h-3 w-3" />}
                    Reopen
                  </button>
                )}
              </div>
            </div>
          </footer>
        )}
      </aside>
    </div>,
    document.body,
  );
}
