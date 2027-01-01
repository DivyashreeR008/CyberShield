/** Hand-rolled SVG/CSS charts — no chart library needed. */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { ScanCounts, Severity, TrendPoint } from '../lib/types';
import { SEVERITY_META, SEVERITY_ORDER } from '../lib/format';

const EMPTY_COUNTS = (): ScanCounts => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

interface Bucket {
  start: string;
  end: string;
  counts: ScanCounts;
  total: number;
  scans: number;
}

function bucketPoints(points: TrendPoint[], maxBars = 30): Bucket[] {
  const size = Math.max(1, Math.ceil(points.length / maxBars));
  const buckets: Bucket[] = [];
  for (let i = 0; i < points.length; i += size) {
    const slice = points.slice(i, i + size);
    const counts = EMPTY_COUNTS();
    let scans = 0;
    for (const p of slice) {
      for (const s of SEVERITY_ORDER) counts[s] += p.counts[s] ?? 0;
      scans += p.scans;
    }
    buckets.push({
      start: slice[0].date,
      end: slice[slice.length - 1].date,
      counts,
      total: SEVERITY_ORDER.reduce((acc, s) => acc + counts[s], 0),
      scans,
    });
  }
  return buckets;
}

function dayLabel(date: string): string {
  const d = new Date(`${date}T00:00:00`);
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

export function TrendChart({ points, height = 188 }: { points: TrendPoint[]; height?: number }) {
  const buckets = bucketPoints(points);
  const max = Math.max(1, ...buckets.map((b) => b.total));
  const [hover, setHover] = useState<number | null>(null);
  const [focused, setFocused] = useState<number | null>(null);
  const active = hover ?? focused;
  const empty = buckets.every((b) => b.total === 0);
  const mid = Math.round(max / 2);
  const labelEvery = Math.max(1, Math.ceil(buckets.length / 6));

  return (
    <div>
      <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1.5">
        {SEVERITY_ORDER.map((s) => (
          <span key={s} className="inline-flex items-center gap-1.5 text-[10px] text-slate-500">
            <span className="h-1.5 w-1.5 rounded-full" style={{ background: SEVERITY_META[s].hex }} />
            {SEVERITY_META[s].label}
          </span>
        ))}
      </div>
      <div className="relative pl-7">
        <div
          className="pointer-events-none absolute bottom-0 left-0 top-0 flex w-6 flex-col justify-between text-right font-mono text-[9px] text-slate-600"
          style={{ height }}
        >
          <span>{max}</span>
          <span>{mid}</span>
          <span>0</span>
        </div>
        <div className="relative" style={{ height }} onMouseLeave={() => setHover(null)}>
          <div className="pointer-events-none absolute inset-0 flex flex-col justify-between">
            {[0, 1, 2].map((i) => (
              <div key={i} className="border-t border-dashed border-white/[0.05]" />
            ))}
          </div>
          {empty && (
            <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center">
              <p className="rounded-full border border-white/[0.06] bg-[#0a1320]/90 px-3 py-1 text-[11px] text-slate-500">
                No findings recorded in this period
              </p>
            </div>
          )}
          <div className="relative flex h-full items-end gap-[3px]">
            {buckets.map((bucket, i) => {
              const startDate = dayLabel(bucket.start);
              const date = bucket.end === bucket.start ? startDate : `${startDate} – ${dayLabel(bucket.end)}`;
              const severityCounts = SEVERITY_ORDER.map(
                (s) => `${SEVERITY_META[s].label}: ${bucket.counts[s]}`
              ).join(', ');
              const align =
                i < 3
                  ? 'left-0 translate-x-0'
                  : i > buckets.length - 4
                    ? 'right-0 left-auto translate-x-0'
                    : 'left-1/2 -translate-x-1/2';
              return (
                <div
                  key={bucket.start}
                  className="group relative flex h-full flex-1 cursor-default flex-col-reverse focus-visible:outline focus-visible:outline-offset-2 focus-visible:outline-sky-400"
                  role="img"
                  tabIndex={0}
                  aria-label={`${date}, ${bucket.total} total findings, ${severityCounts}, ${bucket.scans} scans`}
                  onFocus={() => {
                    setHover(null);
                    setFocused(i);
                  }}
                  onBlur={() => {
                    setFocused(null);
                    setHover((current) => current === i ? null : current);
                  }}
                  onKeyDown={(event) => {
                    if (event.key === 'Escape') {
                      setHover(null);
                      setFocused(null);
                    }
                  }}
                  onMouseEnter={() => setHover(i)}
                >
                  {SEVERITY_ORDER.map((s) => {
                    const count = bucket.counts[s];
                    if (!count) return null;
                    return (
                      <div
                        key={s}
                        className="w-full shrink-0 rounded-[2px] transition-opacity group-hover:opacity-100"
                        style={{
                          height: `${(count / max) * 100}%`,
                          minHeight: 2,
                          background: SEVERITY_META[s].hex,
                          opacity: active === null || active === i ? 1 : 0.55,
                          marginBottom: 2,
                        }}
                      />
                    );
                  })}
                  {active === i && (
                    <div
                      className={`pointer-events-none absolute bottom-full z-20 mb-2 w-44 rounded-lg border border-white/10 bg-[#0b1523]/98 p-3 text-left shadow-2xl shadow-black/60 ${align}`}
                    >
                      <p className="mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        {date}
                      </p>
                      <div className="space-y-1">
                        {SEVERITY_ORDER.filter((s) => bucket.counts[s] > 0).map((s) => (
                          <div key={s} className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="inline-flex items-center gap-1.5 text-slate-400">
                              <span
                                className="h-1.5 w-1.5 rounded-full"
                                style={{ background: SEVERITY_META[s].hex }}
                              />
                              {SEVERITY_META[s].label}
                            </span>
                            <span className="font-mono text-slate-200">{bucket.counts[s]}</span>
                          </div>
                        ))}
                        {bucket.total === 0 && (
                          <p className="text-[11px] text-slate-500">No new findings</p>
                        )}
                      </div>
                      <div className="mt-2 flex items-center justify-between border-t border-white/[0.07] pt-1.5 text-[10px] text-slate-500">
                        <span>Scans</span>
                        <span className="font-mono text-slate-300">{bucket.scans}</span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
        <div className="mt-2 flex font-mono text-[9px] text-slate-600">
          {buckets.map((b, i) => (
            <span
              key={b.start}
              className={`flex-1 whitespace-nowrap ${
                i === 0 ? 'text-left' : i === buckets.length - 1 ? 'text-right' : 'text-center'
              }`}
            >
              {i % labelEvery === 0 || i === buckets.length - 1 ? dayLabel(b.start) : ''}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

export function SeverityDonut({
  counts,
  centerLabel = 'open findings',
}: {
  counts: ScanCounts;
  centerLabel?: string;
}) {
  const total = SEVERITY_ORDER.reduce((acc, s) => acc + (counts[s] ?? 0), 0);
  const radius = 62;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row">
      <div className="relative h-40 w-40 shrink-0">
        <svg viewBox="0 0 160 160" className="h-full w-full" role="img" aria-label={`${total} ${centerLabel}`}>
          <g transform="rotate(-90 80 80)">
            <circle cx="80" cy="80" r={radius} fill="none" stroke="rgba(255,255,255,0.05)" strokeWidth="15" />
            {SEVERITY_ORDER.map((s) => {
              const value = counts[s] ?? 0;
              if (!value) return null;
              const length = (value / Math.max(1, total)) * circumference;
              const segment = Math.max(0, length - 3);
              const circle = (
                <circle
                  key={s}
                  cx="80"
                  cy="80"
                  r={radius}
                  fill="none"
                  stroke={SEVERITY_META[s].hex}
                  strokeWidth="15"
                  strokeDasharray={`${segment} ${circumference - segment}`}
                  strokeDashoffset={-offset}
                />
              );
              offset += length;
              return circle;
            })}
          </g>
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-3xl font-semibold leading-none text-white">{total}</span>
          <span className="mt-1.5 max-w-[90px] text-center text-[9px] uppercase leading-tight tracking-[0.14em] text-slate-500">
            {centerLabel}
          </span>
        </div>
      </div>
      <div className="w-full space-y-2">
        {SEVERITY_ORDER.map((s) => {
          const value = counts[s] ?? 0;
          const pct = total ? Math.round((value / total) * 100) : 0;
          return (
            <div key={s} className="flex items-center gap-2 text-[11px]">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: SEVERITY_META[s].hex }} />
              <span className="flex-1 text-slate-400">{SEVERITY_META[s].label}</span>
              <span className="font-mono text-slate-300">{value}</span>
              <span className="w-8 text-right font-mono text-[10px] text-slate-600">{pct}%</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export interface BarItem {
  key: string;
  label: string;
  sub?: string;
  value: number;
  severity?: Severity;
  href?: string;
}

export function BarList({ items, emptyLabel = 'Nothing to show yet.' }: { items: BarItem[]; emptyLabel?: string }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return <p className="py-6 text-center text-xs text-slate-500">{emptyLabel}</p>;

  return (
    <div className="space-y-1">
      {items.map((item) => {
        const content = (
          <div className="rounded-lg px-2 py-2 transition hover:bg-white/[0.035]">
            <div className="flex items-baseline justify-between gap-3">
              <div className="min-w-0">
                <p className="truncate text-[12.5px] font-medium text-slate-200">{item.label}</p>
                {item.sub && <p className="truncate font-mono text-[10px] text-slate-500">{item.sub}</p>}
              </div>
              <span className="shrink-0 font-mono text-[11px] text-slate-300">{item.value}</span>
            </div>
            <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-white/[0.05]">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{
                  width: `${(item.value / max) * 100}%`,
                  background: item.severity ? SEVERITY_META[item.severity].hex : '#22d3ee',
                }}
              />
            </div>
          </div>
        );
        return item.href ? (
          <Link key={item.key} to={item.href} className="block">
            {content}
          </Link>
        ) : (
          <div key={item.key}>{content}</div>
        );
      })}
    </div>
  );
}

export function ExploitabilityMeter({ value }: { value: number }) {
  const clamped = Math.max(0, Math.min(10, Math.round(value)));
  return (
    <div className="flex items-center gap-2.5">
      <div className="flex gap-1">
        {Array.from({ length: 10 }).map((_, i) => (
          <span
            key={i}
            className={`h-3 w-1.5 rounded-sm ${
              i < clamped
                ? clamped >= 8
                  ? 'bg-rose-400'
                  : clamped >= 5
                    ? 'bg-orange-400'
                    : 'bg-amber-400'
                : 'bg-white/[0.07]'
            }`}
          />
        ))}
      </div>
      <span className="font-mono text-[11px] text-slate-400">{clamped}/10</span>
    </div>
  );
}
