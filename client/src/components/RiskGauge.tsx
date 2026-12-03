/** SVG risk gauge used across the Security Center. */
import { useId } from 'react';
import { riskHex } from '../lib/format';

export function RiskGauge({
  score,
  size = 148,
  label = 'Risk score',
}: {
  score: number;
  size?: number;
  label?: string;
}) {
  const gradientId = `risk-${useId().replace(/[^a-zA-Z0-9]/g, '')}`;
  const radius = 70;
  const circumference = 2 * Math.PI * radius;
  const color = riskHex(score);
  const dash = (Math.min(100, Math.max(0, score)) / 100) * circumference;

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg viewBox="0 0 180 180" className="h-full w-full" role="img" aria-label={`${label}: ${score} of 100`}>
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.45" />
            <stop offset="100%" stopColor={color} />
          </linearGradient>
        </defs>
        <circle cx="90" cy="90" r={radius} fill="none" stroke="rgba(255,255,255,0.055)" strokeWidth="11" />
        <g transform="rotate(-90 90 90)">
          <circle
            cx="90"
            cy="90"
            r={radius}
            fill="none"
            stroke={`url(#${gradientId})`}
            strokeWidth="11"
            strokeLinecap="round"
            strokeDasharray={`${dash} ${circumference}`}
            style={{ transition: 'stroke-dasharray 700ms cubic-bezier(0.22, 1, 0.36, 1)' }}
          />
        </g>
        <circle cx="90" cy="90" r="56" fill="rgba(255,255,255,0.012)" stroke="rgba(255,255,255,0.04)" />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="flex items-baseline gap-0.5">
          <span className="font-mono text-[32px] font-semibold leading-none tracking-tight text-white">
            {Math.round(score)}
          </span>
          <span className="text-[10px] text-slate-500">/100</span>
        </div>
        <span className="mt-1.5 text-[9px] font-medium uppercase tracking-[0.18em] text-slate-500">
          {label}
        </span>
      </div>
    </div>
  );
}
