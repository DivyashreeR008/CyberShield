import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  formatDate,
  formatDuration,
  initials,
  pluralize,
  riskHex,
  riskLabel,
  timeAgo,
  totalFindings,
} from './format';

describe('timeAgo', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('returns an em dash for missing or invalid dates', () => {
    expect(timeAgo(undefined)).toBe('—');
    expect(timeAgo(null)).toBe('—');
    expect(timeAgo('not-a-date')).toBe('—');
  });

  it('formats relative times deterministically using fake timers', () => {
    vi.useFakeTimers();
    const now = new Date('2026-06-15T12:00:00.000Z');
    vi.setSystemTime(now);

    expect(timeAgo(new Date(now.getTime() - 10_000).toISOString())).toBe('just now');
    expect(timeAgo(new Date(now.getTime() - 44_000).toISOString())).toBe('just now');
    expect(timeAgo(new Date(now.getTime() - 5 * 60_000).toISOString())).toBe('5m ago');
    expect(timeAgo(new Date(now.getTime() - 3 * 3600_000).toISOString())).toBe('3h ago');
    expect(timeAgo(new Date(now.getTime() - 4 * 86400_000).toISOString())).toBe('4d ago');

    const oldIso = new Date(now.getTime() - 45 * 86400_000).toISOString();
    expect(timeAgo(oldIso)).toBe(formatDate(oldIso));
  });
});

describe('formatDuration', () => {
  it('handles missing values and formats milliseconds, seconds, and minutes', () => {
    expect(formatDuration(undefined)).toBe('—');
    expect(formatDuration(null)).toBe('—');
    expect(formatDuration(0)).toBe('0ms');
    expect(formatDuration(850)).toBe('850ms');
    expect(formatDuration(1000)).toBe('1.0s');
    expect(formatDuration(12_340)).toBe('12.3s');
    expect(formatDuration(65_000)).toBe('1m 5s');
    expect(formatDuration(120_400)).toBe('2m 0s');
  });

  it('rounds to whole seconds before splitting minutes so the seconds field never shows 60', () => {
    expect(formatDuration(119_499)).toBe('1m 59s');
    expect(formatDuration(119_500)).toBe('2m 0s');
    expect(formatDuration(119_600)).toBe('2m 0s');
    expect(formatDuration(120_000)).toBe('2m 0s');
    expect(formatDuration(179_600)).toBe('3m 0s');
  });
});

describe('pluralize', () => {
  it('selects singular for 1 and plural otherwise, including custom plurals', () => {
    expect(pluralize(0, 'finding')).toBe('0 findings');
    expect(pluralize(1, 'finding')).toBe('1 finding');
    expect(pluralize(3, 'finding')).toBe('3 findings');
    expect(pluralize(1, 'repository', 'repositories')).toBe('1 repository');
    expect(pluralize(2, 'repository', 'repositories')).toBe('2 repositories');
  });
});

describe('totalFindings', () => {
  it('sums only known severity keys', () => {
    expect(totalFindings({})).toBe(0);
    expect(
      totalFindings({
        critical: 2,
        high: 3,
        medium: 4,
        low: 1,
        info: 5,
        ignored: 99,
      }),
    ).toBe(15);
  });
});

describe('initials', () => {
  it('returns up to two uppercase initials across common separators', () => {
    expect(initials('acme/payments-api')).toBe('AP');
    expect(initials('cyber_shield.core')).toBe('CS');
    expect(initials('Jane Doe Smith')).toBe('JD');
    expect(initials('scanner')).toBe('S');
    expect(initials('')).toBe('');
  });
});

describe('riskLabel', () => {
  it('maps score ranges to severity labels at boundaries', () => {
    expect(riskLabel(0)).toBe('Minimal');
    expect(riskLabel(9)).toBe('Minimal');
    expect(riskLabel(10)).toBe('Low');
    expect(riskLabel(29)).toBe('Low');
    expect(riskLabel(30)).toBe('Moderate');
    expect(riskLabel(54)).toBe('Moderate');
    expect(riskLabel(55)).toBe('Elevated');
    expect(riskLabel(79)).toBe('Elevated');
    expect(riskLabel(80)).toBe('Severe');
    expect(riskLabel(100)).toBe('Severe');
  });
});

describe('riskHex', () => {
  it('maps score ranges to hex colors at boundaries', () => {
    expect(riskHex(0)).toBe('#34d399');
    expect(riskHex(1)).toBe('#38bdf8');
    expect(riskHex(29)).toBe('#38bdf8');
    expect(riskHex(30)).toBe('#fbbf24');
    expect(riskHex(54)).toBe('#fbbf24');
    expect(riskHex(55)).toBe('#fb923c');
    expect(riskHex(79)).toBe('#fb923c');
    expect(riskHex(80)).toBe('#fb7185');
    expect(riskHex(100)).toBe('#fb7185');
  });
});
