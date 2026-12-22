import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { Finding } from '../lib/types';
import { FindingsTable } from './FindingsTable';

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'finding-1',
    scanId: 'scan-1',
    pullRequestId: 'pr-1',
    repoId: 'repo-1',
    repoFullName: 'acme/payments-api',
    prNumber: 42,
    ruleId: 'CS2001',
    ruleName: 'SQL injection via string concatenation',
    category: 'injection',
    severity: 'critical',
    score: 92,
    confidence: 'high',
    taint: 'confirmed',
    cwe: 'CWE-89',
    owasp: 'A03:2021',
    title: 'Potential SQL injection',
    message: 'User input reaches query execution.',
    impact: 'Attackers can read or alter database records.',
    remediation: 'Use parameterized queries.',
    file: 'server/src/queries.ts',
    lineStart: 27,
    lineEnd: 27,
    snippet: [],
    status: 'open',
    fingerprint: 'abc123',
    firstSeenAt: '2026-06-14T12:00:00.000Z',
    lastSeenAt: '2026-06-15T11:55:00.000Z',
    resolvedAt: null,
    occurrences: 1,
    ai: null,
    ...overrides,
  };
}

describe('FindingsTable', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('renders the default empty state when there are no findings', () => {
    render(<FindingsTable findings={[]} onSelect={vi.fn()} />);

    expect(screen.getByText('No findings match these filters')).toBeInTheDocument();
    expect(screen.getByText('Try widening the severity or status filters.')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });

  it('renders custom empty state text', () => {
    render(
      <FindingsTable
        findings={[]}
        onSelect={vi.fn()}
        emptyTitle="Clean pull request"
        emptyMessage="No issues detected in this scan."
      />,
    );

    expect(screen.getByText('Clean pull request')).toBeInTheDocument();
    expect(screen.getByText('No issues detected in this scan.')).toBeInTheDocument();
  });

  it('renders severity, rule, file:line, and repository in both mobile card and desktop table paths', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-06-15T12:00:00.000Z'));

    const finding = makeFinding();
    render(<FindingsTable findings={[finding]} onSelect={vi.fn()} />);

    const mobileCard = screen.getByRole('button');
    expect(within(mobileCard).getByText('Critical')).toBeInTheDocument();
    expect(within(mobileCard).getByText('SQL injection via string concatenation')).toBeInTheDocument();
    expect(within(mobileCard).getByText('server/src/queries.ts:27')).toBeInTheDocument();
    expect(within(mobileCard).getByText('acme/payments-api #42')).toBeInTheDocument();
    expect(within(mobileCard).getByText('taint confirmed')).toBeInTheDocument();
    expect(within(mobileCard).getByText('5m ago')).toBeInTheDocument();

    const table = screen.getByRole('table');
    const dataRow = within(table).getAllByRole('row')[1];
    expect(within(dataRow).getByText('Critical')).toBeInTheDocument();
    expect(within(dataRow).getByText('SQL injection via string concatenation')).toBeInTheDocument();
    expect(within(dataRow).getByText('server/src/queries.ts:27')).toBeInTheDocument();
    expect(within(dataRow).getByText('acme/payments-api #42')).toBeInTheDocument();
    expect(within(dataRow).getByText('taint confirmed')).toBeInTheDocument();
    expect(within(dataRow).getByText('5m ago')).toBeInTheDocument();
  });

  it('hides repository info when showRepo is false', () => {
    const finding = makeFinding();
    render(<FindingsTable findings={[finding]} onSelect={vi.fn()} showRepo={false} />);

    expect(screen.queryByText('acme/payments-api #42')).not.toBeInTheDocument();
  });

  it('calls onSelect when clicking the mobile card, clicking the desktop row, or pressing Enter/Space', async () => {
    const user = userEvent.setup();
    const onSelect = vi.fn();
    const finding = makeFinding();
    render(<FindingsTable findings={[finding]} onSelect={onSelect} />);

    const mobileCard = screen.getByRole('button');
    await user.click(mobileCard);
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect).toHaveBeenLastCalledWith(finding);

    const dataRow = within(screen.getByRole('table')).getAllByRole('row')[1];
    await user.click(dataRow);
    expect(onSelect).toHaveBeenCalledTimes(2);
    expect(onSelect).toHaveBeenLastCalledWith(finding);

    dataRow.focus();
    await user.keyboard('{Enter}');
    expect(onSelect).toHaveBeenCalledTimes(3);
    expect(onSelect).toHaveBeenLastCalledWith(finding);

    await user.keyboard(' ');
    expect(onSelect).toHaveBeenCalledTimes(4);
    expect(onSelect).toHaveBeenLastCalledWith(finding);
  });
});
