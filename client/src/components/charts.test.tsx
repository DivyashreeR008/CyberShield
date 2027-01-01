import { expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { TrendChart } from './charts';

const points = [
  { date: '2026-12-29', total: 3, counts: { critical: 1, high: 2, medium: 0, low: 0, info: 0 }, scans: 4 },
  { date: '2026-12-30', total: 0, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, scans: 1 },
];

it('exposes bucket counts and dismisses keyboard tooltips on Escape and blur', async () => {
  const user = userEvent.setup();
  render(<><TrendChart points={points} /><button>After chart</button></>);
  const [first, second] = screen.getAllByRole('img');

  await user.tab();
  expect(first).toHaveFocus();
  expect(first).toHaveAccessibleName(/^[^,]+, .*3 total findings.*Critical: 1.*High: 2.*Medium: 0.*Low: 0.*Info: 0.*4 scans/i);
  expect(screen.getByText('Scans', { exact: true })).toBeVisible();

  await user.keyboard('{Escape}');
  expect(first).toHaveFocus();
  expect(screen.queryByText('Scans', { exact: true })).toBeNull();

  await user.tab();
  expect(second).toHaveFocus();
  expect(screen.getByText('No new findings')).toBeVisible();
  await user.tab();
  expect(screen.getByRole('button', { name: 'After chart' })).toHaveFocus();
  expect(screen.queryByText('No new findings')).toBeNull();
});

it('continues showing and hiding bucket details on mouse hover', () => {
  render(<TrendChart points={points} />);
  const [first] = screen.getAllByRole('img');
  fireEvent.mouseEnter(first);
  expect(screen.getByText('Scans', { exact: true })).toBeVisible();
  fireEvent.mouseLeave(first);
  expect(screen.queryByText('Scans', { exact: true })).toBeNull();
});
