import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '../lib/api';
import type { WebhookDelivery } from '../lib/types';
import { WebhookDeliveriesPanel } from './SettingsPage';

vi.mock('../lib/api', () => ({
  api: {
    webhookDeliveries: vi.fn(),
  },
}));

const webhookDeliveries = vi.mocked(api.webhookDeliveries);

function delivery(overrides: Partial<WebhookDelivery> = {}): WebhookDelivery {
  return {
    deliveryId: 'delivery-1',
    event: 'pull_request',
    action: 'opened',
    repository: 'acme/web',
    receivedAt: new Date(Date.now() - 5 * 60_000).toISOString(),
    status: 'queued',
    ...overrides,
  };
}

describe('WebhookDeliveriesPanel', () => {
  beforeEach(() => {
    webhookDeliveries.mockReset();
  });

  it('renders delivery rows with event, repository, time and status', async () => {
    webhookDeliveries.mockResolvedValue({
      items: [
        delivery(),
        delivery({
          deliveryId: 'delivery-2',
          action: 'labeled',
          repository: 'acme/api',
          receivedAt: new Date(Date.now() - 3 * 3600_000).toISOString(),
          status: 'ignored',
        }),
        delivery({
          deliveryId: 'delivery-3',
          event: 'issues',
          action: null,
          repository: null,
          receivedAt: new Date(Date.now() - 2 * 86400_000).toISOString(),
          status: 'received',
        }),
      ],
    });

    render(<WebhookDeliveriesPanel />);

    expect(screen.getByText(/recent webhook deliveries/i)).toBeInTheDocument();
    expect(await screen.findByText('acme/web')).toBeInTheDocument();
    expect(screen.getAllByText(/pull_request/)).toHaveLength(2);
    expect(screen.getByText(/· opened/)).toBeInTheDocument();
    expect(screen.getByText('acme/api')).toBeInTheDocument();
    expect(screen.getByText(/· labeled/)).toBeInTheDocument();
    expect(screen.getByText('Unknown repository')).toBeInTheDocument();
    expect(screen.getByText('Queued')).toBeInTheDocument();
    expect(screen.getByText('Ignored')).toBeInTheDocument();
    expect(screen.getByText('Received')).toBeInTheDocument();
    expect(screen.getByText('5m ago')).toBeInTheDocument();
    expect(screen.getByText('3h ago')).toBeInTheDocument();
    expect(webhookDeliveries).toHaveBeenCalledTimes(1);
  });

  it('shows an empty state when there are no deliveries', async () => {
    webhookDeliveries.mockResolvedValue({ items: [] });

    render(<WebhookDeliveriesPanel />);

    expect(await screen.findByText(/no webhook deliveries yet/i)).toBeInTheDocument();
  });

  it('shows an error state when loading fails', async () => {
    webhookDeliveries.mockRejectedValue(new Error('Cannot reach the CyberShield API'));

    render(<WebhookDeliveriesPanel />);

    expect(await screen.findByRole('alert')).toHaveTextContent(
      /could not load webhook deliveries: cannot reach the cybershield api/i,
    );
  });

  it('reloads only when the reload button is pressed', async () => {
    webhookDeliveries
      .mockResolvedValueOnce({ items: [delivery()] })
      .mockResolvedValueOnce({
        items: [delivery({ deliveryId: 'delivery-9', repository: 'acme/fresh' })],
      });

    render(<WebhookDeliveriesPanel />);
    expect(await screen.findByText('acme/web')).toBeInTheDocument();
    expect(webhookDeliveries).toHaveBeenCalledTimes(1);

    await userEvent.click(screen.getByRole('button', { name: /reload webhook deliveries/i }));

    expect(await screen.findByText('acme/fresh')).toBeInTheDocument();
    expect(webhookDeliveries).toHaveBeenCalledTimes(2);
  });
});
