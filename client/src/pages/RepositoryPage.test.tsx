import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { RepositoryPage } from './RepositoryPage';
import { api } from '../lib/api';

const mockToast = vi.fn();
const mockNavigate = vi.fn();

vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('../lib/hooks', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../lib/hooks')>();
  return {
    ...actual,
    useToast: () => ({ toast: mockToast }),
  };
});

vi.mock('../lib/api', () => ({
  api: {
    repo: vi.fn(),
    syncRepo: vi.fn(),
    disconnectRepo: vi.fn(),
  },
}));

const repoDetail = {
  repository: {
    id: 'repo_1',
    fullName: 'acme/web-app',
    name: 'web-app',
    owner: 'acme',
    description: 'Customer web application',
    defaultBranch: 'main',
    isPrivate: false,
    language: 'TypeScript',
    url: 'https://github.com/acme/web-app',
    source: 'demo' as const,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-02T00:00:00.000Z',
    lastScanAt: '2026-12-02T00:00:00.000Z',
    openPrs: 1,
    scans: 2,
    counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
    riskScore: 40,
    riskGrade: 'C' as const,
  },
  pulls: [],
  topRules: [],
  severityDist: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
  recentScans: [],
};

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/repos/acme/web-app']}>
      <Routes>
        <Route path="/repos/:owner/:repo" element={<RepositoryPage />} />
      </Routes>
    </MemoryRouter>,
  );
}

describe('RepositoryPage remove repository', () => {
  beforeEach(() => {
    vi.mocked(api.repo).mockReset().mockResolvedValue(repoDetail);
    vi.mocked(api.disconnectRepo).mockReset();
    mockToast.mockReset();
    mockNavigate.mockReset();
  });

  it('opens the confirmation modal with warnings and closes on cancel without calling the API', async () => {
    const user = userEvent.setup();
    renderPage();

    const trigger = await screen.findByRole('button', { name: /remove repository/i });
    await user.click(trigger);

    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('acme/web-app');
    expect(dialog).toHaveTextContent(/pull requests, scans, and findings/i);
    expect(dialog).toHaveTextContent(/GitHub will not be changed/i);
    expect(dialog).toHaveTextContent('npm run seed -- --force');

    await user.click(within(dialog).getByRole('button', { name: /cancel/i }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(api.disconnectRepo).not.toHaveBeenCalled();
  });

  it('shows pending state with spinner, guards closing mid-request, toasts success, and navigates to /repos', async () => {
    const user = userEvent.setup();
    let resolveDelete!: (value: { ok: true; repository: string }) => void;
    vi.mocked(api.disconnectRepo).mockReturnValue(
      new Promise((resolve) => {
        resolveDelete = resolve;
      }),
    );

    renderPage();

    await user.click(await screen.findByRole('button', { name: /remove repository/i }));
    const dialog = screen.getByRole('dialog');
    const confirmBtn = within(dialog).getByRole('button', { name: /remove repository/i });
    await user.click(confirmBtn);

    expect(api.disconnectRepo).toHaveBeenCalledTimes(1);
    expect(api.disconnectRepo).toHaveBeenCalledWith('acme/web-app');

    const pendingBtn = within(dialog).getByRole('button', { name: /removing/i });
    expect(pendingBtn).toBeDisabled();
    expect(pendingBtn.querySelector('svg')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: /cancel/i })).toBeDisabled();

    // Pressing Escape while pending must not close the modal.
    await user.keyboard('{Escape}');
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    resolveDelete({ ok: true, repository: 'acme/web-app' });

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith('Removed acme/web-app', 'success');
      expect(mockNavigate).toHaveBeenCalledWith('/repos');
    });
  });

  it('shows an error toast, keeps the modal open, and re-enables the button on failure', async () => {
    const user = userEvent.setup();
    vi.mocked(api.disconnectRepo).mockRejectedValue(new Error('Database busy'));

    renderPage();

    await user.click(await screen.findByRole('button', { name: /remove repository/i }));
    const dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /remove repository/i }));

    await waitFor(() => {
      expect(mockToast).toHaveBeenCalledWith('Database busy', 'error');
    });

    expect(screen.getByRole('dialog')).toBeInTheDocument();
    const confirmBtn = within(dialog).getByRole('button', { name: /remove repository/i });
    expect(confirmBtn).toBeEnabled();
    expect(mockNavigate).not.toHaveBeenCalled();
  });
});

