import { useEffect, useState } from 'react';
import { Link, Route, Routes, useLocation } from 'react-router-dom';
import { ShieldQuestion } from 'lucide-react';
import { Layout } from './components/Layout';
import { DashboardPage } from './pages/DashboardPage';
import { RepositoriesPage } from './pages/RepositoriesPage';
import { RepositoryPage } from './pages/RepositoryPage';
import { PullRequestsPage } from './pages/PullRequestsPage';
import { PullDetailPage } from './pages/PullDetailPage';
import { FindingsPage } from './pages/FindingsPage';
import { RulesPage } from './pages/RulesPage';
import { SettingsPage } from './pages/SettingsPage';
import { LoginPage } from './pages/LoginPage';
import { api, ApiError, setOnUnauthenticated } from './lib/api';

function NotFoundPage() {
  return (
    <div className="flex flex-col items-center justify-center gap-4 py-24 text-center">
      <span className="flex h-14 w-14 items-center justify-center rounded-full border border-white/10 bg-white/[0.03]">
        <ShieldQuestion className="h-7 w-7 text-slate-500" />
      </span>
      <div>
        <p className="text-sm font-medium text-slate-200">Page not found</p>
        <p className="mt-1 text-xs text-slate-500">
          The route you requested is not part of the CyberShield Security Center.
        </p>
      </div>
      <Link to="/" className="btn btn-primary btn-sm">
        Back to dashboard
      </Link>
    </div>
  );
}

export default function App() {
  const { pathname } = useLocation();
  const [auth, setAuth] = useState<'loading' | 'in' | 'out' | 'error'>('loading');

  useEffect(() => {
    setOnUnauthenticated(() => setAuth('out'));
    api
      .me()
      .then(() => setAuth('in'))
      .catch((e) => setAuth(e instanceof ApiError && e.status === 401 ? 'out' : e.status === 404 ? 'in' : 'error'));
  }, []);

  useEffect(() => {
    const titles: Record<string, string> = { '/': 'Dashboard', '/repos': 'Repositories', '/pulls': 'Pull Requests', '/findings': 'Findings', '/rules': 'Rules', '/settings': 'Settings' };
    const title = titles[pathname] ?? (pathname.startsWith('/repos/') ? 'Repository' : pathname.startsWith('/pulls/') ? 'Pull Request' : 'Page not found');
    document.title = `${title} | CyberShield`;
  }, [pathname]);

  if (auth === 'loading') return <p className="py-24 text-center text-slate-500">Loading…</p>;
  if (auth === 'out') return <LoginPage onLogin={() => setAuth('in')} />;
  if (auth === 'error') return <p className="py-24 text-center text-slate-500">Cannot reach the server.</p>;

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="repos" element={<RepositoriesPage />} />
        <Route path="repos/:owner/:repo" element={<RepositoryPage />} />
        <Route path="pulls" element={<PullRequestsPage />} />
        <Route path="pulls/:id" element={<PullDetailPage />} />
        <Route path="findings" element={<FindingsPage />} />
        <Route path="rules" element={<RulesPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
