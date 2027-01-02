/** Application shell: sidebar, top bar, command palette, mobile navigation. */
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Boxes,
  CornerDownLeft,
  FolderGit2,
  GitPullRequest,
  LayoutDashboard,
  Menu,
  ScanSearch,
  Search,
  Settings as SettingsIcon,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useDebouncedValue, useFocusTrap } from '../lib/hooks';
import { riskHex, riskLabel } from '../lib/format';
import { GradeBadge } from './ui';
import { ErrorBoundary } from './ErrorBoundary';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true },
  { to: '/repos', label: 'Repositories', icon: Boxes },
  { to: '/pulls', label: 'Pull Requests', icon: GitPullRequest },
  { to: '/findings', label: 'Findings', icon: ShieldAlert, badge: true },
  { to: '/rules', label: 'Detection Rules', icon: ScanSearch },
  { to: '/settings', label: 'Settings', icon: SettingsIcon },
] as const;

function Logo() {
  return (
    <Link to="/" className="group flex items-center gap-2.5">
      <span className="relative flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-400/25 bg-gradient-to-br from-cyan-400/20 via-cyan-400/5 to-transparent shadow-[0_0_24px_-8px_rgba(34,211,238,0.6)]">
        <Shield className="h-5 w-5 text-cyan-300" strokeWidth={1.8} />
        <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full border border-[#08101b] bg-emerald-400" />
      </span>
      <span className="leading-tight">
        <span className="block text-[15px] font-semibold tracking-tight text-white transition group-hover:text-cyan-100">
          CyberShield
        </span>
        <span className="block text-[8px] font-semibold uppercase tracking-[0.24em] text-slate-500">
          Security Center
        </span>
      </span>
    </Link>
  );
}

function NavList({
  openFindings,
  onNavigate,
  ariaLabel = 'Primary navigation',
}: {
  openFindings?: number;
  onNavigate?: () => void;
  ariaLabel?: string;
}) {
  return (
    <nav aria-label={ariaLabel} className="space-y-0.5">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            end={'end' in item ? item.end : false}
            onClick={onNavigate}
            className={({ isActive }) => `sidebar-link group ${isActive ? 'sidebar-link-active' : ''}`}
          >
            {({ isActive }) => (
              <>
                <Icon
                  className={`h-4 w-4 shrink-0 ${isActive ? 'text-cyan-300' : 'text-slate-500 group-hover:text-slate-300'}`}
                  strokeWidth={1.9}
                />
                <span className="flex-1">{item.label}</span>
                {'badge' in item && item.badge && openFindings ? (
                  <span className="rounded-full border border-rose-400/25 bg-rose-500/10 px-1.5 py-px font-mono text-[9px] text-rose-300">
                    {openFindings}
                  </span>
                ) : null}
              </>
            )}
          </NavLink>
        );
      })}
    </nav>
  );
}

function RiskCard({ score, grade }: { score: number; grade?: 'A' | 'B' | 'C' | 'D' | 'F' }) {
  return (
    <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-3">
      <div className="flex items-center justify-between">
        <span className="text-[9px] font-semibold uppercase tracking-[0.16em] text-slate-500">
          Platform risk
        </span>
        {grade && <GradeBadge grade={grade} />}
      </div>
      <div className="mt-2 flex items-baseline gap-1.5">
        <span className="font-mono text-xl font-semibold leading-none text-white">{score}</span>
        <span className="text-[10px] text-slate-500">/100 · {riskLabel(score)}</span>
      </div>
      <div className="mt-2.5 h-1 overflow-hidden rounded-full bg-white/[0.06]">
        <div
          className="h-full rounded-full transition-all duration-700"
          style={{ width: `${score}%`, background: riskHex(score) }}
        />
      </div>
    </div>
  );
}

// ── Command palette ─────────────────────────────────────────────────────────

interface PaletteItem {
  type: string;
  label: string;
  sub: string;
  href: string;
}

const QUICK_LINKS: PaletteItem[] = [
  { type: 'link', label: 'Security overview', sub: 'Dashboard', href: '/' },
  { type: 'link', label: 'Repositories', sub: 'Protected codebases', href: '/repos' },
  { type: 'link', label: 'Pull requests', sub: 'Scanned changes', href: '/pulls' },
  { type: 'link', label: 'Findings', sub: 'Vulnerability explorer', href: '/findings' },
  { type: 'link', label: 'Detection rules', sub: 'Rule catalog', href: '/rules' },
  { type: 'link', label: 'Settings', sub: 'Integrations & AI', href: '/settings' },
];

function PaletteIcon({ type, href }: { type: string; href: string }) {
  const cls = 'h-4 w-4 text-slate-500';
  if (type === 'pull') return <GitPullRequest className={cls} />;
  if (type === 'finding') return <ShieldAlert className={cls} />;
  if (href.startsWith('/repos')) return <Boxes className={cls} />;
  if (href.startsWith('/findings')) return <ShieldAlert className={cls} />;
  if (href.startsWith('/settings')) return <SettingsIcon className={cls} />;
  if (href.startsWith('/rules')) return <ScanSearch className={cls} />;
  return <LayoutDashboard className={cls} />;
}

function SearchPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [query, setQuery] = useState('');
  const debounced = useDebouncedValue(query, 220);
  const search = useApi(
    () => (debounced.trim() ? api.search(debounced.trim()) : Promise.resolve({ items: [] as PaletteItem[] })),
    [debounced],
  );
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const paletteRef = useFocusTrap<HTMLDivElement>(open);
  const navigate = useNavigate();

  useEffect(() => {
    if (open) {
      setQuery('');
      setActive(0);
      const t = setTimeout(() => inputRef.current?.focus(), 40);
      return () => clearTimeout(t);
    }
  }, [open]);

  useEffect(() => setActive(0), [debounced]);

  if (!open) return null;

  const items: PaletteItem[] = query.trim() ? (search.data?.items ?? []) : QUICK_LINKS;

  const go = (item: PaletteItem) => {
    navigate(item.href);
    onClose();
  };

  return createPortal(
    <div className="fixed inset-0 z-[90] flex items-start justify-center px-4 pt-[12vh] sm:pt-[16vh]">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm animate-fade" onClick={onClose} />
      <div
        ref={paletteRef}
        tabIndex={-1}
        className="relative w-full max-w-xl overflow-hidden rounded-xl border border-white/10 bg-[#0a1320] shadow-2xl shadow-black/70 animate-rise"
        role="dialog"
        aria-modal="true"
        aria-label="Search CyberShield"
      >
        <div className="flex items-center gap-2.5 border-b border-white/[0.07] px-4 py-3">
          <Search className="h-4 w-4 text-slate-500" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActive((a) => Math.min(a + 1, items.length - 1));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActive((a) => Math.max(a - 1, 0));
              } else if (e.key === 'Enter' && items[active]) {
                e.preventDefault();
                go(items[active]);
              }
            }}
            placeholder="Search pull requests, findings, rules…"
            className="flex-1 bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
            aria-label="Search"
          />
          {search.loading && query.trim() && (
            <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-slate-600 border-t-cyan-300" />
          )}
          <button
            onClick={onClose}
            className="rounded border border-white/10 px-1.5 py-0.5 font-mono text-[9px] text-slate-500 hover:text-slate-300"
          >
            ESC
          </button>
        </div>
        <div className="max-h-[46vh] overflow-y-auto p-2">
          {items.length === 0 ? (
            <div className="px-3 py-10 text-center">
              <p className="text-sm text-slate-400">No results for “{query}”</p>
              <p className="mt-1 text-[11px] text-slate-600">Try a repository, rule ID, or file path.</p>
            </div>
          ) : (
            <>
              <p className="px-3 pb-1 pt-2 text-[9px] font-semibold uppercase tracking-[0.18em] text-slate-600">
                {query.trim() ? 'Results' : 'Jump to'}
              </p>
              {items.map((item, i) => (
                <button
                  key={`${item.type}-${item.href}-${i}`}
                  onMouseEnter={() => setActive(i)}
                  onClick={() => go(item)}
                  className={`flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-left transition ${
                    i === active ? 'bg-cyan-400/[0.08]' : 'hover:bg-white/[0.03]'
                  }`}
                >
                  <PaletteIcon type={item.type} href={item.href} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] text-slate-200">{item.label}</span>
                    <span className="block truncate font-mono text-[10px] text-slate-500">{item.sub}</span>
                  </span>
                  {i === active && <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-slate-500" />}
                </button>
              ))}
            </>
          )}
        </div>
        <div className="flex items-center gap-4 border-t border-white/[0.06] px-4 py-2 text-[10px] text-slate-600">
          <span className="inline-flex items-center gap-1">
            <span className="kbd">↑</span>
            <span className="kbd">↓</span> navigate
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="kbd">↵</span> open
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="kbd">esc</span> close
          </span>
          <span className="ml-auto inline-flex items-center gap-1.5">
            <Shield className="h-3 w-3 text-cyan-400/70" /> CyberShield
          </span>
        </div>
      </div>
    </div>,
    document.body,
  );
}

// ── Layout ──────────────────────────────────────────────────────────────────

function titleForPath(pathname: string): string {
  if (pathname === '/') return 'Security overview';
  if (pathname.startsWith('/repos/')) return 'Repository';
  if (pathname.startsWith('/repos')) return 'Repositories';
  if (pathname.startsWith('/pulls/')) return 'Pull request analysis';
  if (pathname.startsWith('/pulls')) return 'Pull requests';
  if (pathname.startsWith('/findings')) return 'Findings';
  if (pathname.startsWith('/rules')) return 'Detection rules';
  if (pathname.startsWith('/settings')) return 'Settings';
  return 'CyberShield';
}

export function Layout() {
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const mainRef = useRef<HTMLElement>(null);
  const mobileNavRef = useFocusTrap<HTMLDivElement>(mobileOpen);
  const stats = useApi(() => api.stats(7), [location.pathname]);
  const session = useApi(() => api.me(), []);
  const health = useApi(() => api.health(), []);

  useEffect(() => {
    setMobileOpen(false);
    window.scrollTo({ top: 0 });
  }, [location.pathname]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing =
        target?.tagName === 'INPUT' || target?.tagName === 'TEXTAREA' || Boolean(target?.isContentEditable);
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen(true);
      } else if (e.key === '/' && !typing && !searchOpen) {
        e.preventDefault();
        setSearchOpen(true);
      } else if (e.key === 'Escape') {
        setSearchOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [searchOpen]);

  const openFindings = stats.data?.totals.openFindings;
  const score = stats.data?.riskScore ?? 0;
  const grade = stats.data?.riskGrade;
  const aiMode = health.data?.aiMode ?? 'offline';

  const renderSidebarBody = (navLabel: string) => (
    <>
      <div className="flex-1 overflow-y-auto px-3 py-5">
        <p className="px-3 pb-2 text-[9px] font-semibold uppercase tracking-[0.2em] text-slate-600">
          Workspace
        </p>
        <NavList openFindings={openFindings} onNavigate={() => setMobileOpen(false)} ariaLabel={navLabel} />
        <div className="mt-6 px-1">
          {stats.data ? (
            <RiskCard score={score} grade={grade} />
          ) : (
            <div className="h-[92px] animate-pulse rounded-xl border border-white/[0.05] bg-white/[0.02]" />
          )}
        </div>
        <div className="mt-4 px-3">
          <div className="flex items-center gap-2 text-[10px] text-slate-500">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                health.error ? 'bg-rose-400' : 'bg-emerald-400 animate-pulse-dot'
              }`}
            />
            {health.error ? 'API offline' : health.loading ? 'Connecting…' : 'All systems operational'}
          </div>
          <p className="mt-1.5 text-[10px] leading-relaxed text-slate-600">
            AI engine: {aiMode === 'offline' ? 'CyberShield AI · local' : 'OpenAI-compatible LLM'}
          </p>
        </div>
      </div>
      <div className="border-t border-white/[0.05] px-4 py-4">
        <p className="text-[9px] leading-relaxed text-slate-600">
          <span className="font-semibold text-slate-500">CyberShield</span> v1.0.0
          <br />
          Secure Every Commit.
        </p>
      </div>
    </>
  );

  return (
    <div className="min-h-screen">
      <a
        href="#main-content"
        className="skip-link"
        onClick={(e) => {
          e.preventDefault();
          mainRef.current?.focus();
        }}
      >
        Skip to main content
      </a>

      <aside
        aria-label="Workspace sidebar"
        className="fixed inset-y-0 left-0 z-40 hidden w-[248px] flex-col border-r border-white/[0.06] bg-[#070e18]/85 backdrop-blur-xl lg:flex"
      >
        <div className="flex h-16 shrink-0 items-center border-b border-white/[0.05] px-5">
          <Logo />
        </div>
        {renderSidebarBody('Primary navigation')}
      </aside>

      <div className="lg:pl-[248px]">
        <header className="sticky top-0 z-30 border-b border-white/[0.06] bg-[#060b12]/80 backdrop-blur-xl">
          <div className="mx-auto flex h-16 w-full max-w-[1440px] items-center gap-3 px-4 sm:px-6 lg:px-8">
            <button
              onClick={() => setMobileOpen(true)}
              className="rounded-lg border border-white/10 p-1.5 text-slate-400 transition hover:bg-white/[0.05] hover:text-slate-100 lg:hidden"
              aria-label="Open navigation"
            >
              <Menu className="h-4 w-4" />
            </button>
            <div className="min-w-0">
              <p className="truncate text-[13px] font-semibold text-slate-100">
                {titleForPath(location.pathname)}
              </p>
              <p className="hidden text-[10px] tracking-wide text-slate-500 sm:block">
                Secure Every Commit. Protect Every Deployment.
              </p>
            </div>
            <div className="ml-auto flex items-center gap-2">
              <span className="hidden items-center gap-1.5 rounded-full border border-emerald-400/20 bg-emerald-400/[0.06] px-2.5 py-1 text-[10px] font-medium text-emerald-300 md:inline-flex">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    health.error ? 'bg-rose-400' : 'bg-emerald-400 animate-pulse-dot'
                  }`}
                />
                {health.error ? 'Offline' : 'Operational'}
              </span>
              <button
                onClick={() => setSearchOpen(true)}
                className="hidden items-center gap-2 rounded-lg border border-white/10 bg-white/[0.03] px-3 py-1.5 text-[11px] text-slate-500 transition hover:border-cyan-400/25 hover:text-slate-300 sm:flex"
              >
                <Search className="h-3.5 w-3.5" />
                Search findings…
                <span className="kbd ml-4">/</span>
              </button>
              <button
                onClick={() => setSearchOpen(true)}
                className="rounded-lg border border-white/10 p-1.5 text-slate-400 transition hover:text-slate-100 sm:hidden"
                aria-label="Search"
              >
                <Search className="h-4 w-4" />
              </button>
              {session.data?.authEnabled && (
                <button
                  onClick={() => {
                    api
                      .logout()
                      .then(() => window.location.reload())
                      .catch(() => window.alert('Logout failed. Please try again.'));
                  }}
                  className="rounded-lg border border-white/10 px-3 py-1.5 text-[11px] text-slate-400 transition hover:text-slate-100"
                >
                  Log out
                </button>
              )}
              <div
                className="ml-1 flex h-8 w-8 items-center justify-center rounded-full border border-cyan-400/25 bg-gradient-to-br from-cyan-400/25 to-violet-500/20 text-[9px] font-semibold tracking-wider text-cyan-100"
                title="Security Operations Center"
              >
                SOC
              </div>
            </div>
          </div>
        </header>

        <main
          id="main-content"
          ref={mainRef}
          tabIndex={-1}
          className="mx-auto w-full max-w-[1440px] px-4 py-6 focus:outline-none sm:px-6 lg:px-8 lg:py-8"
        >
          <ErrorBoundary key={location.pathname}>
            <Outlet />
          </ErrorBoundary>
        </main>

        <footer className="mx-auto flex w-full max-w-[1440px] flex-col items-center justify-between gap-2 border-t border-white/[0.05] px-4 py-5 text-[10px] text-slate-600 sm:flex-row sm:px-6 lg:px-8">
          <p>
            <span className="font-semibold text-slate-500">CyberShield</span> v1.0.0 — Secure Every
            Commit. Protect Every Deployment.
          </p>
          <p className="font-mono">
            {aiMode === 'offline' ? 'CyberShield AI · deterministic engine' : 'OpenAI-compatible · LLM assisted'}
          </p>
        </footer>
      </div>

      {mobileOpen && (
        <div className="fixed inset-0 z-[70] lg:hidden">
          <div
            className="absolute inset-0 bg-black/70 backdrop-blur-sm animate-fade"
            onClick={() => setMobileOpen(false)}
          />
          <div
            ref={mobileNavRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-label="Mobile navigation"
            className="absolute inset-y-0 left-0 flex w-[286px] flex-col border-r border-white/10 bg-[#08101b] shadow-2xl animate-fade"
          >
            <div className="flex h-16 shrink-0 items-center justify-between border-b border-white/[0.06] px-5">
              <Logo />
              <button
                onClick={() => setMobileOpen(false)}
                className="rounded-md p-1 text-slate-500 hover:text-slate-200"
                aria-label="Close navigation"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            {renderSidebarBody('Mobile navigation')}
          </div>
        </div>
      )}

      <SearchPalette open={searchOpen} onClose={() => setSearchOpen(false)} />
    </div>
  );
}

export function ExternalLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      className="inline-flex items-center gap-1 text-[11px] text-slate-500 transition hover:text-cyan-300"
    >
      <FolderGit2 className="h-3 w-3" />
      {children}
    </a>
  );
}
