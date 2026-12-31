/** CyberShield configuration: GitHub, AI provider, scanner policy, environment. */
import { useEffect, useState, type ReactNode } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Cpu,
  Database,
  Eye,
  EyeOff,
  FlaskConical,
  GitPullRequest,
  KeyRound,
  RefreshCw,
  Save,
  ScanLine,
  Server,
  ShieldCheck,
  Sparkles,
  Trash2,
  Webhook,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApi, useToast } from '../lib/hooks';
import { SEVERITY_META, SEVERITY_ORDER, timeAgo } from '../lib/format';
import type { SettingsInfo, WebhookDelivery } from '../lib/types';
import {
  CopyButton,
  ErrorPanel,
  LoadingPage,
  PageHeader,
  SectionCard,
  Spinner,
  Toggle,
} from '../components/ui';

interface TestResult {
  ok: boolean;
  message: string;
}

function TestBanner({ result }: { result: TestResult }) {
  return (
    <span
      className={`inline-flex items-start gap-1.5 text-[10px] leading-relaxed ${
        result.ok ? 'text-emerald-300' : 'text-rose-300'
      }`}
    >
      {result.ok ? (
        <CheckCircle2 className="mt-0.5 h-3 w-3 shrink-0" />
      ) : (
        <AlertCircle className="mt-0.5 h-3 w-3 shrink-0" />
      )}
      {result.message}
    </span>
  );
}

function SecretInput({
  value,
  onChange,
  visible,
  onToggle,
  placeholder,
  configured,
}: {
  value: string;
  onChange: (value: string) => void;
  visible: boolean;
  onToggle: () => void;
  placeholder: string;
  configured: boolean;
}) {
  return (
    <div className="relative">
      <input
        type={visible ? 'text' : 'password'}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoComplete="off"
        spellCheck={false}
        className="input pr-10 font-mono text-[12px]"
      />
      <button
        type="button"
        onClick={onToggle}
        className="absolute inset-y-0 right-2 flex items-center text-slate-500 transition hover:text-slate-200"
        aria-label={visible ? 'Hide value' : 'Show value'}
      >
        {visible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
      </button>
      {configured && (
        <span className="pointer-events-none absolute -top-2 right-2 rounded border border-emerald-400/25 bg-[#0b1523] px-1 text-[8px] uppercase tracking-wider text-emerald-300/90">
          stored
        </span>
      )}
    </div>
  );
}

function formatUptime(seconds?: number): string {
  if (!seconds) return '—';
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  return hours > 0 ? `${hours}h ${minutes}m` : `${minutes}m`;
}

const DELIVERY_STATUS_META: Record<string, { label: string; chip: string }> = {
  received: { label: 'Received', chip: 'border-amber-400/25 bg-amber-500/[0.08] text-amber-300' },
  queued: { label: 'Queued', chip: 'border-cyan-400/25 bg-cyan-500/[0.08] text-cyan-300' },
  ignored: { label: 'Ignored', chip: 'border-white/10 bg-white/[0.03] text-slate-400' },
  invalid: { label: 'Invalid', chip: 'border-rose-400/25 bg-rose-500/[0.08] text-rose-300' },
};

function deliveryStatus(status: string): { label: string; chip: string } {
  return (
    DELIVERY_STATUS_META[status] ?? {
      label: status.charAt(0).toUpperCase() + status.slice(1),
      chip: 'border-white/10 bg-white/[0.03] text-slate-400',
    }
  );
}

function DeliveryRow({ delivery }: { delivery: WebhookDelivery }) {
  const status = deliveryStatus(delivery.status);
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
      <span className="min-w-0 font-mono text-[11px] text-slate-200">
        {delivery.event}
        {delivery.action ? <span className="text-slate-500"> · {delivery.action}</span> : null}
      </span>
      <span className="min-w-0 truncate font-mono text-[11px] text-slate-400">
        {delivery.repository ?? 'Unknown repository'}
      </span>
      <span className="ml-auto flex items-center gap-2">
        <span className="text-[10px] text-slate-500" title={delivery.receivedAt}>
          {timeAgo(delivery.receivedAt)}
        </span>
        <span className={`chip ${status.chip}`}>{status.label}</span>
      </span>
    </li>
  );
}

/**
 * Recent GitHub webhook deliveries (metadata only). Loads once when the
 * settings page opens and again on demand — deliberately no polling.
 */
export function WebhookDeliveriesPanel() {
  const deliveries = useApi(() => api.webhookDeliveries(), []);
  const items = deliveries.data?.items ?? [];

  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
          <Webhook className="h-3 w-3" /> Recent webhook deliveries
        </p>
        <button
          type="button"
          className="btn btn-sm"
          onClick={deliveries.refetch}
          disabled={deliveries.loading}
          aria-label="Reload webhook deliveries"
        >
          {deliveries.loading ? (
            <Spinner className="h-3.5 w-3.5" />
          ) : (
            <RefreshCw className="h-3.5 w-3.5" />
          )}
          Reload
        </button>
      </div>

      {deliveries.loading && !deliveries.data ? (
        <p className="mt-2 flex items-center gap-2 text-[11px] text-slate-500">
          <Spinner className="h-3.5 w-3.5" /> Loading recent deliveries…
        </p>
      ) : deliveries.error && !deliveries.data ? (
        <p role="alert" className="mt-2 text-[11px] leading-relaxed text-rose-300/90">
          Could not load webhook deliveries: {deliveries.error}
        </p>
      ) : items.length === 0 ? (
        <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
          No webhook deliveries yet. Deliveries will appear here once GitHub sends events to the
          endpoint above.
        </p>
      ) : (
        <ul className="mt-1 divide-y divide-white/[0.04]">
          {items.map((delivery) => (
            <DeliveryRow key={delivery.deliveryId} delivery={delivery} />
          ))}
        </ul>
      )}
      {deliveries.error && deliveries.data ? (
        <p role="alert" className="mt-2 text-[11px] text-rose-300/90">
          Reload failed: {deliveries.error}
        </p>
      ) : null}
    </div>
  );
}

export function SettingsPage() {
  const settings = useApi(() => api.settings(), []);
  const health = useApi(() => api.health(), []);
  const { toast } = useToast();

  const [form, setForm] = useState<SettingsInfo | null>(null);
  const [allowedReposText, setAllowedReposText] = useState('');
  const [saving, setSaving] = useState<string | null>(null);
  const [testing, setTesting] = useState<string | null>(null);
  const [githubTest, setGithubTest] = useState<TestResult | null>(null);
  const [aiTest, setAiTest] = useState<TestResult | null>(null);
  const [showGithub, setShowGithub] = useState(false);
  const [showWebhook, setShowWebhook] = useState(false);
  const [showAi, setShowAi] = useState(false);

  useEffect(() => {
    if (settings.data) {
      setForm(settings.data);
      setAllowedReposText((settings.data.githubAllowedRepos ?? []).join(', '));
    }
  }, [settings.data]);

  const setField = <K extends keyof SettingsInfo>(key: K, value: SettingsInfo[K]) => {
    setForm((prev) => (prev ? { ...prev, [key]: value } : prev));
  };

  const save = async (section: string, patch: Record<string, unknown>) => {
    setSaving(section);
    try {
      await api.saveSettings(patch);
      toast('Settings saved', 'success');
      settings.refetch();
      health.refetch();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err), 'error');
    } finally {
      setSaving(null);
    }
  };

  const removeSecret = (
    field: 'clearGithubToken' | 'clearWebhookSecret' | 'clearAiApiKey',
    section: string,
  ) => {
    void save(section, { [field]: true });
  };

  const runGithubTest = async () => {
    if (!form) return;
    setTesting('github');
    setGithubTest(null);
    try {
      const token = form.githubToken.includes('•')
        ? undefined
        : form.githubToken.trim() || undefined;
      const result = await api.testGithub(token);
      setGithubTest(
        result.ok
          ? {
              ok: true,
              message: `Connected as ${result.login}${result.name ? ` (${result.name})` : ''}`,
            }
          : { ok: false, message: result.error ?? 'Connection failed' },
      );
    } catch (err) {
      setGithubTest({ ok: false, message: err instanceof Error ? err.message : String(err) });
    } finally {
      setTesting(null);
    }
  };

  const runAiTest = async () => {
    if (!form) return;
    setTesting('ai');
    setAiTest(null);
    try {
      const result = await api.testAi({
        apiKey: form.aiApiKey.includes('•') ? undefined : form.aiApiKey.trim() || undefined,
        baseUrl: form.aiBaseUrl,
        model: form.aiModel,
      });
      setAiTest(
        result.ok
          ? {
              ok: true,
              message: `${result.model ?? form.aiModel} responded in ${result.latencyMs ?? 0}ms`,
            }
          : { ok: false, message: result.error ?? 'Connection failed' },
      );
    } catch (err) {
      setAiTest({ ok: false, message: err instanceof Error ? err.message : String(err) });
    } finally {
      setTesting(null);
    }
  };

  if (settings.loading && !settings.data) return <LoadingPage />;
  if (settings.error && !settings.data) {
    return (
      <div>
        <PageHeader eyebrow="Configuration" title="Settings" />
        <ErrorPanel message={settings.error} onRetry={settings.refetch} />
      </div>
    );
  }
  if (!form) return <LoadingPage />;

  const webhookUrl = import.meta.env.DEV
    ? 'http://127.0.0.1:4000/api/webhooks/github'
    : `${window.location.origin}/api/webhooks/github`;

  const githubPatch = {
    githubToken: form.githubToken.includes('•') ? undefined : form.githubToken.trim(),
    githubWebhookSecret: form.githubWebhookSecret.includes('•')
      ? undefined
      : form.githubWebhookSecret.trim(),
    githubAutoScan: form.githubAutoScan,
    githubAllowedRepos: allowedReposText,
    postComments: form.postComments,
  };

  const aiPatch = {
    aiMode: form.aiMode,
    aiBaseUrl: form.aiBaseUrl,
    aiModel: form.aiModel,
    aiApiKey: form.aiApiKey.includes('•') ? undefined : form.aiApiKey.trim(),
    aiMaxFindings: form.aiMaxFindings,
  };

  return (
    <div>
      <PageHeader
        eyebrow="Configuration"
        title="Settings"
        description="Connect GitHub, choose your AI analysis engine, and tune what CyberShield scans and publishes."
        actions={
          <button
            className="btn btn-sm"
            onClick={() => {
              settings.refetch();
              health.refetch();
            }}
            disabled={settings.loading}
          >
            {settings.loading ? <Spinner className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
            Refresh
          </button>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_310px]">
        <div className="space-y-5">
          <SectionCard
            title={
              <span className="flex items-center gap-2">
                <GitPullRequest className="h-3.5 w-3.5 text-cyan-300" /> GitHub integration
              </span>
            }
            subtitle="Pull request scanning, summary comments, and webhook automation"
          >
            <div className="space-y-4 p-5">
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="block">
                  <span className="label">Personal access token</span>
                  <SecretInput
                    value={form.githubToken}
                    onChange={(value) => setField('githubToken', value)}
                    visible={showGithub}
                    onToggle={() => setShowGithub((v) => !v)}
                    placeholder="ghp_…"
                    configured={form.githubTokenSet}
                  />
                  <span className="mt-1.5 block text-[10px] leading-relaxed text-slate-600">
                    Requires <span className="font-mono text-slate-500">repo</span> scope for private
                    repos (<span className="font-mono text-slate-500">public_repo</span> for public
                    repos) and <span className="font-mono text-slate-500">pull_requests: write</span>{' '}
                    to publish comments. Tokens stay in your local database and are masked in the API.
                  </span>
                </label>
                <label className="block">
                  <span className="label">Webhook secret</span>
                  <SecretInput
                    value={form.githubWebhookSecret}
                    onChange={(value) => setField('githubWebhookSecret', value)}
                    visible={showWebhook}
                    onToggle={() => setShowWebhook((v) => !v)}
                    placeholder="A long random string"
                    configured={form.githubWebhookSecretSet}
                  />
                  <span className="mt-1.5 block text-[10px] leading-relaxed text-slate-600">
                    Used to verify <span className="font-mono text-slate-500">X-Hub-Signature-256</span>{' '}
                    on incoming GitHub webhooks.
                  </span>
                </label>
              </div>

              <label className="block">
                <span className="label">Allowed repositories</span>
                <input
                  className="input font-mono text-[12px]"
                  value={allowedReposText}
                  onChange={(e) => setAllowedReposText(e.target.value)}
                  placeholder="owner/repo, owner/another-repo"
                  spellCheck={false}
                  autoComplete="off"
                />
                <span className="mt-1.5 block text-[10px] leading-relaxed text-slate-600">
                  Comma-separated. When set, webhooks from any other repository are rejected. Leave
                  empty to accept every repository that has the webhook secret.
                </span>
              </label>

              <div className="grid gap-1 sm:grid-cols-2">
                <Toggle
                  label="Auto-scan pull requests"
                  description="Scan when a GitHub webhook reports an opened or synchronized PR."
                  checked={form.githubAutoScan}
                  onChange={(next) => setField('githubAutoScan', next)}
                />
                <Toggle
                  label="Publish PR comments"
                  description="Post the CyberShield security summary after each completed scan."
                  checked={form.postComments}
                  onChange={(next) => setField('postComments', next)}
                />
              </div>

              <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-[0.14em] text-slate-500">
                    <Webhook className="h-3 w-3" /> Webhook endpoint
                  </p>
                  <CopyButton value={webhookUrl} label="Copy URL" />
                </div>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-300">{webhookUrl}</p>
                <p className="mt-1.5 text-[10px] leading-relaxed text-slate-600">
                  Subscribe to <span className="font-mono text-slate-400">pull_request</span> events:
                  opened, synchronize, reopened. The endpoint rejects unsigned payloads.
                </p>
                {!form.githubWebhookSecretSet && (
                  <p className="mt-1.5 text-[10px] text-amber-300/80">
                    Set a webhook secret to enable automatic webhook scans.
                  </p>
                )}
              </div>

              <WebhookDeliveriesPanel />

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-4">
                <div className="min-w-0">
                  {githubTest ? (
                    <TestBanner result={githubTest} />
                  ) : (
                    <p className="text-[10px] text-slate-600">
                      Use a fine-grained token with pull request read/write access.
                    </p>
                  )}
                  {form.githubTokenSet && (
                    <button
                      className="mt-1 inline-flex items-center gap-1 text-[10px] text-rose-300/70 transition hover:text-rose-200"
                      onClick={() => removeSecret('clearGithubToken', 'github')}
                    >
                      <Trash2 className="h-3 w-3" /> Remove stored token
                    </button>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    className="btn btn-sm"
                    onClick={() => void runGithubTest()}
                    disabled={testing === 'github'}
                  >
                    {testing === 'github' ? (
                      <Spinner className="h-3.5 w-3.5" />
                    ) : (
                      <FlaskConical className="h-3.5 w-3.5" />
                    )}
                    Test connection
                  </button>
                  <button
                    className="btn btn-primary btn-sm"
                    onClick={() => void save('github', githubPatch)}
                    disabled={saving === 'github'}
                  >
                    {saving === 'github' ? <Spinner className="h-3.5 w-3.5" /> : <Save className="h-3.5 w-3.5" />}
                    Save
                  </button>
                </div>
              </div>
            </div>
          </SectionCard>

          <SectionCard
            title={
              <span className="flex items-center gap-2">
                <Sparkles className="h-3.5 w-3.5 text-cyan-300" /> AI analysis
              </span>
            }
            subtitle="How CyberShield explains exploitability, impact, and remediation"
          >
            <div className="space-y-4 p-5">
              <div className="grid gap-2 sm:grid-cols-2">
                <button
                  type="button"
                  onClick={() => setField('aiMode', 'offline')}
                  className={`rounded-xl border p-3.5 text-left transition ${
                    form.aiMode === 'offline'
                      ? 'border-cyan-400/35 bg-cyan-400/[0.06]'
                      : 'border-white/10 bg-white/[0.02] hover:border-white/20'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <Sparkles className="h-4 w-4 text-cyan-300" />
                    <span className="text-xs font-semibold text-slate-100">CyberShield AI</span>
                    <span className="ml-auto chip border-emerald-400/25 bg-emerald-500/[0.08] text-emerald-300">
                      Built-in
                    </span>
                  </div>
                  <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
                    Deterministic semantic engine. No API key, no network calls, and no code leaves
                    your environment. Recommended for demos and air-gapped setups.
                  </p>
                </button>
                <button
                  type="button"
                  onClick={() => setField('aiMode', 'openai-compatible')}
                  className={`rounded-xl border p-3.5 text-left transition ${
                    form.aiMode === 'openai-compatible'
                      ? 'border-cyan-400/35 bg-cyan-400/[0.06]'
                      : 'border-white/10 bg-white/[0.02] hover:border-white/20'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <Cpu className="h-4 w-4 text-violet-300" />
                    <span className="text-xs font-semibold text-slate-100">OpenAI-compatible</span>
                    <span className="ml-auto chip border-white/10 bg-white/[0.03] text-slate-400">
                      Optional
                    </span>
                  </div>
                  <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
                    Use OpenAI, Azure gateways, Ollama, or any <span className="font-mono">/chat/completions</span>{' '}
                    endpoint. Falls back to the built-in engine automatically.
                  </p>
                </button>
              </div>

              {form.aiMode === 'openai-compatible' && (
                <div className="grid gap-4 sm:grid-cols-2">
                  <label className="block">
                    <span className="label">Base URL</span>
                    <input
                      value={form.aiBaseUrl}
                      onChange={(e) => setField('aiBaseUrl', e.target.value)}
                      placeholder="https://api.openai.com/v1"
                      className="input font-mono text-[12px]"
                      spellCheck={false}
                    />
                  </label>
                  <label className="block">
                    <span className="label">Model</span>
                    <input
                      value={form.aiModel}
                      onChange={(e) => setField('aiModel', e.target.value)}
                      placeholder="gpt-4o-mini"
                      className="input font-mono text-[12px]"
                      spellCheck={false}
                    />
                  </label>
                  <label className="block">
                    <span className="label">API key</span>
                    <SecretInput
                      value={form.aiApiKey}
                      onChange={(value) => setField('aiApiKey', value)}
                      visible={showAi}
                      onToggle={() => setShowAi((v) => !v)}
                      placeholder="sk-…"
                      configured={form.aiApiKeySet}
                    />
                    {form.aiApiKeySet && (
                      <button
                        className="mt-1 inline-flex items-center gap-1 text-[10px] text-rose-300/70 transition hover:text-rose-200"
                        onClick={() => removeSecret('clearAiApiKey', 'ai')}
                      >
                        <Trash2 className="h-3 w-3" /> Remove stored key
                      </button>
                    )}
                  </label>
                  <label className="block">
                    <span className="label">Max findings per scan</span>
                    <input
                      type="number"
                      min={1}
                      max={100}
                      value={form.aiMaxFindings}
                      onChange={(e) => setField('aiMaxFindings', Number(e.target.value))}
                      className="input font-mono"
                    />
                    <span className="mt-1 block text-[10px] text-slate-600">
                      Limits how many findings are sent to the LLM per scan to control cost.
                    </span>
                  </label>
                  <p className="text-[11px] leading-relaxed text-slate-400 sm:col-span-2">
                    Sent to this endpoint per finding: rule, file, line, the matched line and a short code
                    snippet, plus the PR title. Tokens, keys and passwords are replaced with
                    [REDACTED] placeholders first, and code is marked as untrusted data so instructions in
                    comments are ignored.
                  </p>
                </div>
              )}

              <div className="flex items-start gap-2.5 rounded-lg border border-cyan-400/15 bg-cyan-400/[0.03] px-3.5 py-3">
                <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-300/80" />
                <p className="text-[11px] leading-relaxed text-slate-400">
                  If the LLM is unreachable or returns invalid JSON, CyberShield silently falls back
                  to the deterministic engine so a scan never fails because of AI.
                </p>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-4">
                <div className="min-w-0">
                  {aiTest ? (
                    <TestBanner result={aiTest} />
                  ) : (
                    <p className="text-[10px] text-slate-600">
                      {form.aiMode === 'offline'
                        ? 'Built-in engine requires no configuration.'
                        : 'Test the endpoint before saving to catch credential issues early.'}
                    </p>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {form.aiMode === 'openai-compatible' && (
                    <button
                      className="btn btn-sm"
                      onClick={() => void runAiTest()}
                      disabled={testing === 'ai'}
                    >
                      {testing === 'ai' ? (
                        <Spinner className="h-3.5 w-3.5" />
                      ) : (
                        <FlaskConical className="h-3.5 w-3.5" />
                      )}
                      Test model
                    </button>
                  )}
                  <button
                    className="btn btn-primary btn-sm"
                    onClick={() => void save('ai', aiPatch)}
                    disabled={saving === 'ai'}
                  >
                    {saving === 'ai' ? <Spinner className="h-3.5 w-3.5" /> : <Save className="h-3.5 w-3.5" />}
                    Save
                  </button>
                </div>
              </div>
            </div>
          </SectionCard>

          <SectionCard
            title={
              <span className="flex items-center gap-2">
                <ScanLine className="h-3.5 w-3.5 text-cyan-300" /> Scanner policy
              </span>
            }
            subtitle="Control what CyberShield analyzes and reports"
          >
            <div className="space-y-4 p-5">
              <div className="grid gap-4 sm:grid-cols-2">
                <label className="block">
                  <span className="label">Minimum severity</span>
                  <select
                    value={form.minSeverity}
                    onChange={(e) => setField('minSeverity', e.target.value as SettingsInfo['minSeverity'])}
                    className="input"
                  >
                    {SEVERITY_ORDER.map((severity) => (
                      <option key={severity} value={severity}>
                        {SEVERITY_META[severity].label}
                      </option>
                    ))}
                  </select>
                  <span className="mt-1.5 block text-[10px] leading-relaxed text-slate-600">
                    Findings below this threshold are omitted from scans and pull request comments.
                  </span>
                </label>
                <label className="block">
                  <span className="label">Max files per scan</span>
                  <input
                    type="number"
                    min={10}
                    max={3000}
                    value={form.maxFilesPerScan}
                    onChange={(e) => setField('maxFilesPerScan', Number(e.target.value))}
                    className="input font-mono"
                  />
                  <span className="mt-1.5 block text-[10px] leading-relaxed text-slate-600">
                    Caps GitHub diff fetching for very large pull requests (10–3000 files).
                  </span>
                </label>
              </div>
              <div className="flex justify-end border-t border-white/[0.06] pt-4">
                <button
                  className="btn btn-primary btn-sm"
                  onClick={() =>
                    void save('scanner', {
                      minSeverity: form.minSeverity,
                      maxFilesPerScan: form.maxFilesPerScan,
                    })
                  }
                  disabled={saving === 'scanner'}
                >
                  {saving === 'scanner' ? (
                    <Spinner className="h-3.5 w-3.5" />
                  ) : (
                    <Save className="h-3.5 w-3.5" />
                  )}
                  Save scanner policy
                </button>
              </div>
            </div>
          </SectionCard>
        </div>

        <aside className="space-y-4 xl:sticky xl:top-[84px] xl:self-start">
          <SectionCard
            title={
              <span className="flex items-center gap-2">
                <Server className="h-3.5 w-3.5 text-cyan-300" /> Environment
              </span>
            }
            subtitle="Live platform status"
          >
            <div className="space-y-3 p-5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-500">API</span>
                <span
                  className={`inline-flex items-center gap-1.5 ${
                    health.error ? 'text-rose-300' : 'text-emerald-300'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      health.error ? 'bg-rose-400' : 'bg-emerald-400 animate-pulse-dot'
                    }`}
                  />
                  {health.error ? 'Offline' : 'Operational'}
                </span>
              </div>
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-500">Uptime</span>
                <span className="font-mono text-slate-300">{formatUptime(health.data?.uptimeSeconds)}</span>
              </div>
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-500">AI engine</span>
                <span className="text-slate-300">
                  {health.data?.aiMode === 'openai-compatible' ? 'LLM assisted' : 'CyberShield AI'}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 border-t border-white/[0.06] pt-3">
                {Object.entries(health.data?.tables ?? {}).map(([table, count]) => (
                  <div
                    key={table}
                    className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-2.5 py-2"
                  >
                    <p className="text-[8px] font-semibold uppercase tracking-[0.12em] text-slate-600">
                      {table.replace('_', ' ')}
                    </p>
                    <p className="mt-0.5 font-mono text-sm text-slate-200">{count}</p>
                  </div>
                ))}
              </div>
              {health.error && (
                <p className="text-[10px] leading-relaxed text-rose-300/80">
                  Health check failed: {health.error}
                </p>
              )}
            </div>
          </SectionCard>

          <SectionCard
            title={
              <span className="flex items-center gap-2">
                <Database className="h-3.5 w-3.5 text-cyan-300" /> Demo environment
              </span>
            }
            subtitle="Seeded sample data"
          >
            <div className="space-y-3 p-5">
              <p className="text-[11px] leading-relaxed text-slate-500">
                {form.demoRepos} demo repositories and {form.connectedRepos} GitHub-connected
                repositories. Demo scans run through the real analysis pipeline and AI engine.
              </p>
              <div className="rounded-lg border border-white/[0.06] bg-[#060d17] px-3 py-2">
                <p className="text-[9px] uppercase tracking-[0.12em] text-slate-600">Reseed demo data</p>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <code className="font-mono text-[10px] text-slate-300">npm run seed -- --force</code>
                  <CopyButton value="npm run seed -- --force" label="Copy" />
                </div>
              </div>
              <p className="text-[10px] leading-relaxed text-amber-300/70">
                Reseeding replaces all demo repositories, scans, findings, and activity.
              </p>
            </div>
          </SectionCard>

          <SectionCard title="About CyberShield">
            <div className="p-5">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-cyan-300" />
                <p className="text-sm font-semibold text-white">CyberShield</p>
                <span className="chip border-white/10 bg-white/[0.03] font-mono text-slate-400">
                  v1.0.0
                </span>
              </div>
              <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
                Secure Every Commit. Protect Every Deployment.
              </p>
              <p className="mt-2 text-[10px] leading-relaxed text-slate-600">
                AI-powered GitHub pull request security analysis with a centralized Security Center.
                Built with Node, Express, React, and SQLite.
              </p>
            </div>
          </SectionCard>
        </aside>
      </div>
    </div>
  );
}
