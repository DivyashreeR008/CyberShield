/** Typed fetch client for the CyberShield API. */
import type {
  ActivityEvent,
  Finding,
  FindingStatus,
  HealthInfo,
  Paged,
  PullDetail,
  PullRequest,
  RepoDetail,
  Repository,
  RuleInfo,
  Scan,
  SettingsInfo,
  Severity,
  StatsOverview,
  TrendPoint,
  WebhookDelivery,
} from './types';

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export interface Session {
  authenticated: boolean;
  authEnabled: boolean;
  csrfToken: string | null;
  expiresAt: string | null;
}

let csrfToken: string | null = null;
let onUnauthenticated = () => {};
export function setOnUnauthenticated(fn: () => void) {
  onUnauthenticated = fn;
}

function saveSession(session: Session): Session {
  csrfToken = session.csrfToken;
  return session;
}

const getMe = () => request<Session>('/auth/me').then(saveSession);

type QueryValue = string | number | boolean | undefined | null | string[];

function qs(params: Record<string, QueryValue>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    if (Array.isArray(value)) {
      if (value.length) search.set(key, value.join(','));
    } else {
      search.set(key, String(value));
    }
  }
  const s = search.toString();
  return s ? `?${s}` : '';
}

async function request<T>(path: string, init?: RequestInit, retry = true): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api${path}`, {
      ...init,
      headers: {
        ...(init?.body ? { 'content-type': 'application/json' } : {}),
        ...(csrfToken && init?.method && init.method !== 'GET' ? { 'x-csrf-token': csrfToken } : {}),
        ...(init?.headers ?? {}),
      },
    });
  } catch {
    throw new ApiError('Cannot reach the CyberShield API — is the server running?', 0);
  }
  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }
  if (!response.ok) {
    const message =
      payload && typeof payload === 'object' && 'error' in payload
        ? String((payload as { error: unknown }).error)
        : `Request failed with HTTP ${response.status}`;
    const code =
      payload && typeof payload === 'object' && 'code' in payload
        ? String((payload as { code: unknown }).code)
        : undefined;
    if (code === 'unauthenticated') {
      csrfToken = null;
      onUnauthenticated();
    }
    if (code === 'csrf_failed' && retry) {
      await getMe();
      return request<T>(path, init, false);
    }
    throw new ApiError(message, response.status, code);
  }
  return payload as T;
}

export const api = {
  me: getMe,
  login: (password: string) =>
    request<Session>('/auth/login', { method: 'POST', body: JSON.stringify({ password }) }).then(saveSession),
  logout: () =>
    request<void>('/auth/logout', { method: 'POST' }).then(() => {
      csrfToken = null;
    }),

  health: () => request<HealthInfo>('/health'),

  stats: (days = 30) => request<StatsOverview>(`/stats${qs({ days })}`),
  trends: (days = 30) => request<{ days: number; points: TrendPoint[] }>(`/trends${qs({ days })}`),
  activity: (limit = 30) => request<{ items: ActivityEvent[] }>(`/activity${qs({ limit })}`),
  search: (q: string) =>
    request<{ items: Array<{ type: string; label: string; sub: string; href: string }> }>(
      `/search${qs({ q })}`,
    ),

  repos: () => request<{ items: Repository[] }>('/repos'),
  connectRepo: (fullName: string) =>
    request<{ repository: Repository; imported: number; created: number; updated: number }>('/repos', {
      method: 'POST',
      body: JSON.stringify({ fullName }),
    }),
  syncRepo: (fullName: string) =>
    request<{ repository: Repository; imported: number; created: number; updated: number }>(
      `/repos/${fullName}/sync`,
      { method: 'POST' },
    ),
  repo: (fullName: string) => request<RepoDetail>(`/repos/${fullName}`),
  repoPulls: (fullName: string, params: Record<string, QueryValue> = {}) =>
    request<Paged<PullRequest>>(`/repos/${fullName}/pulls${qs(params)}`),

  pulls: (params: Record<string, QueryValue> = {}) => request<Paged<PullRequest>>(`/pulls${qs(params)}`),
  pull: (id: string) => request<PullDetail>(`/pulls/${id}`),
  rescan: (id: string) =>
    request<{ scan: Scan; findings: Finding[]; opened: number; reopened: number; closed: number; error?: string }>(
      `/pulls/${id}/scan`,
      { method: 'POST' },
    ),
  publishComment: (id: string) =>
    request<{ posted: boolean; simulated: boolean; url: string | null; body: string }>(
      `/pulls/${id}/comment`,
      { method: 'POST' },
    ),

  recentScans: (limit = 8) => request<{ items: Scan[] }>(`/scans${qs({ limit })}`),
  scan: (id: string) => request<{ scan: Scan; findings: Finding[] }>(`/scans/${id}`),

  findings: (params: Record<string, QueryValue> = {}) => request<Paged<Finding>>(`/findings${qs(params)}`),
  findingsExportUrl: (params: Record<string, QueryValue> = {}) =>
    `/api/findings/export.csv${qs(params)}`,
  finding: (id: string) => request<{ finding: Finding; rule: RuleInfo | null }>(`/findings/${id}`),
  updateFindingStatus: (id: string, status: FindingStatus) =>
    request<{ finding: Finding }>(`/findings/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  bulkUpdateFindingStatus: (ids: string[], status: FindingStatus) =>
    request<{
      status: FindingStatus;
      requested: number;
      unique: number;
      updated: number;
      skipped: number;
      updatedIds: string[];
      skippedIds: string[];
    }>('/findings/bulk', {
      method: 'PATCH',
      body: JSON.stringify({ ids, status }),
    }),

  rules: () => request<{ categories: Array<{ id: string; label: string }>; items: RuleInfo[] }>('/rules'),

  webhookDeliveries: (limit = 25) =>
    request<{ items: WebhookDelivery[] }>(`/webhooks/deliveries${qs({ limit })}`),

  settings: () => request<SettingsInfo>('/settings'),
  saveSettings: (patch: Record<string, unknown>) =>
    request<{ ok: boolean; githubToken: string; aiApiKey: string; githubWebhookSecret: string }>('/settings', {
      method: 'PUT',
      body: JSON.stringify(patch),
    }),
  testGithub: (token?: string) =>
    request<{ ok: boolean; login?: string; name?: string | null; error?: string }>('/settings/test-github', {
      method: 'POST',
      body: JSON.stringify({ token }),
    }),
  testAi: (payload: { apiKey?: string; baseUrl?: string; model?: string }) =>
    request<{ ok: boolean; model?: string; latencyMs?: number; reply?: string; error?: string }>(
      '/settings/test-ai',
      { method: 'POST', body: JSON.stringify(payload) },
    ),
};

export type { Severity };
