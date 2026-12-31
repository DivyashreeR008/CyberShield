/**
 * Minimal GitHub REST API v3 client used by CyberShield to fetch pull
 * request diffs and publish security summaries as PR comments.
 */
import { logger } from '../logger';

export class GitHubError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly hint?: string,
  ) {
    super(message);
    this.name = 'GitHubError';
  }
}

export interface GhRepo {
  full_name: string;
  name: string;
  owner: { login: string };
  description: string | null;
  default_branch: string;
  private: boolean;
  language: string | null;
  html_url: string;
  stargazers_count: number;
}

export interface GhPull {
  number: number;
  title: string;
  user: { login: string };
  state: 'open' | 'closed';
  merged_at: string | null;
  head: { ref: string; sha: string };
  base: { ref: string; sha: string };
  html_url: string;
  created_at: string;
  updated_at: string;
  additions: number;
  deletions: number;
  changed_files: number;
}

export interface GhPullFile {
  filename: string;
  previous_filename?: string;
  status: 'added' | 'modified' | 'removed' | 'renamed' | 'copied' | 'changed';
  additions: number;
  deletions: number;
  changes: number;
  patch?: string;
}

const API_VERSION = '2022-11-28';

/** Longest rate-limit wait we will sit through for a single automatic retry. */
const MAX_RETRY_WAIT_SECONDS = 5;

type RateLimitKind = 'primary' | 'secondary';

interface RateLimit {
  kind: RateLimitKind;
  /** Seconds to wait before retrying, when GitHub told us. */
  waitSeconds?: number;
}

/** Parse a Retry-After header: delta-seconds, or an HTTP date. */
function parseRetryAfter(value: string | null, nowMs: number): number | undefined {
  if (!value?.trim()) return undefined;
  const seconds = Number(value);
  if (Number.isFinite(seconds)) return Math.max(0, Math.ceil(seconds));
  const dateMs = Date.parse(value);
  if (Number.isFinite(dateMs)) return Math.max(0, Math.ceil((dateMs - nowMs) / 1000));
  return undefined;
}

/**
 * Classify a 403/429 as a primary rate limit (quota exhausted), a secondary
 * rate limit (abuse/concurrency throttle), or neither (a plain 403, e.g. a
 * permission problem). Returns undefined for the plain case.
 */
function classifyRateLimit(response: Response, apiMessage: string, nowMs: number): RateLimit | undefined {
  if (response.status !== 403 && response.status !== 429) return undefined;

  const retryAfter = parseRetryAfter(response.headers.get('retry-after'), nowMs);

  if (response.headers.get('x-ratelimit-remaining') === '0') {
    let waitSeconds = retryAfter;
    if (waitSeconds === undefined) {
      const reset = Number(response.headers.get('x-ratelimit-reset'));
      if (Number.isFinite(reset) && reset > 0) {
        waitSeconds = Math.max(0, Math.ceil(reset - nowMs / 1000));
      }
    }
    return { kind: 'primary', waitSeconds };
  }

  const secondaryWording = /secondary rate limit|abuse detection/i.test(apiMessage);
  if (retryAfter !== undefined || secondaryWording || response.status === 429) {
    return { kind: 'secondary', waitSeconds: retryAfter };
  }

  return undefined;
}

function rateLimitHint(limit: RateLimit): string {
  if (limit.kind === 'primary') {
    return limit.waitSeconds !== undefined
      ? `GitHub API rate limit exhausted — retry after ${limit.waitSeconds} seconds. Authenticate with a token to raise the limit.`
      : 'GitHub API rate limit exhausted — it resets within an hour. Authenticate with a token to raise the limit.';
  }
  return limit.waitSeconds !== undefined
    ? `GitHub API secondary rate limit hit — retry after ${limit.waitSeconds} seconds.`
    : 'GitHub API secondary rate limit hit — wait at least a minute before retrying.';
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class GitHubClient {
  constructor(
    private readonly token: string | undefined,
    private readonly baseUrl = process.env.GITHUB_API_BASE_URL || 'https://api.github.com',
  ) {}

  get authenticated(): boolean {
    return Boolean(this.token && this.token.length > 10);
  }

  private async request<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
    const headers: Record<string, string> = {
      accept: 'application/vnd.github+json',
      'x-github-api-version': API_VERSION,
      'user-agent': 'CyberShield-Security-Scanner',
      ...(init.headers as Record<string, string> | undefined),
    };
    if (this.authenticated) headers.authorization = `Bearer ${this.token}`;

    let response: Response;
    try {
      response = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    } catch (err) {
      throw new GitHubError(
        `Unable to reach GitHub: ${err instanceof Error ? err.message : String(err)}`,
        0,
        'Check your network connection and proxy settings.',
      );
    }

    if (!response.ok) {
      const body = (await response.text().catch(() => '')).slice(0, 500);
      let apiMessage = '';
      try {
        apiMessage = (JSON.parse(body) as { message?: string }).message ?? '';
      } catch {
        /* non-JSON error body */
      }

      const rateLimit = classifyRateLimit(response, apiMessage, Date.now());
      const method = (init.method ?? 'GET').toUpperCase();
      if (
        rateLimit &&
        !retried &&
        method === 'GET' &&
        rateLimit.waitSeconds !== undefined &&
        rateLimit.waitSeconds <= MAX_RETRY_WAIT_SECONDS
      ) {
        // Idempotent read with a short, explicit wait: sit it out and try
        // once more. Writes (postPullComment) are never replayed.
        await sleep(rateLimit.waitSeconds * 1000);
        return this.request<T>(path, init, true);
      }

      let hint: string | undefined;
      if (response.status === 401) hint = 'The GitHub token is missing, expired or lacks the required scopes.';
      else if (rateLimit) hint = rateLimitHint(rateLimit);
      else if (response.status === 404) hint = 'Repository or pull request not found (private repos need a token with repo scope).';
      throw new GitHubError(`GitHub API ${response.status}: ${apiMessage || body || response.statusText}`, response.status, hint);
    }
    return (await response.json()) as T;
  }

  async getUser(): Promise<{ login: string; name?: string | null; avatar_url?: string }> {
    return this.request('/user');
  }

  async getRepo(owner: string, repo: string): Promise<GhRepo> {
    return this.request(`/repos/${owner}/${repo}`);
  }

  async listPulls(owner: string, repo: string, state: 'open' | 'closed' | 'all' = 'open'): Promise<GhPull[]> {
    const pulls: GhPull[] = [];
    for (let page = 1; page <= 20; page++) {
      const batch = await this.request<GhPull[]>(
        `/repos/${owner}/${repo}/pulls?state=${state}&per_page=100&sort=updated&page=${page}`,
      );
      pulls.push(...batch);
      if (batch.length < 100) break;
    }
    return pulls;
  }

  async getPull(owner: string, repo: string, number: number): Promise<GhPull> {
    return this.request(`/repos/${owner}/${repo}/pulls/${number}`);
  }

  async getPullFiles(
    owner: string,
    repo: string,
    number: number,
    maxFiles = 300,
  ): Promise<GhPullFile[]> {
    const cap = Math.min(3000, Math.max(0, Math.floor(Number.isFinite(maxFiles) ? maxFiles : 300)));
    if (cap === 0) return [];
    const maxPages = Math.ceil(cap / 100);
    const files: GhPullFile[] = [];
    for (let page = 1; page <= maxPages; page++) {
      const batch = await this.request<GhPullFile[]>(
        `/repos/${owner}/${repo}/pulls/${number}/files?per_page=100&page=${page}`,
      );
      files.push(...batch);
      if (batch.length < 100 || files.length >= cap) break;
    }
    return files.slice(0, cap);
  }

  /** Fetch full file content at a ref; returns null when unavailable. */
  async getFileContent(owner: string, repo: string, path: string, ref: string): Promise<string | null> {
    try {
      const data = await this.request<{ content?: string; encoding?: string; size?: number }>(
        `/repos/${owner}/${repo}/contents/${encodeURIComponent(path).replace(/%2F/gi, '/')}?ref=${encodeURIComponent(ref)}`,
      );
      if (data.size && data.size > 1_000_000) return null;
      if (data.encoding === 'base64' && data.content) {
        return Buffer.from(data.content.replace(/\n/g, ''), 'base64').toString('utf8');
      }
      return null;
    } catch (err) {
      if (err instanceof GitHubError && err.status === 404) return null;
      logger.warn('github file fetch failed', { path, error: err instanceof Error ? err.message : String(err) });
      return null;
    }
  }

  async postPullComment(owner: string, repo: string, number: number, body: string): Promise<string> {
    const res = await this.request<{ html_url: string }>(`/repos/${owner}/${repo}/issues/${number}/comments`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ body }),
    });
    return res.html_url;
  }
}

export function splitRepo(fullName: string): { owner: string; repo: string } {
  const [owner, repo] = fullName.split('/');
  if (!owner || !repo) throw new Error(`Invalid repository name: "${fullName}"`);
  return { owner, repo };
}
