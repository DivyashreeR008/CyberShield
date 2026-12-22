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

export interface InlineReviewCommentInput {
  path: string;
  line: number;
  side: 'RIGHT';
  body: string;
}

export class GitHubClient {
  constructor(
    private readonly token: string | undefined,
    private readonly baseUrl = process.env.GITHUB_API_BASE_URL || 'https://api.github.com',
  ) {}

  get authenticated(): boolean {
    return Boolean(this.token && this.token.length > 10);
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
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
      let hint: string | undefined;
      if (response.status === 401) hint = 'The GitHub token is missing, expired or lacks the required scopes.';
      else if (response.status === 403 && response.headers.get('x-ratelimit-remaining') === '0')
        hint = 'GitHub API rate limit exhausted — it resets within an hour. Authenticate with a token to raise the limit.';
      else if (response.status === 404) hint = 'Repository or pull request not found (private repos need a token with repo scope).';
      let apiMessage = '';
      try {
        apiMessage = (JSON.parse(body) as { message?: string }).message ?? '';
      } catch {
        /* non-JSON error body */
      }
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
    return this.request(`/repos/${owner}/${repo}/pulls?state=${state}&per_page=100&sort=updated`);
  }

  async getPull(owner: string, repo: string, number: number): Promise<GhPull> {
    return this.request(`/repos/${owner}/${repo}/pulls/${number}`);
  }

  async getPullFiles(owner: string, repo: string, number: number): Promise<GhPullFile[]> {
    const files: GhPullFile[] = [];
    for (let page = 1; page <= 3; page++) {
      const batch = await this.request<GhPullFile[]>(
        `/repos/${owner}/${repo}/pulls/${number}/files?per_page=100&page=${page}`,
      );
      files.push(...batch);
      if (batch.length < 100) break;
    }
    return files;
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

  async listPullReviewComments(
    owner: string,
    repo: string,
    number: number,
  ): Promise<Array<{ id: number; path: string; line?: number | null; commit_id?: string; body: string }>> {
    return this.request(`/repos/${owner}/${repo}/pulls/${number}/comments?per_page=100`);
  }

  async createPullReview(
    owner: string,
    repo: string,
    number: number,
    input: {
      commitId?: string;
      body?: string;
      event?: 'COMMENT';
      comments: InlineReviewCommentInput[];
    },
  ): Promise<{ id: number; html_url: string }> {
    return this.request(`/repos/${owner}/${repo}/pulls/${number}/reviews`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        commit_id: input.commitId,
        body: input.body,
        event: input.event ?? 'COMMENT',
        comments: input.comments,
      }),
    });
  }
}

export function splitRepo(fullName: string): { owner: string; repo: string } {
  const [owner, repo] = fullName.split('/');
  if (!owner || !repo) throw new Error(`Invalid repository name: "${fullName}"`);
  return { owner, repo };
}
