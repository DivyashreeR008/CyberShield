/**
 * GitHub client rate-limit handling (#68). Fetch is mocked throughout —
 * these tests never call the real GitHub API.
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { GitHubClient, GitHubError } from '../src/github/client';

const realFetch = globalThis.fetch;
let calls: Array<{ url: string; init?: RequestInit }> = [];

function mockFetch(responses: Response[]): void {
  calls = [];
  let index = 0;
  globalThis.fetch = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), init });
    const response = responses[Math.min(index, responses.length - 1)];
    index++;
    return response;
  }) as typeof fetch;
}

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

function client(): GitHubClient {
  return new GitHubClient(undefined, 'https://api.github.test');
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

test('primary rate limit: hint carries the wait from x-ratelimit-reset, no retry', async () => {
  const reset = Math.floor(Date.now() / 1000) + 3600;
  mockFetch([
    jsonResponse(
      403,
      { message: 'API rate limit exceeded' },
      { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(reset) },
    ),
  ]);

  await assert.rejects(client().getRepo('octo', 'shield'), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.equal(err.status, 403);
    assert.match(err.hint ?? '', /rate limit exhausted — retry after 3[0-9]{3} seconds/);
    return true;
  });
  assert.equal(calls.length, 1);
});

test('secondary rate limit with a short Retry-After: GET is retried once and succeeds', async () => {
  mockFetch([
    jsonResponse(429, { message: 'You have exceeded a secondary rate limit' }, { 'retry-after': '1' }),
    jsonResponse(200, { login: 'octocat' }),
  ]);

  const user = await client().getUser();
  assert.equal(user.login, 'octocat');
  assert.equal(calls.length, 2);
});

test('secondary rate limit with a long Retry-After: no retry, hint carries the wait', async () => {
  mockFetch([
    jsonResponse(429, { message: 'You have exceeded a secondary rate limit' }, { 'retry-after': '120' }),
  ]);

  await assert.rejects(client().getUser(), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.equal(err.status, 429);
    assert.match(err.hint ?? '', /secondary rate limit hit — retry after 120 seconds/);
    return true;
  });
  assert.equal(calls.length, 1);
});

test('secondary rate limit by body wording alone is classified as secondary', async () => {
  mockFetch([
    jsonResponse(403, {
      message: 'You have exceeded a secondary rate limit. Please wait a few minutes before you try again.',
    }),
  ]);

  await assert.rejects(client().getUser(), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.match(err.hint ?? '', /secondary rate limit hit — wait at least a minute/);
    return true;
  });
  assert.equal(calls.length, 1);
});

test('plain 403 gets no rate-limit hint and is not retried', async () => {
  mockFetch([jsonResponse(403, { message: 'Resource not accessible by integration' })]);

  await assert.rejects(client().getUser(), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.equal(err.status, 403);
    assert.equal(err.hint, undefined);
    return true;
  });
  assert.equal(calls.length, 1);
});

test('postPullComment is never retried, even with a short Retry-After', async () => {
  mockFetch([
    jsonResponse(403, { message: 'You have exceeded a secondary rate limit' }, { 'retry-after': '1' }),
  ]);

  await assert.rejects(client().postPullComment('octo', 'shield', 1, 'summary'), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.match(err.hint ?? '', /secondary rate limit hit — retry after 1 seconds/);
    return true;
  });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init?.method, 'POST');
});

test('a retry that is rate limited again surfaces the second error after exactly two calls', async () => {
  mockFetch([
    jsonResponse(403, { message: 'You have exceeded a secondary rate limit' }, { 'retry-after': '0' }),
    jsonResponse(403, { message: 'You have exceeded a secondary rate limit' }, { 'retry-after': '60' }),
  ]);

  await assert.rejects(client().getUser(), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.match(err.hint ?? '', /retry after 60 seconds/);
    return true;
  });
  assert.equal(calls.length, 2);
});

test('Retry-After as an HTTP date is honoured in the hint', async () => {
  const retryAt = new Date(Date.now() + 120_000).toUTCString();
  mockFetch([
    jsonResponse(429, { message: 'Too Many Requests' }, { 'retry-after': retryAt }),
  ]);

  await assert.rejects(client().getUser(), (err: unknown) => {
    assert.ok(err instanceof GitHubError);
    assert.match(err.hint ?? '', /secondary rate limit hit — retry after 1[12][0-9] seconds/);
    return true;
  });
  assert.equal(calls.length, 1);
});
