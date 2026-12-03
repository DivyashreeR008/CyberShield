/**
 * GitHub webhook helpers: HMAC signature verification and event parsing.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

/** Verify `X-Hub-Signature-256` (sha256=<hex>) against the raw payload. */
export function verifySignature(secret: string, payload: Buffer, signatureHeader: string | undefined): boolean {
  if (!secret) return false; // no secret configured → reject signed deliveries
  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) return false;
  const expected = createHmac('sha256', secret).update(payload).digest('hex');
  const received = signatureHeader.slice('sha256='.length);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(received, 'utf8');
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export interface WebhookEvent {
  name: string;
  delivery: string;
  action?: string;
}

export function parseEvent(headers: Record<string, string | string[] | undefined>): WebhookEvent {
  const h = (k: string): string => {
    const v = headers[k];
    return Array.isArray(v) ? (v[0] ?? '') : (v ?? '');
  };
  return {
    name: h('x-github-event'),
    delivery: h('x-github-delivery'),
    action: h('x-github-action') || undefined,
  };
}

export interface PrEventPayload {
  action: string;
  number: number;
  pull_request?: {
    number: number;
    title: string;
    state: string;
    merged_at: string | null;
    user: { login: string };
    head: { ref: string; sha: string };
    base: { ref: string; sha: string };
    html_url: string;
    created_at: string;
    updated_at: string;
    additions: number;
    deletions: number;
    changed_files: number;
  };
  repository: {
    full_name: string;
    name: string;
    owner: { login: string };
    description: string | null;
    default_branch: string;
    private: boolean;
    language: string | null;
    html_url: string;
  };
}
