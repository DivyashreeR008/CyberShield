/**
 * CyberShield configuration.
 * Loads `.env` from the project root when present, then applies defaults.
 * Every value can also be provided through the Settings page of the
 * CyberShield Security Center (stored in the local database).
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { logger } from './logger';
import { resolveCorsOrigins } from './security';
import { SEVERITIES, type Severity } from './types';

const ROOT = findProjectRoot(__dirname);

/** Locate the monorepo root (the package.json declaring workspaces). */
function findProjectRoot(start: string): string {
  let dir = start;
  for (let i = 0; i < 6; i++) {
    const pkgPath = path.join(dir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { workspaces?: unknown };
        if (pkg.workspaces) return dir;
      } catch {
        /* keep walking */
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return process.cwd();
}

function loadEnvFile(): void {
  const envPath = path.join(ROOT, '.env');
  try {
    if (fs.existsSync(envPath)) {
      process.loadEnvFile(envPath);
    }
  } catch {
    /* ignore malformed .env — defaults below keep the app functional */
  }
}

loadEnvFile();

function str(key: string, fallback = ''): string {
  const v = process.env[key];
  return v === undefined || v === '' ? fallback : v.trim();
}

function bool(key: string, fallback: boolean): boolean {
  const v = process.env[key];
  if (v === undefined || v === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
}

export function positiveInt(v: string | undefined, fallback: number): number {
  if (v === undefined || v === '') return fallback;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** `owner/repo`, using the characters GitHub allows in names. */
const REPO_NAME = /^[A-Za-z0-9-]+\/[A-Za-z0-9._-]+$/;

/**
 * Parse a repository allow-list given as a comma or newline separated string
 * or a string array. Names are lower-cased (GitHub names are case-insensitive)
 * and de-duplicated; entries that are not `owner/repo` are returned in
 * `invalid`.
 */
export function parseRepoList(input: unknown): { repos: string[]; invalid: string[] } {
  const items = Array.isArray(input)
    ? input.filter((v): v is string => typeof v === 'string')
    : typeof input === 'string'
      ? input.split(/[\s,]+/)
      : [];
  const repos: string[] = [];
  const invalid: string[] = [];
  for (const raw of items) {
    const item = raw.trim();
    if (!item) continue;
    if (!REPO_NAME.test(item)) {
      invalid.push(item);
      continue;
    }
    const repo = item.toLowerCase();
    if (!repos.includes(repo)) repos.push(repo);
  }
  return { repos, invalid };
}

/**
 * Parse and validate `MIN_SEVERITY` against `SEVERITIES`, normalizing case and
 * whitespace. Invalid values fall back to `'info'` and report `rejected`.
 */
export function parseMinSeverity(value: string): { value: Severity; rejected?: string } {
  const normalized = value.trim().toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(normalized)) {
    return { value: normalized as Severity };
  }
  return { value: 'info', rejected: value };
}

/**
 * Resolve `MIN_SEVERITY` and log a warning via `logger.warn` when rejected.
 */
export function resolveMinSeverity(value: string): Severity {
  const parsed = parseMinSeverity(value);
  if (parsed.rejected !== undefined) {
    logger.warn('invalid MIN_SEVERITY value; falling back to info', {
      value: parsed.rejected,
    });
  }
  return parsed.value;
}

export interface ServerConfig {
  root: string;
  port: number;
  host: string;
  nodeEnv: 'development' | 'production' | 'test';
  /** Browser origins allowed to call the API cross-origin (`CORS_ORIGINS`). */
  corsOrigins: string[];
  /** `CORS_ORIGINS` entries that were ignored, with the reason. */
  corsOriginsRejected: { value: string; reason: string }[];
  databasePath: string;
  githubToken: string;
  githubWebhookSecret: string;
  githubAutoScan: boolean;
  githubAllowedRepos: string[];
  aiMode: 'offline' | 'openai-compatible';
  aiBaseUrl: string;
  aiApiKey: string;
  aiModel: string;
  aiMaxFindings: number;
  minSeverity: Severity;
  maxFilesPerScan: number;
  clientDist: string;
}

const nodeEnvRaw = str('NODE_ENV', 'development');
const nodeEnv: ServerConfig['nodeEnv'] =
  nodeEnvRaw === 'production' ? 'production' : nodeEnvRaw === 'test' ? 'test' : 'development';

const cors = resolveCorsOrigins(str('CORS_ORIGINS'), nodeEnv);

const databaseUrl = str('DATABASE_URL', '');
const databasePath = databaseUrl
  ? path.isAbsolute(databaseUrl)
    ? databaseUrl
    : path.resolve(ROOT, databaseUrl)
  : path.join(ROOT, 'data', 'cybershield.db');

export const config: ServerConfig = {
  root: ROOT,
  port: positiveInt(process.env.PORT, 4000),
  host: str('HOST', '127.0.0.1'),
  nodeEnv,
  corsOrigins: cors.origins,
  corsOriginsRejected: cors.rejected,
  databasePath,
  githubToken: str('GITHUB_TOKEN'),
  githubWebhookSecret: str('GITHUB_WEBHOOK_SECRET'),
  githubAutoScan: bool('GITHUB_AUTO_SCAN', true),
  githubAllowedRepos: parseRepoList(str('GITHUB_ALLOWED_REPOS')).repos,
  aiMode: str('AI_MODE', 'offline') === 'openai-compatible' ? 'openai-compatible' : 'offline',
  aiBaseUrl: str('AI_BASE_URL', 'https://api.openai.com/v1').replace(/\/+$/, ''),
  aiApiKey: str('AI_API_KEY'),
  aiModel: str('AI_MODEL', 'gpt-4o-mini'),
  aiMaxFindings: positiveInt(process.env.AI_MAX_FINDINGS, 25),
  minSeverity: resolveMinSeverity(str('MIN_SEVERITY', 'info')),
  maxFilesPerScan: positiveInt(process.env.MAX_FILES_PER_SCAN, 300),
  clientDist: path.join(ROOT, 'client', 'dist'),
};

export default config;
