/**
 * CyberShield configuration.
 * Loads `.env` from the project root when present, then applies defaults.
 * Every value can also be provided through the Settings page of the
 * CyberShield Security Center (stored in the local database).
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { resolveCorsOrigins } from './security';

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

function int(key: string, fallback: number): number {
  const v = process.env[key];
  if (v === undefined || v === '') return fallback;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : fallback;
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
  aiMode: 'offline' | 'openai-compatible';
  aiBaseUrl: string;
  aiApiKey: string;
  aiModel: string;
  aiMaxFindings: number;
  minSeverity: 'critical' | 'high' | 'medium' | 'low' | 'info';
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
  port: int('PORT', 4000),
  host: str('HOST', '127.0.0.1'),
  nodeEnv,
  corsOrigins: cors.origins,
  corsOriginsRejected: cors.rejected,
  databasePath,
  githubToken: str('GITHUB_TOKEN'),
  githubWebhookSecret: str('GITHUB_WEBHOOK_SECRET'),
  githubAutoScan: bool('GITHUB_AUTO_SCAN', true),
  aiMode: str('AI_MODE', 'offline') === 'openai-compatible' ? 'openai-compatible' : 'offline',
  aiBaseUrl: str('AI_BASE_URL', 'https://api.openai.com/v1').replace(/\/+$/, ''),
  aiApiKey: str('AI_API_KEY'),
  aiModel: str('AI_MODEL', 'gpt-4o-mini'),
  aiMaxFindings: int('AI_MAX_FINDINGS', 25),
  minSeverity: str('MIN_SEVERITY', 'info') as ServerConfig['minSeverity'],
  maxFilesPerScan: int('MAX_FILES_PER_SCAN', 300),
  clientDist: path.join(ROOT, 'client', 'dist'),
};

export default config;
