import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const dir = mkdtempSync(join(tmpdir(), 'cybershield-e2e-'));
process.on('exit', () => rmSync(dir, { recursive: true, force: true }));

// Set these before importing config. Empty values also prevent .env defaults.
Object.assign(process.env, {
  HOST: '127.0.0.1',
  DATABASE_URL: join(dir, 'demo.db'),
  GITHUB_TOKEN: '',
  GITHUB_WEBHOOK_SECRET: '',
  GITHUB_AUTO_SCAN: 'false',
  AI_MODE: 'offline',
  AI_API_KEY: '',
});

execFileSync(process.execPath, ['--import', 'tsx', 'server/src/seed/demo.ts'], { stdio: 'inherit' });
await import('../server/src/index.ts');
