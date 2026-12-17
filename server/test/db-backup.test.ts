/**
 * Tests for CyberShield SQLite backup and restore scripts.
 * All tests use isolated temporary directories and never touch data/cybershield.db.
 */
import { after, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const ROOT_DIR = path.resolve(__dirname, '..', '..');
const BACKUP_SCRIPT = path.join(ROOT_DIR, 'scripts', 'db-backup.mjs');
const RESTORE_SCRIPT = path.join(ROOT_DIR, 'scripts', 'db-restore.mjs');

const tmpRoot = mkdtempSync(path.join(tmpdir(), 'cybershield-db-cli-'));

after(() => {
  rmSync(tmpRoot, { recursive: true, force: true });
});

interface BackupResult {
  dbPath: string;
  outPath: string;
  bytes: number;
  tables: string[];
}

interface RestoreResult {
  sourceBackupPath: string;
  targetDbPath: string;
  preRestorePath: string | null;
  rawFallback: boolean;
  bytes: number;
  tables: string[];
}

async function loadBackupModule(): Promise<{
  runBackup: (opts?: Record<string, unknown>) => BackupResult;
}> {
  return import(pathToFileURL(BACKUP_SCRIPT).href) as Promise<{
    runBackup: (opts?: Record<string, unknown>) => BackupResult;
  }>;
}

async function loadRestoreModule(): Promise<{
  runRestore: (opts?: Record<string, unknown>) => RestoreResult;
}> {
  return import(pathToFileURL(RESTORE_SCRIPT).href) as Promise<{
    runRestore: (opts?: Record<string, unknown>) => RestoreResult;
  }>;
}

function createCyberShieldDb(
  dbPath: string,
  options: { repoName?: string; secretToken?: string; keepOpen?: boolean } = {},
): DatabaseSync | null {
  mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS repositories (
      id TEXT PRIMARY KEY,
      full_name TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      owner TEXT NOT NULL,
      default_branch TEXT NOT NULL DEFAULT 'main',
      is_private INTEGER NOT NULL DEFAULT 0,
      url TEXT NOT NULL,
      source TEXT NOT NULL DEFAULT 'github',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS pull_requests (
      id TEXT PRIMARY KEY,
      repo_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
      number INTEGER NOT NULL,
      title TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      pull_request_id TEXT NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
      status TEXT NOT NULL,
      started_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS findings (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      pull_request_id TEXT NOT NULL REFERENCES pull_requests(id) ON DELETE CASCADE,
      repo_id TEXT NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
      rule_id TEXT NOT NULL,
      rule_name TEXT NOT NULL,
      category TEXT NOT NULL,
      severity TEXT NOT NULL,
      title TEXT NOT NULL,
      file TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      first_seen_at TEXT NOT NULL,
      last_seen_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS activity (
      id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      repo_full_name TEXT NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS ai_analyses (
      fingerprint TEXT NOT NULL,
      model TEXT NOT NULL,
      prompt_version TEXT NOT NULL,
      analysis_json TEXT NOT NULL,
      created_at TEXT NOT NULL,
      last_used_at TEXT NOT NULL,
      PRIMARY KEY (fingerprint, model, prompt_version)
    );
  `);

  const now = new Date().toISOString();
  const repoName = options.repoName ?? 'acme/payments-api';
  const [owner, name] = repoName.split('/');

  db.prepare(
    `INSERT INTO repositories (id, full_name, name, owner, url, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).run('repo_1', repoName, name ?? repoName, owner ?? 'acme', `https://github.com/${repoName}`, now, now);

  if (options.secretToken) {
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('githubToken', options.secretToken);
  }

  if (options.keepOpen) {
    return db;
  }
  db.close();
  return null;
}

function runCli(scriptPath: string, args: string[], envOverrides: Record<string, string> = {}) {
  return spawnSync(process.execPath, [scriptPath, ...args], {
    cwd: ROOT_DIR,
    encoding: 'utf8',
    env: {
      ...process.env,
      ...envOverrides,
    },
  });
}

describe('SQLite backup and restore scripts', () => {
  test('creates a verified timestamped backup while the database is open and idle in WAL mode', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'backup-wal- '));
    const dbPath = path.join(dir, 'data', 'cybershield.db');
    const openDb = createCyberShieldDb(dbPath, {
      repoName: 'acme/live-wal',
      secretToken: 'ghp_DO_NOT_PRINT_THIS_SECRET',
      keepOpen: true,
    });

    try {
      // Write an extra uncheckpointed row into the WAL while connection remains open.
      openDb!.exec('PRAGMA wal_autocheckpoint = 0;');
      openDb!
        .prepare('INSERT INTO settings (key, value) VALUES (?, ?)')
        .run('aiApiKey', 'sk-secret-key-should-not-leak');

      const { runBackup } = await loadBackupModule();
      const fixedDate = new Date(2026, 11, 17, 9, 5, 4);
      const result = runBackup({
        dbPath,
        now: fixedDate,
        skipEnvFile: true,
        env: {},
      });

      assert.equal(
        result.outPath,
        path.join(dir, 'data', 'backups', 'cybershield-20261217-090504.db'),
      );
      assert.ok(existsSync(result.outPath));
      assert.ok(result.bytes > 0);
      assert.ok(result.tables.includes('repositories'));
      assert.ok(result.tables.includes('settings'));

      const checkDb = new DatabaseSync(result.outPath, { readOnly: true });
      try {
        const integrity = checkDb.prepare('PRAGMA integrity_check').get() as { integrity_check: string };
        assert.equal(integrity.integrity_check, 'ok');
        const repoRow = checkDb.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
          full_name: string;
        };
        assert.equal(repoRow.full_name, 'acme/live-wal');
        const walRow = checkDb.prepare('SELECT value FROM settings WHERE key = ?').get('aiApiKey') as {
          value: string;
        };
        assert.equal(walRow.value, 'sk-secret-key-should-not-leak');
      } finally {
        checkDb.close();
      }
    } finally {
      openDb?.close();
    }
  });

  test('refuses to overwrite an existing backup unless --force is set', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'backup-overwrite-'));
    const dbPath = path.join(dir, 'cybershield.db');
    const outPath = path.join(dir, 'backups', 'manual.db');
    createCyberShieldDb(dbPath, { repoName: 'acme/initial' });

    const { runBackup } = await loadBackupModule();
    runBackup({ dbPath, outPath, skipEnvFile: true, env: {} });

    assert.throws(
      () => runBackup({ dbPath, outPath, force: false, skipEnvFile: true, env: {} }),
      /already exists/i,
    );

    // Modify source and overwrite with --force.
    const db = new DatabaseSync(dbPath);
    db.prepare('UPDATE repositories SET full_name = ? WHERE id = ?').run('acme/updated', 'repo_1');
    db.close();

    runBackup({ dbPath, outPath, force: true, skipEnvFile: true, env: {} });
    const verify = new DatabaseSync(outPath, { readOnly: true });
    try {
      const row = verify.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
        full_name: string;
      };
      assert.equal(row.full_name, 'acme/updated');
    } finally {
      verify.close();
    }
  });

  test('restore rejects non-existent, non-SQLite, corrupt, and unknown databases without modifying target', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'restore-invalid-'));
    const targetDb = path.join(dir, 'cybershield.db');
    createCyberShieldDb(targetDb, { repoName: 'acme/untouched' });
    const originalBytes = readFileSync(targetDb);

    const { runRestore } = await loadRestoreModule();

    // 1. Missing file
    assert.throws(
      () => runRestore({ backupFile: path.join(dir, 'missing.db'), dbPath: targetDb, skipEnvFile: true }),
      /not found/i,
    );

    // 2. Non-SQLite file
    const textBackup = path.join(dir, 'not-sqlite.db');
    writeFileSync(textBackup, 'not a sqlite database at all '.repeat(10), 'utf8');
    assert.throws(
      () => runRestore({ backupFile: textBackup, dbPath: targetDb, skipEnvFile: true }),
      /SQLite 3 header/i,
    );

    // 3. Unknown SQLite database (missing CyberShield tables)
    const unknownDb = path.join(dir, 'unknown.db');
    const foreign = new DatabaseSync(unknownDb);
    try {
      foreign.exec("CREATE TABLE unrelated (id INTEGER PRIMARY KEY, note TEXT); INSERT INTO unrelated VALUES (1, 'hi');");
    } finally {
      foreign.close();
    }
    assert.throws(
      () => runRestore({ backupFile: unknownDb, dbPath: targetDb, skipEnvFile: true }),
      /missing expected CyberShield tables/i,
    );

    // 4. Corrupt SQLite database (valid header, corrupted B-tree pages)
    const corruptDb = path.join(dir, 'corrupt.db');
    const validForCorrupt = path.join(dir, 'seed-for-corrupt.db');
    createCyberShieldDb(validForCorrupt, { repoName: 'acme/corrupt-seed' });
    const buf = Buffer.from(readFileSync(validForCorrupt));
    // Corrupt bytes well past the 100-byte header so SQLite header passes but integrity_check fails.
    for (let i = 100; i < Math.min(buf.length, 2048); i += 1) {
      buf[i] = 0xff;
    }
    writeFileSync(corruptDb, buf);
    assert.throws(
      () => runRestore({ backupFile: corruptDb, dbPath: targetDb, skipEnvFile: true }),
      /integrity|malformed|not a database|file is not a database/i,
    );

    // Target DB must remain byte-for-byte untouched and no pre-restore backups created.
    assert.deepEqual(readFileSync(targetDb), originalBytes);
    assert.equal(existsSync(path.join(dir, 'backups')), false);
  });

  test('restore refuses when active WAL/SHM sidecars exist unless --force is passed', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'restore-sidecars-'));
    const targetDb = path.join(dir, 'cybershield.db');
    const backupDb = path.join(dir, 'good-backup.db');
    createCyberShieldDb(backupDb, { repoName: 'acme/from-backup' });

    const active = createCyberShieldDb(targetDb, { repoName: 'acme/running', keepOpen: true });
    try {
      const { runRestore } = await loadRestoreModule();
      assert.throws(
        () => runRestore({ backupFile: backupDb, dbPath: targetDb, skipEnvFile: true }),
        /appears to be in use|Stop the CyberShield server/i,
      );
    } finally {
      active?.close();
    }
  });

  test('restore backs up the current database first and atomically replaces it', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'restore-success-'));
    const targetDb = path.join(dir, 'cybershield.db');
    const backupDir = path.join(dir, 'backups');
    const backupFile = path.join(dir, 'snapshot.db');

    createCyberShieldDb(backupFile, { repoName: 'acme/restored-state' });
    createCyberShieldDb(targetDb, { repoName: 'acme/current-before-restore' });

    const { runRestore } = await loadRestoreModule();
    const res = runRestore({
      backupFile,
      dbPath: targetDb,
      backupDir,
      skipEnvFile: true,
      env: {},
    });

    assert.equal(res.rawFallback, false);
    assert.ok(res.preRestorePath && existsSync(res.preRestorePath));
    assert.ok(path.basename(res.preRestorePath).startsWith('cybershield-pre-restore-'));

    // Restored DB has snapshot data.
    const restored = new DatabaseSync(targetDb, { readOnly: true });
    try {
      const row = restored.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
        full_name: string;
      };
      assert.equal(row.full_name, 'acme/restored-state');
    } finally {
      restored.close();
    }

    // Pre-restore backup preserved the previous data.
    const pre = new DatabaseSync(res.preRestorePath, { readOnly: true });
    try {
      const row = pre.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
        full_name: string;
      };
      assert.equal(row.full_name, 'acme/current-before-restore');
    } finally {
      pre.close();
    }
  });

  test('restore preserves a raw fallback copy when the current database is damaged', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'restore-damaged-target-'));
    const targetDb = path.join(dir, 'cybershield.db');
    const backupFile = path.join(dir, 'healthy.db');
    createCyberShieldDb(backupFile, { repoName: 'acme/recovered' });

    writeFileSync(targetDb, 'damaged-target-content', 'utf8');

    const { runRestore } = await loadRestoreModule();
    const res = runRestore({ backupFile, dbPath: targetDb, skipEnvFile: true, env: {} });

    assert.equal(res.rawFallback, true);
    assert.ok(res.preRestorePath && existsSync(res.preRestorePath));
    assert.equal(readFileSync(res.preRestorePath, 'utf8'), 'damaged-target-content');

    const restored = new DatabaseSync(targetDb, { readOnly: true });
    try {
      const row = restored.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
        full_name: string;
      };
      assert.equal(row.full_name, 'acme/recovered');
    } finally {
      restored.close();
    }
  });

  test('CLI backup and restore handle DATABASE_URL, paths with spaces, and never print secrets or row contents', () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'cli path with spaces-'));
    const dbPath = path.join(dir, 'cybershield.db');
    const backupPath = path.join(dir, 'backups', 'cli backup.db');
    const secret = 'ghp_SUPER_SECRET_TOKEN_987654321';
    const sensitiveRepo = 'acme/private-secret-repo';

    createCyberShieldDb(dbPath, { repoName: sensitiveRepo, secretToken: secret });

    const backupRun = runCli(BACKUP_SCRIPT, ['--out', backupPath], { DATABASE_URL: dbPath });
    assert.equal(backupRun.status, 0, backupRun.stderr);
    assert.ok(existsSync(backupPath));
    assert.ok(statSync(backupPath).size > 0);
    assert.ok(!backupRun.stdout.includes(secret));
    assert.ok(!backupRun.stdout.includes(sensitiveRepo));
    assert.ok(!backupRun.stderr.includes(secret));

    // Overwrite target with different data, then restore via CLI.
    const mutate = new DatabaseSync(dbPath);
    mutate.prepare('UPDATE repositories SET full_name = ? WHERE id = ?').run('acme/other', 'repo_1');
    mutate.close();

    const restoreRun = runCli(RESTORE_SCRIPT, [backupPath], { DATABASE_URL: dbPath });
    assert.equal(restoreRun.status, 0, restoreRun.stderr);
    assert.match(restoreRun.stdout, /Next steps:/);
    assert.ok(!restoreRun.stdout.includes(secret));
    assert.ok(!restoreRun.stdout.includes(sensitiveRepo));
    assert.ok(!restoreRun.stderr.includes(secret));

    const verify = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = verify.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
        full_name: string;
      };
      assert.equal(row.full_name, sensitiveRepo);
    } finally {
      verify.close();
    }
  });

  test('restore with --force removes stale WAL/SHM sidecars after an unclean shutdown', async () => {
    const dir = mkdtempSync(path.join(tmpRoot, 'restore-stale-wal-'));
    const targetDb = path.join(dir, 'cybershield.db');
    const backupFile = path.join(dir, 'clean-backup.db');
    createCyberShieldDb(backupFile, { repoName: 'acme/clean-restored' });
    createCyberShieldDb(targetDb, { repoName: 'acme/crashed' });

    // Simulate orphaned WAL/SHM files left behind by a crashed process.
    writeFileSync(`${targetDb}-wal`, 'stale-wal-bytes', 'utf8');
    writeFileSync(`${targetDb}-shm`, 'stale-shm-bytes', 'utf8');

    const { runRestore } = await loadRestoreModule();
    runRestore({ backupFile, dbPath: targetDb, force: true, skipEnvFile: true, env: {} });

    assert.equal(existsSync(`${targetDb}-wal`), false);
    assert.equal(existsSync(`${targetDb}-shm`), false);
    const restored = new DatabaseSync(targetDb, { readOnly: true });
    try {
      const row = restored.prepare('SELECT full_name FROM repositories WHERE id = ?').get('repo_1') as {
        full_name: string;
      };
      assert.equal(row.full_name, 'acme/clean-restored');
    } finally {
      restored.close();
    }
  });

  test('CLI --help exits cleanly for both backup and restore commands', () => {
    const backupHelp = runCli(BACKUP_SCRIPT, ['--help']);
    assert.equal(backupHelp.status, 0);
    assert.match(backupHelp.stdout, /CyberShield SQLite Backup/);

    const restoreHelp = runCli(RESTORE_SCRIPT, ['--help']);
    assert.equal(restoreHelp.status, 0);
    assert.match(restoreHelp.stdout, /Stop the CyberShield server before running restore/);
  });
});
