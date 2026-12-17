/**
 * Shared SQLite backup, validation, and path helpers for CyberShield CLI scripts.
 * Uses Node's built-in `node:sqlite` module and never prints row contents or secrets.
 */
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

export const SQLITE_MAGIC_HEADER = Buffer.from('53514c69746520666f726d6174203300', 'hex');

export const EXPECTED_TABLES = [
  'repositories',
  'pull_requests',
  'scans',
  'findings',
  'activity',
  'settings',
];

/**
 * Locate the monorepo root (the directory whose package.json declares workspaces).
 */
export function findProjectRoot(startDir = path.dirname(fileURLToPath(import.meta.url))) {
  let dir = startDir;
  for (let i = 0; i < 6; i += 1) {
    const pkgPath = path.join(dir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg && typeof pkg === 'object' && 'workspaces' in pkg && pkg.workspaces) {
          return dir;
        }
      } catch {
        /* keep walking up */
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return process.cwd();
}

/**
 * Load `.env` from the repository root if present, matching `server/src/config.ts`.
 * Existing environment variables take precedence.
 */
export function loadRootEnv(rootDir) {
  const envPath = path.join(rootDir, '.env');
  try {
    if (fs.existsSync(envPath) && typeof process.loadEnvFile === 'function') {
      process.loadEnvFile(envPath);
    }
  } catch {
    /* ignore malformed .env */
  }
}

/**
 * Resolve the target SQLite database path from `--db`, `DATABASE_URL`, or default.
 */
export function resolveDatabasePath({ rootDir, dbArg, cwd = process.cwd(), env = process.env } = {}) {
  const root = rootDir ?? findProjectRoot();

  if (dbArg !== undefined && dbArg !== '') {
    if (dbArg === ':memory:') {
      throw new Error('Cannot back up or restore an in-memory SQLite database (:memory:).');
    }
    return path.resolve(cwd, dbArg);
  }

  const databaseUrl = typeof env.DATABASE_URL === 'string' ? env.DATABASE_URL.trim() : '';
  if (databaseUrl === ':memory:') {
    throw new Error('Cannot back up or restore an in-memory SQLite database (:memory:).');
  }

  if (databaseUrl) {
    return path.isAbsolute(databaseUrl) ? databaseUrl : path.resolve(root, databaseUrl);
  }

  return path.join(root, 'data', 'cybershield.db');
}

/**
 * Format a timestamp as `YYYYMMDD-HHmmss` for backup filenames.
 */
export function formatTimestamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  const year = date.getFullYear();
  const month = pad(date.getMonth() + 1);
  const day = pad(date.getDate());
  const hours = pad(date.getHours());
  const minutes = pad(date.getMinutes());
  const seconds = pad(date.getSeconds());
  return `${year}${month}${day}-${hours}${minutes}${seconds}`;
}

/**
 * Verify a file exists, is a regular file, and starts with the SQLite 3 magic header.
 */
export function assertSqliteHeader(filePath) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (err) {
    if (err && typeof err === 'object' && err.code === 'ENOENT') {
      throw new Error(`Database file not found: ${filePath}`);
    }
    throw err;
  }

  if (!stat.isFile()) {
    throw new Error(`Expected a regular file, but found something else: ${filePath}`);
  }
  if (stat.size < 100) {
    throw new Error(`File is too small to be a valid SQLite database (${stat.size} bytes): ${filePath}`);
  }

  const header = Buffer.alloc(SQLITE_MAGIC_HEADER.length);
  const fd = fs.openSync(filePath, 'r');
  try {
    const bytesRead = fs.readSync(fd, header, 0, header.length, 0);
    if (bytesRead < header.length || !header.equals(SQLITE_MAGIC_HEADER)) {
      throw new Error(`File does not have a valid SQLite 3 header: ${filePath}`);
    }
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Open a SQLite file read-only, run `PRAGMA integrity_check`, and verify CyberShield tables exist.
 */
export function verifyDatabaseFile(filePath, { expectedTables = EXPECTED_TABLES } = {}) {
  assertSqliteHeader(filePath);

  const db = new DatabaseSync(filePath, { readOnly: true });
  try {
    const integrityRows = db.prepare('PRAGMA integrity_check').all();
    const ok =
      integrityRows.length === 1 &&
      integrityRows[0] &&
      integrityRows[0].integrity_check === 'ok';
    if (!ok) {
      const details = integrityRows
        .map((row) => String(row?.integrity_check ?? 'unknown error'))
        .slice(0, 5)
        .join('; ');
      throw new Error(`SQLite integrity check failed for ${filePath}: ${details}`);
    }

    const tableRows = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all();
    const tables = tableRows.map((row) => String(row.name));
    const tableSet = new Set(tables);
    const missing = expectedTables.filter((name) => !tableSet.has(name));

    if (missing.length > 0) {
      throw new Error(
        `Database is missing expected CyberShield tables (${missing.join(', ')}): ${filePath}`,
      );
    }

    return { tables };
  } finally {
    try {
      db.close();
    } catch {
      /* already closed */
    }
  }
}

/**
 * Build a temporary sibling file path inside the same directory for atomic operations.
 */
export function makeTempSiblingPath(targetPath, label = 'tmp') {
  const dir = path.dirname(targetPath);
  const base = path.basename(targetPath);
  const suffix = randomBytes(4).toString('hex');
  return path.join(dir, `.${base}.${label}-${process.pid}-${suffix}`);
}

/**
 * Create a WAL-safe SQLite backup via `VACUUM INTO`, verify it, and move it atomically into place.
 */
export function createVerifiedBackup({ dbPath, outPath, force = false } = {}) {
  if (!dbPath || !outPath) {
    throw new Error('Both dbPath and outPath are required.');
  }

  assertSqliteHeader(dbPath);

  if (fs.existsSync(outPath)) {
    const stat = fs.statSync(outPath);
    if (stat.isDirectory()) {
      throw new Error(`Backup output path is a directory: ${outPath}`);
    }
    if (!force) {
      throw new Error(
        `Backup file already exists: ${outPath}. Pass --force to overwrite or choose another path with --out.`,
      );
    }
  }

  if (path.resolve(dbPath) === path.resolve(outPath)) {
    throw new Error('Backup destination cannot be the same file as the source database.');
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const tempPath = makeTempSiblingPath(outPath, 'backup-tmp');

  try {
    const srcDb = new DatabaseSync(dbPath);
    try {
      srcDb.exec('PRAGMA busy_timeout = 5000;');
      srcDb.prepare('VACUUM INTO ?').run(tempPath);
    } finally {
      try {
        srcDb.close();
      } catch {
        /* already closed */
      }
    }

    const { tables } = verifyDatabaseFile(tempPath);
    fs.renameSync(tempPath, outPath);
    const bytes = fs.statSync(outPath).size;

    return {
      dbPath,
      outPath,
      bytes,
      tables,
    };
  } catch (err) {
    fs.rmSync(tempPath, { force: true });
    throw err;
  }
}

/**
 * Check whether SQLite WAL/SHM sidecar files indicate the database may be in active use.
 */
export function detectActiveSidecars(dbPath) {
  const active = [];
  const shmPath = `${dbPath}-shm`;
  const walPath = `${dbPath}-wal`;

  if (fs.existsSync(shmPath)) {
    active.push(shmPath);
  }
  if (fs.existsSync(walPath)) {
    try {
      if (fs.statSync(walPath).size > 0) {
        active.push(walPath);
      }
    } catch {
      active.push(walPath);
    }
  }

  return active;
}

/**
 * Remove SQLite sidecar files (`-wal`, `-shm`, `-journal`) when replacing a database file.
 */
export function removeSqliteSidecars(dbPath) {
  for (const suffix of ['-wal', '-shm', '-journal']) {
    fs.rmSync(`${dbPath}${suffix}`, { force: true });
  }
}

/**
 * Pick a unique path in `dir` matching `<prefix>-YYYYMMDD-HHmmss<ext>`.
 */
export function uniqueTimestampedPath(dir, prefix, ext = '.db', date = new Date()) {
  const stamp = formatTimestamp(date);
  let candidate = path.join(dir, `${prefix}-${stamp}${ext}`);
  let counter = 1;
  while (fs.existsSync(candidate)) {
    candidate = path.join(dir, `${prefix}-${stamp}-${counter}${ext}`);
    counter += 1;
  }
  return candidate;
}

/**
 * Format byte count into a short human-readable string.
 */
export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Parse CLI flags and positional arguments without external dependencies.
 */
export function parseCliArgs(argv, { valueFlags = [], booleanFlags = [] } = {}) {
  const valueSet = new Set(valueFlags);
  const boolSet = new Set(booleanFlags);
  const flags = {};
  const positional = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (!arg.startsWith('-') || arg === '-') {
      positional.push(arg);
      continue;
    }

    const eqIdx = arg.indexOf('=');
    const key = eqIdx !== -1 ? arg.slice(0, eqIdx) : arg;

    if (boolSet.has(key)) {
      if (eqIdx !== -1) {
        throw new Error(`Flag ${key} does not accept a value.`);
      }
      flags[key] = true;
      continue;
    }

    if (valueSet.has(key)) {
      if (eqIdx !== -1) {
        const val = arg.slice(eqIdx + 1);
        if (!val) throw new Error(`Flag ${key} requires a non-empty value.`);
        flags[key] = val;
      } else {
        const next = argv[i + 1];
        if (next === undefined || next.startsWith('-')) {
          throw new Error(`Flag ${key} requires a value.`);
        }
        flags[key] = next;
        i += 1;
      }
      continue;
    }

    throw new Error(`Unknown option: ${key}`);
  }

  return { flags, positional };
}

/**
 * Return true when the current module is being executed directly as the Node entrypoint.
 */
export function isMainModule(metaUrl) {
  if (!process.argv[1]) return false;
  return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(metaUrl));
}
