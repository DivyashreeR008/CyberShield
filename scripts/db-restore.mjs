/**
 * CyberShield SQLite restore command.
 *
 * Validates an incoming SQLite backup (header, expected tables, `PRAGMA integrity_check`),
 * confirms no active WAL/SHM sidecars indicate a running server, backs up the current
 * database first, and atomically replaces the target database file.
 *
 * Stop the CyberShield server before restoring.
 *
 * Usage:
 *   npm run db:restore -- <file>
 *   node scripts/db-restore.mjs <file>
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  createVerifiedBackup,
  detectActiveSidecars,
  findProjectRoot,
  formatBytes,
  isMainModule,
  loadRootEnv,
  makeTempSiblingPath,
  parseCliArgs,
  removeSqliteSidecars,
  resolveDatabasePath,
  uniqueTimestampedPath,
  verifyDatabaseFile,
} from './db-utils.mjs';

const HELP_TEXT = `CyberShield SQLite Restore

Important: Stop the CyberShield server before running restore.

Usage:
  npm run db:restore -- <file> [options]
  node scripts/db-restore.mjs <file> [options]

Arguments:
  <file>                 Path to the SQLite backup file to restore

Options:
  --db <path>            Target SQLite database path (default: DATABASE_URL or data/cybershield.db)
  --backup-dir <path>    Directory for the pre-restore safety backup (default: <db-dir>/backups)
  -f, --force            Proceed even if -wal/-shm sidecar files exist (e.g. after a crash)
  -h, --help             Show this help message
`;

/**
 * Create a clean standalone SQLite staging copy in the target directory using `VACUUM INTO`.
 */
function stageIncomingBackup(sourceBackupPath, targetDbPath) {
  const targetDir = path.dirname(targetDbPath);
  fs.mkdirSync(targetDir, { recursive: true });
  const stagePath = makeTempSiblingPath(targetDbPath, 'restore-stage');

  try {
    const srcDb = new DatabaseSync(sourceBackupPath, { readOnly: true });
    try {
      srcDb.exec('PRAGMA busy_timeout = 5000;');
      srcDb.prepare('VACUUM INTO ?').run(stagePath);
    } finally {
      try {
        srcDb.close();
      } catch {
        /* already closed */
      }
    }

    verifyDatabaseFile(stagePath);
    return stagePath;
  } catch (err) {
    fs.rmSync(stagePath, { force: true });
    throw err;
  }
}

/**
 * Preserve the existing target database before overwriting it.
 * Falls back to a raw file copy if the current database itself is damaged.
 */
function backupExistingDatabase(targetDbPath, backupDir, now) {
  if (!fs.existsSync(targetDbPath)) {
    return { preRestorePath: null, rawFallback: false };
  }

  fs.mkdirSync(backupDir, { recursive: true });
  const preRestorePath = uniqueTimestampedPath(backupDir, 'cybershield-pre-restore', '.db', now);

  try {
    createVerifiedBackup({ dbPath: targetDbPath, outPath: preRestorePath, force: false });
    return { preRestorePath, rawFallback: false };
  } catch {
    const rawPath = uniqueTimestampedPath(backupDir, 'cybershield-pre-restore', '.raw.db', now);
    fs.copyFileSync(targetDbPath, rawPath);
    for (const suffix of ['-wal', '-shm', '-journal']) {
      const sidecar = `${targetDbPath}${suffix}`;
      if (fs.existsSync(sidecar)) {
        fs.copyFileSync(sidecar, `${rawPath}${suffix}`);
      }
    }
    return { preRestorePath: rawPath, rawFallback: true };
  }
}

/**
 * Validate and atomically restore `backupFile` into the target CyberShield database.
 */
export function runRestore(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const rootDir = options.rootDir ?? findProjectRoot();
  if (!options.skipEnvFile) {
    loadRootEnv(rootDir);
  }

  if (!options.backupFile) {
    throw new Error('Missing backup file path. Usage: npm run db:restore -- <file>');
  }

  const sourceBackupPath = path.resolve(cwd, options.backupFile);
  const targetDbPath = resolveDatabasePath({
    rootDir,
    dbArg: options.dbPath,
    cwd,
    env: options.env ?? process.env,
  });

  if (path.resolve(sourceBackupPath) === path.resolve(targetDbPath)) {
    throw new Error('Backup file and target database point to the same path.');
  }

  // 1. Validate the incoming backup before touching anything.
  const validated = verifyDatabaseFile(sourceBackupPath);

  // 2. Confirm no active WAL/SHM sidecars indicate a running server.
  const activeSidecars = detectActiveSidecars(targetDbPath);
  if (activeSidecars.length > 0 && !options.force) {
    throw new Error(
      `Target database appears to be in use (found ${activeSidecars.map((p) => path.basename(p)).join(', ')}). ` +
        'Stop the CyberShield server cleanly before restoring, or pass --force if recovering from a crash.',
    );
  }

  const backupDir = options.backupDir
    ? path.resolve(cwd, options.backupDir)
    : path.join(path.dirname(targetDbPath), 'backups');

  // 3. Stage the validated backup onto the target filesystem first.
  const stagePath = stageIncomingBackup(sourceBackupPath, targetDbPath);

  try {
    // 4. Back up the current database before replacing it.
    const { preRestorePath, rawFallback } = backupExistingDatabase(
      targetDbPath,
      backupDir,
      options.now,
    );

    // 5. Remove stale WAL/SHM sidecars and atomically swap the staged file into place.
    try {
      removeSqliteSidecars(targetDbPath);
      fs.renameSync(stagePath, targetDbPath);
    } catch (err) {
      const code = err && typeof err === 'object' ? err.code : undefined;
      if (code === 'EBUSY' || code === 'EPERM' || code === 'EACCES') {
        throw new Error(
          `Cannot replace ${targetDbPath} because it is locked or inaccessible (${code}). ` +
            'Make sure the CyberShield server is stopped and try again.',
          { cause: err },
        );
      }
      throw err;
    }

    // 6. Final integrity check on the restored database.
    const finalCheck = verifyDatabaseFile(targetDbPath);
    const bytes = fs.statSync(targetDbPath).size;

    return {
      sourceBackupPath,
      targetDbPath,
      preRestorePath,
      rawFallback,
      bytes,
      tables: finalCheck.tables.length > 0 ? finalCheck.tables : validated.tables,
    };
  } finally {
    fs.rmSync(stagePath, { force: true });
  }
}

function main() {
  const { flags, positional } = parseCliArgs(process.argv.slice(2), {
    valueFlags: ['--db', '--backup-dir', '--file', '-i'],
    booleanFlags: ['--force', '-f', '--help', '-h'],
  });

  if (flags['--help'] || flags['-h']) {
    process.stdout.write(HELP_TEXT);
    return;
  }

  const backupFile = flags['--file'] ?? flags['-i'] ?? positional[0];
  if (!backupFile) {
    process.stderr.write(`${HELP_TEXT}\n`);
    throw new Error('Missing backup file path.');
  }
  if (positional.length > 1 || (flags['--file'] && positional.length > 0)) {
    throw new Error('Expected exactly one backup file path.');
  }

  const result = runRestore({
    backupFile,
    dbPath: flags['--db'],
    backupDir: flags['--backup-dir'],
    force: Boolean(flags['--force'] || flags['-f']),
  });

  console.log('CyberShield database restore completed.');
  console.log(`  Source backup:     ${result.sourceBackupPath}`);
  console.log(`  Target database:   ${result.targetDbPath}`);
  console.log(`  Size:              ${formatBytes(result.bytes)} (${result.bytes} bytes)`);
  console.log(`  Verified tables:   ${result.tables.join(', ')}`);
  if (result.preRestorePath) {
    console.log(
      `  Pre-restore copy:  ${result.preRestorePath}${result.rawFallback ? ' (raw fallback — existing file failed SQLite checks)' : ''}`,
    );
  } else {
    console.log('  Pre-restore copy:  skipped (no existing database at target path)');
  }
  console.log('');
  console.log('Next steps:');
  console.log('  1. Start CyberShield (`npm run dev` for development or `npm start` for production).');
  console.log('  2. Verify `/api/health` and the Security Center UI load your restored data.');
  if (result.preRestorePath) {
    console.log('  3. Once verified, you may delete the pre-restore backup if no longer needed.');
  }
}

if (isMainModule(import.meta.url)) {
  try {
    main();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`Error: ${message}`);
    process.exitCode = 1;
  }
}
