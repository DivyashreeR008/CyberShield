/**
 * CyberShield SQLite backup command.
 *
 * Creates a WAL-safe, verified SQLite snapshot via `VACUUM INTO` and writes it to
 * `data/backups/cybershield-YYYYMMDD-HHmmss.db` (or a custom `--out` path).
 *
 * Usage:
 *   npm run db:backup
 *   npm run db:backup -- --out data/backups/manual.db --force
 */
import * as path from 'node:path';
import {
  createVerifiedBackup,
  findProjectRoot,
  formatBytes,
  formatTimestamp,
  isMainModule,
  loadRootEnv,
  parseCliArgs,
  resolveDatabasePath,
} from './db-utils.mjs';

const HELP_TEXT = `CyberShield SQLite Backup

Usage:
  npm run db:backup [-- options]
  node scripts/db-backup.mjs [options]

Options:
  --db <path>       Source SQLite database path (default: DATABASE_URL or data/cybershield.db)
  -o, --out <path>  Output backup file path (default: data/backups/cybershield-YYYYMMDD-HHmmss.db)
  -f, --force       Overwrite the output file if it already exists
  -h, --help        Show this help message
`;

/**
 * Execute a verified SQLite backup and return its metadata.
 */
export function runBackup(options = {}) {
  const cwd = options.cwd ?? process.cwd();
  const rootDir = options.rootDir ?? findProjectRoot();
  if (!options.skipEnvFile) {
    loadRootEnv(rootDir);
  }

  const dbPath = resolveDatabasePath({
    rootDir,
    dbArg: options.dbPath,
    cwd,
    env: options.env ?? process.env,
  });

  const defaultOutPath = path.join(
    path.dirname(dbPath),
    'backups',
    `cybershield-${formatTimestamp(options.now)}.db`,
  );
  const outPath = options.outPath ? path.resolve(cwd, options.outPath) : defaultOutPath;

  return createVerifiedBackup({
    dbPath,
    outPath,
    force: Boolean(options.force),
  });
}

function main() {
  const { flags, positional } = parseCliArgs(process.argv.slice(2), {
    valueFlags: ['--db', '--out', '-o'],
    booleanFlags: ['--force', '-f', '--help', '-h'],
  });

  if (flags['--help'] || flags['-h']) {
    process.stdout.write(HELP_TEXT);
    return;
  }

  if (positional.length > 0) {
    throw new Error(`Unexpected argument: ${positional[0]}. Use --out <path> to set the backup file.`);
  }

  const result = runBackup({
    dbPath: flags['--db'],
    outPath: flags['--out'] ?? flags['-o'],
    force: Boolean(flags['--force'] || flags['-f']),
  });

  console.log('CyberShield database backup completed.');
  console.log(`  Source: ${result.dbPath}`);
  console.log(`  Backup: ${result.outPath}`);
  console.log(`  Size:   ${formatBytes(result.bytes)} (${result.bytes} bytes)`);
  console.log(`  Tables: ${result.tables.join(', ')}`);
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
