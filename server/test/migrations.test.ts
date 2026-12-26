import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, rmSync, existsSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { migrate } from '../src/migrations';

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'cybershield-migration-'));
  const file = join(dir, "demo's.db");
  const db = new DatabaseSync(file);
  t.after(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return { db, file, backups: join(dir, 'backups') };
}

const version = (db: DatabaseSync) => db.prepare('PRAGMA user_version').get()?.user_version;

test('fresh installation creates tables and indexes once without a backup', t => {
  const { db, file, backups } = fixture(t);
  migrate(db, file);
  migrate(db, file);
  assert.equal(version(db), 1);
  const names = db.prepare('SELECT name FROM sqlite_schema').all().map(row => row.name);
  for (const name of ['repositories', 'pull_requests', 'scans', 'findings', 'activity',
    'webhook_deliveries', 'settings', 'ai_analyses', 'idx_findings_severity', 'idx_scans_pr',
    'idx_ai_analyses_last_used', 'idx_webhook_deliveries_received']) {
    assert.ok(names.includes(name), name);
  }
  assert.equal(existsSync(backups), false);
});

test('legacy upgrade preserves rows and backs up committed WAL data before changes', t => {
  const { db, file, backups } = fixture(t);
  db.exec(`PRAGMA journal_mode=WAL; CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
    INSERT INTO settings VALUES ('mode','offline')`);
  migrate(db, file);
  migrate(db, file);
  assert.equal(version(db), 1);
  const files = readdirSync(backups);
  assert.equal(files.length, 1);
  const copy = new DatabaseSync(join(backups, files[0]));
  try {
    assert.equal(version(copy), 0);
    assert.equal(copy.prepare("SELECT 1 FROM sqlite_schema WHERE name='scans'").get(), undefined);
    for (const database of [db, copy]) {
      assert.equal(database.prepare('SELECT value FROM settings').get()?.value, 'offline');
    }
  } finally {
    copy.close();
  }
});

test('a failing second step rolls back the entire batch and its version', t => {
  const { db, file } = fixture(t);
  assert.throws(() => migrate(db, file, [
    { version: 1, name: 'first', up: d => d.exec('CREATE TABLE example(id INTEGER)') },
    { version: 2, name: 'duplicate', up: d => d.exec('CREATE TABLE example(id INTEGER)') },
  ]), /Migration 2 \(duplicate\) failed/);
  assert.equal(version(db), 0);
  assert.equal(db.prepare('SELECT 1 FROM sqlite_schema').get(), undefined);
  migrate(db, file);
  assert.equal(version(db), 1);
});

test('unavailable backup storage stops an upgrade before schema changes', t => {
  const { db, file, backups } = fixture(t);
  db.exec('CREATE TABLE legacy(id INTEGER)');
  writeFileSync(backups, 'not a directory');
  assert.throws(() => migrate(db, file), /EEXIST/);
  assert.equal(version(db), 0);
  assert.equal(db.prepare("SELECT 1 FROM sqlite_schema WHERE name='scans'").get(), undefined);
});

test('a newer database cannot be downgraded', t => {
  const { db, file } = fixture(t);
  db.exec('PRAGMA user_version=42');
  assert.throws(() => migrate(db, file), /Unsupported database version 42/);
  assert.equal(version(db), 42);
});

test('negative user_version cannot skip migrations by indexing from the end', t => {
  const { db, file, backups } = fixture(t);
  db.exec('CREATE TABLE legacy(id INTEGER); PRAGMA user_version = -1');
  assert.throws(() => migrate(db, file, [
    { version: 1, name: 'first', up: d => d.exec('CREATE TABLE first(id INTEGER)') },
    { version: 2, name: 'second', up: d => d.exec('CREATE TABLE second(id INTEGER)') },
  ]), /Unsupported database version -1/);
  assert.equal(version(db), -1);
  assert.equal(existsSync(backups), false);
  assert.equal(db.prepare("SELECT 1 FROM sqlite_schema WHERE name='second'").get(), undefined);
});

test('SQLite automatic rollback preserves the failing step in the error', t => {
  const { db, file } = fixture(t);
  assert.throws(() => migrate(db, file, [
    { version: 1, name: 'keys', up: d => d.exec('CREATE TABLE keys(id INTEGER PRIMARY KEY)') },
    { version: 2, name: 'seed', up: d => d.exec('INSERT OR ROLLBACK INTO keys VALUES (1), (1)') },
  ]), /Migration 2 \(seed\) failed/);
  assert.equal(version(db), 0);
  assert.equal(db.prepare('SELECT 1 FROM sqlite_schema').get(), undefined);
  migrate(db, file);
  assert.equal(version(db), 1);
});
