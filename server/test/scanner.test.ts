/**
 * CyberShield static analysis engine tests.
 * Covers rule detection, taint analysis, severity filtering and stable fingerprints.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFile, scanFiles } from '../src/engine/scanner';
import type { FileScanInput } from '../src/types';

const SQLI_FILE: FileScanInput = {
  path: 'src/users.ts',
  content: [
    "import { db } from './db';",
    '',
    'export async function handler(req: Request, res: Response) {',
    '  const userId = req.query.id;',
    '  const sql = "SELECT * FROM users WHERE id = \'" + userId + "\'";',
    '  const rows = await db.query(sql);',
    '  res.json(rows);',
    '}',
  ].join('\n'),
  changedLines: [5],
};

const AWS_FILE: FileScanInput = {
  path: 'src/aws.ts',
  content: ['const awsKey = "AKIAABCDEFGHIJKLMNOP";', 'export default awsKey;'].join('\n'),
  changedLines: [1],
};

const PASSWORD_FILE: FileScanInput = {
  path: 'src/db.ts',
  content: ['const password = "Sup3rS3cret!";', 'export default password;'].join('\n'),
  changedLines: [1],
};

const COMMAND_FILE: FileScanInput = {
  path: 'src/ping.ts',
  content: [
    "import { exec } from 'node:child_process';",
    'export function ping(host: string) {',
    "  exec('ping -c 4 ' + host);",
    '}',
  ].join('\n'),
  changedLines: [3],
};

const COOKIE_FILE: FileScanInput = {
  path: 'src/session.ts',
  content: ["export function issue(res, token) {", "  res.cookie('sid', token);", '}'].join('\n'),
  changedLines: [2],
};

test('detects SQL injection and confirms the attacker-controlled data flow', () => {
  const findings = scanFile(SQLI_FILE);
  const sqli = findings.find((f) => f.rule.id === 'CS2001');

  assert.ok(sqli, 'expected CS2001 SQL injection finding');
  assert.equal(sqli.file, 'src/users.ts');
  assert.equal(sqli.lineStart, 5);
  assert.equal(sqli.taint, 'confirmed');
  assert.equal(sqli.score, 100);
  assert.match(sqli.message, /attacker-controlled data flow/i);
});

test('detects hardcoded AWS credentials and passwords', () => {
  const aws = scanFile(AWS_FILE);
  assert.ok(aws.some((f) => f.rule.id === 'CS1001'), 'expected AWS key detection');

  const password = scanFile(PASSWORD_FILE);
  const finding = password.find((f) => f.rule.id === 'CS1006');
  assert.ok(finding, 'expected hardcoded password detection');
  assert.equal(finding.rule.severity, 'high');
});

test('detects OS command injection built from a runtime value', () => {
  const findings = scanFile(COMMAND_FILE);
  const command = findings.find((f) => f.rule.id === 'CS2002');

  assert.ok(command, 'expected command injection detection');
  assert.equal(command.lineStart, 3);
  assert.notEqual(command.taint, 'none');
});

test('does not flag parameterised SQL queries', () => {
  const findings = scanFile({
    path: 'src/safe.ts',
    content: [
      "const stmt = db.prepare('SELECT * FROM users WHERE id = ?');",
      'const user = await stmt.get(userId);',
    ].join('\n'),
    changedLines: [1, 2],
  });

  assert.equal(findings.length, 0);
});

test('honours the minimum severity threshold', () => {
  assert.equal(scanFile(COOKIE_FILE, { minSeverity: 'high' }).length, 0);

  const medium = scanFile(COOKIE_FILE, { minSeverity: 'medium' });
  assert.ok(medium.some((f) => f.rule.id === 'CS3001'));
});

test('fingerprints are deterministic for the same code', () => {
  const first = scanFile(SQLI_FILE);
  const second = scanFile(SQLI_FILE);

  assert.deepEqual(
    first.map((f) => f.fingerprint),
    second.map((f) => f.fingerprint),
  );
  assert.equal(new Set(first.map((f) => f.fingerprint)).size, first.length);
});

test('scanFiles aggregates files and sorts findings by risk score', () => {
  const result = scanFiles([COOKIE_FILE, SQLI_FILE]);

  assert.equal(result.filesScanned, 2);
  assert.ok(result.linesScanned > 0);
  assert.ok(result.findings.length >= 2);
  assert.equal(result.findings[0].rule.severity, 'critical');
  assert.ok(result.findings[0].score >= result.findings.at(-1)!.score);
});
