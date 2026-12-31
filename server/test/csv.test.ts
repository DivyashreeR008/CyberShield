/** Unit tests for RFC 4180 escaping and spreadsheet formula-injection guards. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FINDINGS_CSV_COLUMNS,
  csvCell,
  csvFilename,
  findingsToCsv,
} from '../src/utils/csv.js';
import type { Finding } from '../src/types.js';

const HEADER = FINDINGS_CSV_COLUMNS.join(',');

function finding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'f-1',
    scanId: 's-1',
    pullRequestId: 'pr-1',
    repoId: 'r-1',
    repoFullName: 'acme/payments-api',
    prNumber: 42,
    ruleId: 'CS1001',
    ruleName: 'Hardcoded secret',
    category: 'secrets',
    severity: 'high',
    score: 88,
    confidence: 'high',
    taint: 'none',
    title: 'Hardcoded secret',
    message: 'A secret is committed',
    impact: 'Credential leak',
    remediation: 'Rotate the secret',
    file: 'src/config.ts',
    lineStart: 10,
    lineEnd: 12,
    snippet: [],
    status: 'open',
    fingerprint: 'fp-1',
    firstSeenAt: '2026-01-01T00:00:00.000Z',
    lastSeenAt: '2026-01-02T00:00:00.000Z',
    occurrences: 2,
    ai: null,
    ...overrides,
  };
}

test('csvCell leaves plain values untouched', () => {
  assert.equal(csvCell('hello'), 'hello');
  assert.equal(csvCell(42), '42');
  assert.equal(csvCell(null), '');
  assert.equal(csvCell(undefined), '');
});

test('csvCell quotes commas, quotes, CR and LF per RFC 4180', () => {
  assert.equal(csvCell('a,b'), '"a,b"');
  assert.equal(csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(csvCell('line1\nline2'), '"line1\nline2"');
  assert.equal(csvCell('line1\r\nline2'), '"line1\r\nline2"');
});

test('csvCell neutralises formula prefixes', () => {
  assert.equal(csvCell('=1+1'), "'=1+1");
  assert.equal(csvCell('+cmd.exe'), "'+cmd.exe");
  assert.equal(csvCell('-2+3'), "'-2+3");
  assert.equal(csvCell('@SUM(A1)'), "'@SUM(A1)");
});

test('formula neutralisation happens before quoting', () => {
  const cell = csvCell('=HYPERLINK("http://evil.example","click")');
  assert.equal(cell, `"'=HYPERLINK(""http://evil.example"",""click"")"`);
});

test('findingsToCsv always emits the exact header row', () => {
  assert.equal(findingsToCsv([]), `${HEADER}\r\n`);

  const lines = findingsToCsv([finding()]).trimEnd().split('\r\n');
  assert.equal(lines[0], HEADER);
  assert.equal(lines.length, 2);
  assert.equal(FINDINGS_CSV_COLUMNS.length, 16);
});

test('findingsToCsv maps every required column', () => {
  const csv = findingsToCsv([
    finding({
      id: 'f-9',
      severity: 'critical',
      score: 97,
      status: 'acknowledged',
      ruleId: 'CS2001',
      ruleName: 'SQL injection',
      category: 'injection',
      repoFullName: 'acme/data-platform',
      prNumber: 56,
      file: 'src/db.ts',
      lineStart: 7,
      lineEnd: 9,
      occurrences: 3,
      firstSeenAt: '2026-02-01T00:00:00.000Z',
      lastSeenAt: '2026-02-02T00:00:00.000Z',
      message: 'User input reaches a query',
    }),
  ]);

  const row = csv.trimEnd().split('\r\n')[1];
  assert.equal(
    row,
    'f-9,critical,97,acknowledged,CS2001,SQL injection,injection,acme/data-platform,56,src/db.ts,7,9,3,2026-02-01T00:00:00.000Z,2026-02-02T00:00:00.000Z,User input reaches a query',
  );
});

test('csvFilename uses a UTC date', () => {
  assert.equal(
    csvFilename(new Date('2026-12-12T23:59:59.000Z')),
    'cybershield-findings-2026-12-12.csv',
  );
});

test('csvCell guards leading whitespace controls before quoting', () => {
  assert.equal(csvCell('\t=1+1'), "'\t=1+1");
  for (const prefix of ['\r', '\n']) {
    assert.equal(csvCell(prefix + '=1+1'), `"'${prefix}=1+1"`);
  }
});
