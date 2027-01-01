/**
 * CyberShield static analysis engine tests.
 * Covers rule detection, taint analysis, severity filtering and stable fingerprints.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFile, scanFiles } from '../src/engine/scanner';
import type { FileScanInput, Severity } from '../src/types';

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

test('CS5019 detects remote HTTPS ADD in Dockerfiles', () => {
  const result = scanFile({
    path: 'Dockerfile',
    content: [
      'FROM alpine',
      'ADD https://example.com/app.tar.gz /app/',
    ].join('\n'),
    changedLines: [2],
  });

  const finding = result.find((f) => f.rule.id === 'CS5019');

  assert.ok(finding, 'Expected CS5019 to detect remote HTTPS ADD');
  assert.equal(finding.lineStart, 2);
});

test('CS5019 detects remote HTTP ADD in Dockerfiles', () => {
  const result = scanFile({
    path: 'Dockerfile',
    content: 'ADD http://example.com/app.tar.gz /app/',
    changedLines: [1],
  });

  assert.ok(result.some((f) => f.rule.id === 'CS5019'));
});

test('CS5019 does not flag local ADD or COPY instructions', () => {
  const result = scanFile({
    path: 'Dockerfile',
    content: [
      'FROM alpine',
      'ADD ./app.tar.gz /app/',
      'COPY package.json /app/',
    ].join('\n'),
    changedLines: [2, 3],
  });

  assert.ok(!result.some((f) => f.rule.id === 'CS5019'));
});

test('CS5019 does not flag remote ADD in non-Dockerfiles', () => {
  const result = scanFile({
    path: 'notes.txt',
    content: 'ADD https://example.com/app.tar.gz /app/',
    changedLines: [1],
  });

  assert.ok(!result.some((f) => f.rule.id === 'CS5019'));
});

test('CS5019 detects remote ADD with Docker flags', () => {
  const result = scanFile({
    path: 'Dockerfile',
    content: 'ADD --chown=root:root https://example.com/app.tar.gz /app/',
    changedLines: [1],
  });

  assert.ok(
    result.some((f) => f.rule.id === 'CS5019'),
    'Expected CS5019 to detect remote ADD with flags',
  );
});

test('CS5019 supports Dockerfile naming variations', () => {
  const paths = ['Dockerfile.dev', 'build.dockerfile'];

  for (const path of paths) {
    const result = scanFile({
      path,
      content: 'ADD https://example.com/app.tar.gz /app/',
      changedLines: [1],
    });

    assert.ok(
      result.some((f) => f.rule.id === 'CS5019'),
      `Expected CS5019 to detect remote ADD in ${path}`,
    );
  }
});

function nosqlFindings(lines: string[], changedLines?: number[]) {
  const findings = scanFile({
    path: 'src/routes/users.ts',
    content: lines.join('\n'),
    changedLines: changedLines ?? lines.map((_, i) => i + 1),
  });
  return findings.filter((f) => f.rule.id === 'CS2012');
}

test('detects NoSQL injection through untrusted query objects (CS2012)', () => {
  const cases: Array<{ name: string; lines: string[]; line: number }> = [
    {
      name: '$where with a request value',
      lines: [
        'export async function search(req, res) {',
        "  const docs = await db.collection('users').find({ $where: req.query.q }).toArray();",
        '  res.json(docs);',
        '}',
      ],
      line: 2,
    },
    {
      name: 'request body as the whole filter',
      lines: [
        'export async function login(req, res) {',
        '  const user = await User.findOne(req.body);',
        '  res.json(user);',
        '}',
      ],
      line: 2,
    },
    {
      name: 'uncast request field in the filter',
      lines: [
        'export async function login(req, res) {',
        '  const user = await User.findOne({ email: req.body.email, password: req.body.password });',
        '}',
      ],
      line: 2,
    },
    {
      name: 'request data spread into the filter',
      lines: [
        'export async function list(req, res) {',
        '  const filter = { ...req.query, tenant: res.locals.tenant };',
        '  const orders = await Order.find(filter);',
        '}',
      ],
      line: 2,
    },
    {
      name: 'operator value from a request-derived variable',
      lines: [
        'export async function search(req, res) {',
        '  const term = req.query.term;',
        "  const items = await Item.find({ name: { $regex: term, $options: 'i' } });",
        '}',
      ],
      line: 3,
    },
    {
      name: 'JSON.parse of a query parameter as the filter',
      lines: [
        'export async function list(req, res) {',
        '  const rows = await Report.find(JSON.parse(req.query.filter));',
        '}',
      ],
      line: 2,
    },
    {
      name: 'request body as an update',
      lines: [
        'export async function update(req, res) {',
        '  await User.updateOne({ _id: String(req.params.id) }, req.body);',
        '}',
      ],
      line: 2,
    },
  ];

  for (const c of cases) {
    const findings = nosqlFindings(c.lines);
    assert.equal(findings.length, 1, `${c.name}: expected one CS2012 finding`);
    assert.equal(findings[0].lineStart, c.line, `${c.name}: wrong line anchor`);
    assert.equal(findings[0].taint, 'confirmed', `${c.name}: expected confirmed taint`);
  }

  const rule = nosqlFindings(['const u = await User.findOne(req.body);'])[0].rule;
  assert.equal(rule.category, 'injection');
  assert.equal(rule.severity, 'high');
  assert.equal(rule.cwe, 'CWE-943');
  assert.match(rule.owasp ?? '', /A03:2021/);
});

test('does not flag cast, sanitised or static NoSQL queries (CS2012)', () => {
  const safe: Array<{ name: string; lines: string[] }> = [
    {
      name: 'explicit string cast',
      lines: [
        'export async function find(req, res) {',
        '  const user = await User.findOne({ email: String(req.query.email) });',
        '}',
      ],
    },
    {
      name: 'static query',
      lines: [
        'export async function adults() {',
        "  return User.find({ age: { $gt: 18 }, status: 'active' });",
        '}',
      ],
    },
    {
      name: 'static query next to request data',
      lines: [
        'export async function page(req, res) {',
        '  const page = Number(req.query.page);',
        '  const users = await User.find({ active: true }).skip(page * 20);',
        '}',
      ],
    },
    {
      name: 'cast operator value',
      lines: [
        'export async function priced(req, res) {',
        '  const items = await Item.find({ price: { $gte: Number(req.query.min) } });',
        '}',
      ],
    },
    {
      name: 'mongo-sanitize',
      lines: [
        "import sanitize from 'mongo-sanitize';",
        'export async function login(req, res) {',
        '  const user = await User.findOne(sanitize(req.body));',
        '}',
      ],
    },
    {
      name: 'operator without any request data',
      lines: [
        'export async function recent(since) {',
        '  return Event.find({ createdAt: { $gt: since } });',
        '}',
      ],
    },
  ];

  for (const c of safe) {
    assert.equal(nosqlFindings(c.lines).length, 0, `${c.name}: unexpected CS2012 finding`);
  }
});

test('CS2012 is scoped to the pull request diff', () => {
  const lines = [
    'export async function login(req, res) {',
    '  const user = await User.findOne(req.body);',
    '  res.json(user);',
    '}',
    '',
    'export function health(req, res) {',
    "  res.json({ status: 'ok' });",
    '}',
  ];
  // A change outside the rule's context window does not report the untouched query.
  assert.equal(nosqlFindings(lines, [7]).length, 0);
  assert.equal(nosqlFindings(lines, [2]).length, 1);
});

test('tracks taint across multi-line assignments', () => {
  const findings = scanFile({
    path: 'src/multiline.ts',
    content: [
      'export async function search(req, db) {',
      '  const filter =',
      '    "SELECT * FROM users WHERE name = \'" +',
      '    req.query.name +',
      '    "\'";',
      '  const query =',
      '    filter;',
      '  return db.query(query);',
      '}',
    ].join('\n'),
    changedLines: [3],
  });

  const sqli = findings.find((f) => f.rule.id === 'CS2001');
  assert.ok(sqli, 'expected CS2001 finding');
  assert.equal(sqli.taint, 'confirmed');
});

test('tracks taint through multi-line RHS where source is on a later line', () => {
  const findings = scanFile({
    path: 'src/multiline-var.ts',
    content: [
      'export async function run(req, db) {',
      '  const userId =',
      '    req.query.id;',
      '  const stmt = "SELECT * FROM accounts WHERE id = " + userId;',
      '  return db.query(stmt);',
      '}',
    ].join('\n'),
    changedLines: [4],
  });

  const sqli = findings.find((f) => f.rule.id === 'CS2001');
  assert.ok(sqli, 'expected CS2001 finding');
  assert.equal(sqli.taint, 'confirmed');
});

test('propagates taint through helper function parameters', () => {
  const findings = scanFile({
    path: 'src/helper.ts',
    content: [
      'function runLookup(db, userId: string) {',
      '  return db.query("SELECT * FROM users WHERE id = \'" + userId + "\'");',
      '}',
      'export function handler(req, db) {',
      '  return runLookup(db, req.query.id);',
      '}',
    ].join('\n'),
    changedLines: [2],
  });

  const sqli = findings.find((f) => f.rule.id === 'CS2001');
  assert.ok(sqli, 'expected CS2001 finding');
  assert.equal(sqli.taint, 'confirmed');
});

test('propagates taint across arrow-function helpers and rejects safe literal calls', () => {
  const taintedArrow = scanFile({
    path: 'src/arrow.ts',
    content: [
      'const execQuery = async (db, target: string) => {',
      '  return db.query(`DELETE FROM items WHERE name = ${target}`);',
      '};',
      'export async function handle(req, db) {',
      '  const item = req.body.name;',
      '  return execQuery(db, item);',
      '}',
    ].join('\n'),
    changedLines: [2],
  });
  const arrowFinding = taintedArrow.find((f) => f.rule.id === 'CS2001');
  assert.ok(arrowFinding, 'expected CS2001 finding');
  assert.equal(arrowFinding.taint, 'confirmed');

  const safeCall = scanFile({
    path: 'src/safe-call.ts',
    content: [
      'function runLookup(db, tableName: string) {',
      '  return db.query("SELECT * FROM " + tableName);',
      '}',
      'export function handler(db) {',
      "  return runLookup(db, 'public_stats');",
      '}',
    ].join('\n'),
    changedLines: [2],
  });
  const safeFinding = safeCall.find((f) => f.rule.id === 'CS2001');
  assert.ok(safeFinding, 'expected CS2001 finding');
  assert.notEqual(safeFinding.taint, 'confirmed');
});

test('tracks leading-operator multi-line concatenation', () => {
  const findings = scanFile({
    path: 'src/leading-plus.ts',
    content: [
      'export async function list(req, db) {',
      '  const sql = "SELECT * FROM logs WHERE level = \'"',
      '    + req.query.level',
      '    + "\'";',
      '  return db.query(sql);',
      '}',
    ].join('\n'),
    changedLines: [2],
  });

  const sqli = findings.find((f) => f.rule.id === 'CS2001');
  assert.ok(sqli, 'expected CS2001 finding');
  assert.equal(sqli.taint, 'confirmed');
});

test('scanFile falls back to info when minSeverity is invalid instead of dropping findings', () => {
  const findings = scanFile(SQLI_FILE, { minSeverity: 'bogus' as Severity });
  const sqli = findings.find((f) => f.rule.id === 'CS2001');
  assert.ok(sqli, 'expected CS2001 finding when minSeverity falls back to info');
});

function protoPollutionFindings(lines: string[], changedLines?: number[]) {
  return scanFile({
    path: 'src/settings.ts',
    content: lines.join('\n'),
    changedLines: changedLines ?? lines.map((_, i) => i + 1),
  }).filter((f) => f.rule.id === 'CS2014');
}

test('CS2014 is registered with prototype pollution metadata', () => {
  const findings = protoPollutionFindings(['_.merge(config, req.body);']);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].rule.category, 'injection');
  assert.equal(findings[0].rule.severity, 'high');
  assert.equal(findings[0].rule.cwe, 'CWE-1321');
  assert.match(findings[0].rule.owasp ?? '', /A08:2021/);
});

test('detects prototype pollution via untrusted merges and dynamic keys (CS2014)', () => {
  const vulnerable: Array<{ name: string; lines: string[] }> = [
    {
      name: 'Object.assign into existing object',
      lines: ['export function update(req, config) {', '  Object.assign(config, req.body);', '}'],
    },
    {
      name: 'lodash _.merge with request body',
      lines: ['export function update(req, config) {', '  _.merge(config, req.body);', '}'],
    },
    {
      name: '_.defaultsDeep with request query',
      lines: ['export function update(req, defaults) {', '  _.defaultsDeep(defaults, req.query);', '}'],
    },
    {
      name: 'deepmerge helper with request body',
      lines: ['export function update(req, settings) {', '  return deepmerge(settings, req.body.prefs);', '}'],
    },
    {
      name: 'direct computed-key assignment from req.query',
      lines: ['export function set(req, target) {', '  target[req.query.key] = req.body.value;', '}'],
    },
    {
      name: 'computed-key assignment via key variable from req.body',
      lines: [
        'export function set(req, target) {',
        '  const key = req.body.key;',
        '  target[key] = req.body.value;',
        '}',
      ],
    },
    {
      name: 'merge fed via local variable bound to req.body',
      lines: [
        'export function update(req, config) {',
        '  const payload = req.body;',
        '  _.merge(config, payload);',
        '}',
      ],
    },
    {
      name: 'comment mentioning prototype does not suppress detection',
      lines: [
        '// TODO: guard against prototype pollution',
        'export function update(req, config) {',
        '  Object.assign(config, req.body);',
        '}',
      ],
    },
  ];

  for (const c of vulnerable) {
    assert.ok(protoPollutionFindings(c.lines).length >= 1, `${c.name}: expected CS2014 finding`);
  }
});

test('CS2014 deduplicates overlapping changed lines and stays scoped to the diff', () => {
  const lines = [
    'export function update(req, config) {',
    '  _.merge(config, req.body);',
    '  return config;',
    '}',
    '',
    'export function health(req, res) {',
    "  res.json({ ok: true });",
    '}',
  ];
  assert.equal(protoPollutionFindings(lines, [1, 2, 3]).length, 1);
  assert.equal(protoPollutionFindings(lines, [7]).length, 0);
});

test('does not flag safe merges, Object.create(null), or guarded keys (CS2014)', () => {
  const safe: Array<{ name: string; lines: string[] }> = [
    {
      name: 'static literal merge without request data',
      lines: ['const merged = Object.assign({ a: 1 }, { b: 2 });'],
    },
    {
      name: 'merge into Object.create(null)',
      lines: ['const safe = Object.assign(Object.create(null), req.body);'],
    },
    {
      name: 'shallow copy into fresh object literal',
      lines: ['const copy = Object.assign({}, req.body);'],
    },
    {
      name: 'guarded against __proto__ / constructor / prototype',
      lines: [
        'const key = req.query.key;',
        "if (key === '__proto__' || key === 'constructor' || key === 'prototype') return;",
        'target[key] = req.body.value;',
      ],
    },
    {
      name: 'guarded by allow-list',
      lines: [
        'const ALLOWED_KEYS = new Set(["theme"]);',
        'const key = req.query.key;',
        'if (!ALLOWED_KEYS.has(key)) return;',
        'target[key] = req.body.value;',
      ],
    },
    {
      name: 'non-tainted array index storing request value',
      lines: ['export function push(req, items, idx) {', '  items[idx] = req.body.value;', '}'],
    },
  ];

  for (const c of safe) {
    assert.equal(protoPollutionFindings(c.lines).length, 0, `${c.name}: unexpected CS2014 finding`);
  }
});
