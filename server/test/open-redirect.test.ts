import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanFile } from '../src/engine/scanner';
import { ALL_RULES } from '../src/rules';

function openRedirectFindings(path: string, lines: string[], changedLines?: number[]) {
  return scanFile({
    path,
    content: lines.join('\n'),
    changedLines: changedLines ?? lines.map((_, i) => i + 1),
  }).filter((f) => f.rule.id === 'CS2013');
}

test('CS2013 is registered with complete metadata', () => {
  const rule = ALL_RULES.find((r) => r.id === 'CS2013');
  assert.ok(rule, 'Expected CS2013 in ALL_RULES');
  assert.equal(rule.category, 'injection');
  assert.equal(rule.severity, 'medium');
  assert.equal(rule.confidence, 'medium');
  assert.equal(rule.cwe, 'CWE-601');
  assert.match(rule.owasp ?? '', /A01:2021/);
  assert.ok(rule.remediation.length > 0);
  assert.ok(rule.references.length > 0);
  assert.ok(rule.fixExample && rule.fixExample.length > 0);
  assert.ok(rule.exploitTemplate && rule.exploitTemplate.length > 0);
});

test('detects request-derived open redirects across frameworks and browser sinks (CS2013)', () => {
  const cases: Array<{ name: string; path: string; lines: string[]; expectedLine: number }> = [
    {
      name: 'Express direct req.query.next',
      path: 'src/routes/auth.ts',
      lines: [
        'export function finish(req, res) {',
        '  return res.redirect(req.query.next);',
        '}',
      ],
      expectedLine: 2,
    },
    {
      name: 'Express status code and variable from req.body',
      path: 'src/routes/auth.ts',
      lines: [
        'export function finish(req, res) {',
        '  const returnTo = req.body.returnTo;',
        '  res.redirect(302, returnTo);',
        '}',
      ],
      expectedLine: 3,
    },
    {
      name: 'Express fallback literal still uses request input',
      path: 'src/routes/auth.ts',
      lines: [
        'export function finish(req, res) {',
        "  res.redirect(req.query.next || '/home');",
        '}',
      ],
      expectedLine: 2,
    },
    {
      name: 'Next.js NextResponse.redirect',
      path: 'app/callback/route.ts',
      lines: [
        'export function GET(request) {',
        "  const next = request.nextUrl.searchParams.get('next');",
        '  return NextResponse.redirect(next);',
        '}',
      ],
      expectedLine: 3,
    },
    {
      name: 'Flask redirect from request.args',
      path: 'app/views.py',
      lines: [
        'def callback():',
        "    return redirect(request.args.get('next'))",
      ],
      expectedLine: 2,
    },
    {
      name: 'Django redirect from variable assigned from request.GET',
      path: 'app/views.py',
      lines: [
        'def callback(request):',
        "    next_url = request.GET.get('next')",
        '    return redirect(next_url)',
      ],
      expectedLine: 3,
    },
    {
      name: 'Browser location.href from URLSearchParams',
      path: 'src/login.ts',
      lines: [
        "const params = new URLSearchParams(window.location.search);",
        "location.href = params.get('returnTo');",
      ],
      expectedLine: 2,
    },
    {
      name: 'Browser window.location assignment from variable',
      path: 'src/login.ts',
      lines: [
        "const target = params.get('next');",
        'window.location = target;',
      ],
      expectedLine: 2,
    },
    {
      name: 'Unrelated allow-list check does not suppress redirect of request input',
      path: 'src/routes/auth.ts',
      lines: [
        'if (!allowed.has(role)) return res.status(403).end();',
        'return res.redirect(req.query.next);',
      ],
      expectedLine: 2,
    },
    {
      name: 'Unrelated relative-path check does not suppress redirect of another variable',
      path: 'src/routes/auth.ts',
      lines: [
        'const next = String(req.query.next);',
        "if (!other.startsWith('/') || other.startsWith('//')) return res.status(400).end();",
        'return res.redirect(next);',
      ],
      expectedLine: 3,
    },
    {
      name: 'Protocol-relative URL bypass without double-slash check is still flagged',
      path: 'src/routes/auth.ts',
      lines: [
        'const next = String(req.query.next);',
        "if (next.startsWith('/')) return res.redirect(next);",
      ],
      expectedLine: 2,
    },
  ];

  for (const c of cases) {
    const found = openRedirectFindings(c.path, c.lines);
    assert.equal(found.length, 1, `${c.name}: expected 1 finding, got ${found.length}`);
    assert.equal(found[0].lineStart, c.expectedLine, `${c.name}: wrong line anchor`);
  }
});

test('does not flag static or genuinely validated redirects (CS2013)', () => {
  const safe: Array<{ name: string; path: string; lines: string[] }> = [
    {
      name: 'Express static redirect',
      path: 'src/routes/auth.ts',
      lines: ["res.redirect('/dashboard');"],
    },
    {
      name: 'Express static redirect with status code',
      path: 'src/routes/auth.ts',
      lines: ["res.redirect(302, '/dashboard');"],
    },
    {
      name: 'Express allow-list check with Set.has',
      path: 'src/routes/auth.ts',
      lines: [
        'const next = String(req.query.next);',
        "if (!allowed.has(next)) return res.redirect('/');",
        'return res.redirect(next);',
      ],
    },
    {
      name: 'Relative path check rejecting protocol-relative URLs',
      path: 'src/routes/auth.ts',
      lines: [
        'const next = String(req.query.next);',
        "if (!next.startsWith('/') || next.startsWith('//')) return res.redirect('/');",
        'return res.redirect(next);',
      ],
    },
    {
      name: 'Django url_has_allowed_host_and_scheme',
      path: 'app/views.py',
      lines: [
        "next_url = request.GET.get('next')",
        'if url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):',
        '    return redirect(next_url)',
      ],
    },
    {
      name: 'Python allow-list membership check',
      path: 'app/views.py',
      lines: [
        "next_url = request.args.get('next')",
        'if next_url in ALLOWED_REDIRECTS:',
        '    return redirect(next_url)',
      ],
    },
    {
      name: 'Browser static location.href',
      path: 'src/login.ts',
      lines: ["location.href = '/dashboard';"],
    },
    {
      name: 'Browser location.href equality comparison',
      path: 'src/login.ts',
      lines: [
        "const params = new URLSearchParams(window.location.search);",
        "if (location.href === params.get('expected')) showBanner();",
      ],
    },
    {
      name: 'Next.js static redirect',
      path: 'app/callback/route.ts',
      lines: ["return NextResponse.redirect('https://app.example.com/home');"],
    },
    {
      name: 'Flask static redirect with status code',
      path: 'app/views.py',
      lines: ["return redirect('/home', code=302)"],
    },
  ];

  for (const c of safe) {
    const found = openRedirectFindings(c.path, c.lines);
    assert.equal(found.length, 0, `${c.name}: unexpected CS2013 finding`);
  }
});

test('CS2013 avoids duplicate findings for overlapping changed lines', () => {
  const lines = [
    'export function finish(req, res) {',
    '  const next = req.query.next;',
    '  return res.redirect(next);',
    '}',
  ];
  const found = openRedirectFindings('src/routes/auth.ts', lines, [1, 2, 3, 4]);
  assert.equal(found.length, 1);
  assert.equal(found[0].lineStart, 3);
});
