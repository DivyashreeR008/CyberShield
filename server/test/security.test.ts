/**
 * CyberShield HTTP security policy: CORS allow-list parsing and the headers
 * sent in each environment.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import express from 'express';
import {
  DEV_ORIGINS,
  parseCorsOrigins,
  resolveCorsOrigins,
  securityMiddleware,
  type SecurityOptions,
} from '../src/security';

async function withApp(options: SecurityOptions, run: (base: string) => Promise<void>): Promise<void> {
  const app = express();
  app.use(securityMiddleware(options));
  app.get('/ping', (req, res) => {
    res.json({ ok: true });
  });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    await run(`http://127.0.0.1:${(server.address() as AddressInfo).port}`);
  } finally {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
      server.closeAllConnections();
    });
  }
}

test('parseCorsOrigins normalises origins and rejects unsafe entries', () => {
  const { origins, rejected } = parseCorsOrigins(
    ' https://scanner.example.com/ , http://localhost:3000,https://scanner.example.com,,*,https://*.example.com,not a url,ftp://files.example.com',
  );
  assert.deepEqual(origins, ['https://scanner.example.com', 'http://localhost:3000']);
  assert.deepEqual(
    rejected.map((r) => r.value),
    ['*', 'https://*.example.com', 'not a url', 'ftp://files.example.com'],
  );
});

test('resolveCorsOrigins defaults by environment', () => {
  assert.deepEqual(resolveCorsOrigins('', 'production').origins, []);
  assert.deepEqual(resolveCorsOrigins('', 'development').origins, [...DEV_ORIGINS]);
  assert.deepEqual(resolveCorsOrigins('  ', 'test').origins, [...DEV_ORIGINS]);
  assert.deepEqual(resolveCorsOrigins('https://a.example', 'production').origins, ['https://a.example']);
  // An explicit list replaces the dev defaults.
  assert.deepEqual(resolveCorsOrigins('https://a.example', 'development').origins, ['https://a.example']);
});

test('production allows no cross-origin access by default and sends HSTS', async () => {
  await withApp({ nodeEnv: 'production', corsOrigins: [] }, async (base) => {
    for (const origin of ['http://localhost:5173', 'https://evil.example']) {
      const res = await fetch(`${base}/ping`, { headers: { origin } });
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('access-control-allow-origin'), null, origin);
    }
    const res = await fetch(`${base}/ping`);
    assert.match(res.headers.get('strict-transport-security') ?? '', /max-age=31536000; includeSubDomains/);
    assert.match(res.headers.get('content-security-policy') ?? '', /frame-ancestors 'none'/);
    assert.doesNotMatch(res.headers.get('content-security-policy') ?? '', /upgrade-insecure-requests/);
  });
});

test('production honours an explicit CORS_ORIGINS allow-list', async () => {
  const corsOrigins = resolveCorsOrigins('https://scanner.example.com', 'production').origins;
  await withApp({ nodeEnv: 'production', corsOrigins }, async (base) => {
    const allowed = await fetch(`${base}/ping`, { headers: { origin: 'https://scanner.example.com' } });
    assert.equal(allowed.headers.get('access-control-allow-origin'), 'https://scanner.example.com');
    assert.equal(allowed.headers.get('access-control-allow-credentials'), null);

    const other = await fetch(`${base}/ping`, {
      headers: { origin: 'https://scanner.example.com.evil.example' },
    });
    assert.equal(other.headers.get('access-control-allow-origin'), null);
  });
});

test('development does not send HSTS', async () => {
  await withApp({ nodeEnv: 'development', corsOrigins: [...DEV_ORIGINS] }, async (base) => {
    const res = await fetch(`${base}/ping`);
    assert.equal(res.headers.get('strict-transport-security'), null);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
  });
});
