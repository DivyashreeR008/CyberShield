/**
 * Tests for MIN_SEVERITY parsing and fallback behavior in server/src/config.ts.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { positiveInt, parseMinSeverity, resolveMinSeverity } from '../src/config';
import { logger } from '../src/logger';
import { SEVERITIES } from '../src/types';

test('parseMinSeverity accepts all valid severity levels', () => {
  for (const level of SEVERITIES) {
    assert.deepEqual(parseMinSeverity(level), { value: level });
  }
});

test('parseMinSeverity trims and lower-cases mixed-case values', () => {
  assert.deepEqual(parseMinSeverity('HIGH'), { value: 'high' });
  assert.deepEqual(parseMinSeverity('  Medium  '), { value: 'medium' });
});

test('parseMinSeverity falls back to info and reports rejected value for invalid inputs', () => {
  assert.deepEqual(parseMinSeverity('bogus'), { value: 'info', rejected: 'bogus' });
  assert.deepEqual(parseMinSeverity('warning'), { value: 'info', rejected: 'warning' });
  assert.deepEqual(parseMinSeverity(''), { value: 'info', rejected: '' });
});

test('resolveMinSeverity logs a warning via logger.warn when value is rejected', (t) => {
  const warnings: { message: string; meta?: Record<string, unknown> }[] = [];
  t.mock.method(logger, 'warn', (message: string, meta?: Record<string, unknown>) => {
    warnings.push({ message, meta });
  });

  assert.equal(resolveMinSeverity('HIGH'), 'high');
  assert.equal(warnings.length, 0);

  assert.equal(resolveMinSeverity('bogus'), 'info');
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].meta?.value, 'bogus');
});

test('positive numeric settings reject zero and negative values', () => {
  for (const fallback of [300, 25, 4000]) {
    for (const raw of ['-1', '0', '', undefined, 'bad']) {
      assert.equal(positiveInt(raw, fallback), fallback);
    }
    assert.equal(positiveInt('12', fallback), 12);
  }
});
