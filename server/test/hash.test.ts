import { test } from 'node:test';
import assert from 'node:assert/strict';
import { findingFingerprint, newId, sha256, shortHash } from '../src/utils/hash';

test('sha256 matches known digests for empty and ASCII input', () => {
  assert.equal(sha256(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('shortHash returns deterministic SHA-256 prefixes of the requested length', () => {
  const digest = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
  for (const length of [0, 8, 16, 64]) {
    assert.equal(shortHash('abc', length), digest.slice(0, length));
    assert.equal(shortHash('abc', length), shortHash('abc', length));
  }
  assert.equal(shortHash('abc'), digest.slice(0, 16));
});

test('finding fingerprints are stable, lowercase hexadecimal, and sensitive to each input', () => {
  const fingerprint = findingFingerprint('rule', 'src/file.ts', 12, 'matched text');
  assert.equal(findingFingerprint('rule', 'src/file.ts', 12, 'matched text'), fingerprint);
  assert.match(fingerprint, /^[0-9a-f]{16}$/);
  assert.notEqual(findingFingerprint('other', 'src/file.ts', 12, 'matched text'), fingerprint);
  assert.notEqual(findingFingerprint('rule', 'src/other.ts', 12, 'matched text'), fingerprint);
  assert.notEqual(findingFingerprint('rule', 'src/file.ts', 13, 'matched text'), fingerprint);
  assert.notEqual(findingFingerprint('rule', 'src/file.ts', 12, 'other text'), fingerprint);
});

test('finding fingerprints normalize and trim whitespace in matched text', () => {
  assert.equal(
    findingFingerprint('rule', 'file', 1, '  matched\t\n text  '),
    findingFingerprint('rule', 'file', 1, 'matched text'),
  );
});

test('finding fingerprints include the 240th character but ignore characters after it', () => {
  const first239 = 'a'.repeat(239);
  const first240 = `${first239}b`;
  const fingerprint = findingFingerprint('rule', 'file', 1, first240);
  assert.notEqual(findingFingerprint('rule', 'file', 1, first239), fingerprint);
  assert.notEqual(findingFingerprint('rule', 'file', 1, `${first239}c`), fingerprint);
  assert.equal(findingFingerprint('rule', 'file', 1, `${first240}x`), fingerprint);
  assert.equal(findingFingerprint('rule', 'file', 1, `  ${first240}x  `), fingerprint);
});

test('newId uses the requested prefix and 20 lowercase hexadecimal characters', () => {
  for (const prefix of ['repo', 'pr', 'find']) {
    assert.match(newId(prefix), new RegExp(`^${prefix}_[0-9a-f]{20}$`));
  }
});

test('newId generates unique IDs across thousands of calls', () => {
  const ids = Array.from({ length: 5000 }, () => newId('find'));
  assert.equal(new Set(ids).size, ids.length);
});
