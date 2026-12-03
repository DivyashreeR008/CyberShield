/** Hashing / fingerprint helpers. */
import { createHash } from 'node:crypto';

export function sha256(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function shortHash(input: string, length = 16): string {
  return sha256(input).slice(0, length);
}

/** Deterministic finding fingerprint — stable across rescans of the same code. */
export function findingFingerprint(ruleId: string, file: string, lineStart: number, matched: string): string {
  const normalized = matched.replace(/\s+/g, ' ').trim().slice(0, 240);
  return shortHash(`${ruleId} ${file} ${lineStart} ${normalized}`);
}

/** Stable, collision-resistant row id with an optional prefix. */
export function newId(prefix = ''): string {
  const raw = createHash('sha256')
    .update(`${prefix}${Date.now().toString(36)}${Math.random().toString(36).slice(2)}${process.pid}`)
    .digest('hex')
    .slice(0, 20);
  return prefix ? `${prefix}_${raw}` : raw;
}
