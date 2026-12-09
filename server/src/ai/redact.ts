/**
 * Secret redaction for text that leaves the machine.
 *
 * Applied to code snippets, matched text and pull request titles before they
 * are sent to an external (OpenAI-compatible) model. The built-in offline
 * engine never sends anything over the network and keeps working on the
 * original code.
 *
 * The patterns are deliberately high-confidence: they replace credentials
 * that have a recognisable shape (provider token formats, key blocks,
 * URL credentials) and literal values assigned to secret-named keys, while
 * leaving ordinary code such as `password = req.body.password` intact so the
 * model can still reason about the data flow. Email addresses are not
 * redacted: they are rarely secret in source code and are often needed to
 * understand the finding.
 */

export type RedactionKind =
  | 'private-key'
  | 'aws-access-key'
  | 'github-token'
  | 'slack-token'
  | 'slack-webhook'
  | 'stripe-key'
  | 'google-api-key'
  | 'openai-key'
  | 'npm-token'
  | 'jwt'
  | 'bearer-token'
  | 'basic-auth'
  | 'url-password'
  | 'secret';

export interface RedactionResult {
  text: string;
  /** Number of replacements per kind (only kinds that were found). */
  counts: Partial<Record<RedactionKind, number>>;
  total: number;
}

const placeholder = (kind: RedactionKind) => `[REDACTED:${kind}]`;

/** Secret-shaped key names used by the assignment rules. */
const SECRET_NAME =
  '(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|client[_-]?secret|credentials?|auth[_-]?key|signing[_-]?key)';

interface Rule {
  kind: RedactionKind;
  pattern: RegExp;
  /** Replacement; defaults to the whole match becoming the placeholder. */
  replace?: (match: string, ...groups: string[]) => string;
}

const RULES: Rule[] = [
  {
    // PEM / OpenSSH private keys; also a block cut off by snippet truncation.
    kind: 'private-key',
    pattern:
      /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g,
  },
  { kind: 'aws-access-key', pattern: /\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AIPA)[A-Z0-9]{16}\b/g },
  { kind: 'github-token', pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { kind: 'slack-token', pattern: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { kind: 'slack-webhook', pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9_/-]+/g },
  { kind: 'stripe-key', pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g },
  { kind: 'google-api-key', pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: 'openai-key', pattern: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/g },
  { kind: 'npm-token', pattern: /\bnpm_[A-Za-z0-9]{30,}\b/g },
  { kind: 'jwt', pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  {
    kind: 'bearer-token',
    pattern: /\b(Bearer)(\s+)(?!\[REDACTED)[A-Za-z0-9\-._~+/]{16,}=*/g,
    replace: (_m, word, space) => `${word}${space}${placeholder('bearer-token')}`,
  },
  {
    kind: 'basic-auth',
    pattern: /\b(Basic)(\s+)(?!\[REDACTED)[A-Za-z0-9+/]{12,}={0,2}/g,
    replace: (_m, word, space) => `${word}${space}${placeholder('basic-auth')}`,
  },
  {
    // scheme://user:password@host → keep user and host, drop the password.
    kind: 'url-password',
    pattern: /\b([a-z][a-z0-9+.-]*:\/\/)([^\s:/@"'`[\]]+):(?!\[REDACTED)([^\s@/"'`[\]]+)@/gi,
    replace: (_m, scheme, user) => `${scheme}${user}:${placeholder('url-password')}@`,
  },
  {
    // password = "hunter2", apiKey: 'abc…', "client_secret": "…" (quoted literal values only).
    kind: 'secret',
    pattern: new RegExp(
      `(\\b[\\w.-]*${SECRET_NAME}[\\w.-]*["']?\\s*(?:=|:|=>|:=)\\s*)(["'\`])(?!\\[REDACTED)([^"'\`\\n]{4,})\\2`,
      'gi',
    ),
    replace: (_m, prefix, quote) => `${prefix}${quote}${placeholder('secret')}${quote}`,
  },
  {
    // .env / shell style: DB_PASSWORD=hunter2 (upper-case keys, unquoted values, not a call).
    kind: 'secret',
    pattern: new RegExp(
      `^(\\s*(?:export\\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIALS?)[A-Z0-9_]*\\s*=\\s*)(?!["'\`$\\[])(?![\\w.]*\\()(\\S{4,})`,
      'gm',
    ),
    replace: (_m, prefix) => `${prefix}${placeholder('secret')}`,
  },
  {
    // YAML style: password: hunter2 (unquoted scalar alone on the line, not a code reference).
    kind: 'secret',
    pattern: new RegExp(
      `^(\\s*-?\\s*[\\w.-]*${SECRET_NAME}[\\w.-]*\\s*:\\s+)(?!["'\`$&*{\\[|>])(?![A-Za-z_$][\\w$]*(?:\\.[\\w$]+)+\\s*$)([^\\s#,(){}]{4,})\\s*$`,
      'gim',
    ),
    replace: (_m, prefix) => `${prefix}${placeholder('secret')}`,
  },
];

/** Replace credentials in `text` with `[REDACTED:<kind>]` placeholders. */
export function redactSecrets(text: string): RedactionResult {
  const counts: RedactionResult['counts'] = {};
  let total = 0;
  let out = text;
  for (const rule of RULES) {
    out = out.replace(rule.pattern, (match: string, ...rest: unknown[]) => {
      counts[rule.kind] = (counts[rule.kind] ?? 0) + 1;
      total++;
      // `rest` is [...captureGroups, offset, input]; keep only the capture groups.
      const offsetIndex = rest.findIndex((v) => typeof v === 'number');
      const groups = rest.slice(0, offsetIndex).map((g) => (typeof g === 'string' ? g : ''));
      return rule.replace ? rule.replace(match, ...groups) : placeholder(rule.kind);
    });
  }
  return { text: out, counts, total };
}

/** Convenience wrapper returning only the redacted text. */
export function redact(text: string): string {
  return redactSecrets(text).text;
}
