/**
 * CyberShield rule category: exposed secrets & credentials.
 * Detects hardcoded keys, tokens, passwords and connection strings that
 * leak into version control through pull requests.
 */
import type { RuleDefinition } from '../types';

/** Values that are clearly placeholders, not real secrets. */
const PLACEHOLDER =
  /changeme|changeit|your[_-]|example|placeholder|dummy|sample|\*{3}|<[^>]+>|\$\{|process\.env|import\.meta|os\.environ|os\.getenv|getenv\(|\?\?|null|undefined|""|''|\btrue\b|\bfalse\b/i;

export const secretRules: RuleDefinition[] = [
  {
    id: 'CS1001',
    name: 'AWS credentials exposed',
    category: 'secrets',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-798',
    owasp: 'A07:2021 – Identification and Authentication Failures',
    description:
      'An AWS access key identifier or secret access key is embedded in the source code. AWS key IDs are uniquely tied to an IAM identity and make stolen credentials immediately usable.',
    impact:
      'An attacker with repository access can enumerate the account and, with the paired secret key, assume the IAM role — leading to full cloud account compromise, data exfiltration and cryptomining.',
    remediation:
      'Delete and rotate the key in the AWS IAM console immediately, then load credentials from environment variables or an OIDC/instance-role provider at runtime.',
    references: ['https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html'],
    scope: 'line',
    patterns: [
      /\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA|AIPA)[A-Z0-9]{16}\b/,
      /\baws_secret_access_key\s*[:=]\s*["'][A-Za-z0-9/+=]{30,}["']/i,
    ],
    exclude: [PLACEHOLDER],
    fixExample: `const { S3Client } = require('@aws-sdk/client-s3');
// Never hardcode credentials — use the ambient credential chain.
const client = new S3Client({ region: process.env.AWS_REGION });`,
    exploitTemplate:
      'The leaked AWS key id `{matched}` is committed in {file}. Anyone who clones the repository can pair it with any previously exposed secret material and call AWS APIs as the affected IAM principal, enabling data theft or account takeover.',
  },
  {
    id: 'CS1002',
    name: 'Private key material committed',
    category: 'secrets',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-321',
    owasp: 'A02:2021 – Cryptographic Failures',
    description:
      'A PEM/OpenSSH private key block is stored in the repository. Private keys are one-way secrets: once committed they must be considered compromised.',
    impact:
      'Anyone with read access can decrypt captured traffic, impersonate the service or sign artefacts as the legitimate owner — often with no way to detect the abuse.',
    remediation:
      'Rotate the key pair everywhere it is used, purge it from git history (filter-repo/BFG), and store key material in a secrets manager referenced by environment variables.',
    references: ['https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html'],
    scope: 'line',
    patterns: [/-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/],
    fixExample: `# Load the key at runtime instead of committing it
export SIGNING_KEY="$(op read 'ops://cybershield/signing-key')"`,
    exploitTemplate:
      'The private key block starting on {file}:{line} grants direct cryptographic identity of the service. An attacker can decrypt historical traffic, forge signatures, or authenticate to any endpoint trusting this key.',
  },
  {
    id: 'CS1003',
    name: 'GitHub token exposed',
    category: 'secrets',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-798',
    description:
      'A GitHub personal access token, fine-grained token or OAuth token appears in code. These tokens inherit the scopes of the owning account.',
    impact:
      'The token can be used to read/write repositories, modify CI workflows (a classic supply-chain pivot), publish packages and impersonate the developer.',
    remediation:
      'Revoke the token in GitHub → Settings → Developer settings, then authenticate CI jobs with a short-lived GitHub App or OIDC token instead.',
    references: ['https://docs.github.com/en/authentication/keeping-your-account-and-data-secure'],
    scope: 'line',
    patterns: [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/, /\bgithub_pat_[A-Za-z0-9_]{20,}\b/, /\bghs_[A-Za-z0-9]{36}\b/],
    exclude: [PLACEHOLDER],
    fixExample: `// .github/workflows/ci.yml — use the ephemeral token instead
permissions:
  contents: read
  id-token: write`,
    exploitTemplate:
      'The GitHub token `{matched}` embedded in {file} can be replayed against api.github.com. With its scopes an attacker can push to protected branches, tamper with CI workflows, or exfiltrate private source code.',
  },
  {
    id: 'CS1004',
    name: 'Slack API token exposed',
    category: 'secrets',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-798',
    description: 'A Slack bot/user token (xoxb-/xoxa-/xoxp-…) is hard-coded in the source.',
    impact: 'The token grants access to workspace messages, channels and files — a direct privacy breach and a phishing staging ground.',
    remediation: 'Revoke the token from the Slack app admin page and source it from the deployment secret store at runtime.',
    scope: 'line',
    patterns: [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
    exclude: [PLACEHOLDER],
  },
  {
    id: 'CS1005',
    name: 'Hardcoded API key / access token',
    category: 'secrets',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-798',
    description:
      'A credential-shaped variable (api_key, auth_token, …) is assigned a long literal string instead of reading from configuration.',
    impact: 'The credential is distributed to every clone and CI log, and cannot be rotated without a code change.',
    remediation: 'Move the value into an environment variable or secret manager and rotate the exposed credential.',
    scope: 'line',
    patterns: [
      /\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|secret[_-]?token|client[_-]?secret|auth[_-]?key)\s*[:=]\s*["'][^"'\s]{12,}["']/i,
    ],
    exclude: [PLACEHOLDER],
    fixExample: `const apiKey = process.env.MY_API_KEY;
if (!apiKey) throw new Error('MY_API_KEY is not configured');`,
    exploitTemplate:
      'The literal assigned to this credential on {file}:{line} is recoverable from the repository history. An attacker can reuse it against the upstream API until the value is rotated, bypassing all application-level access control.',
  },
  {
    id: 'CS1006',
    name: 'Hardcoded password',
    category: 'secrets',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-798',
    description: 'A password, passphrase or PIN is written directly into the source code.',
    impact: 'Every developer, CI system and fork now knows the credential; it also tends to be reused across environments.',
    remediation: 'Rotate the password, purge it from history, and inject it at runtime from a secret store.',
    references: ['https://cwe.mitre.org/data/definitions/798.html'],
    scope: 'line',
    patterns: [/\b(?:password|passwd|pwd|passphrase|db_pass|db_password)\s*[:=]\s*["'][^"']{3,}["']/i],
    exclude: [PLACEHOLDER],
    fixExample: `const dbPassword = process.env.DB_PASSWORD;
if (!dbPassword) throw new Error('DB_PASSWORD is not configured');`,
    exploitTemplate:
      'The password literal on {file}:{line} is readable by anyone with repository access. If the same credential protects a shared or production system, the attacker gains direct authenticated access with no brute forcing required.',
  },
  {
    id: 'CS1007',
    name: 'Database connection string with credentials',
    category: 'secrets',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-798',
    description: 'A database/queue connection URL embeds a username and password inline.',
    impact: 'Direct database access bypasses application controls entirely — read, modify or destroy production data.',
    remediation: 'Rotate the database password and build the connection string from environment components at runtime.',
    scope: 'line',
    patterns: [
      /\b(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|rabbitmq|cassandra|clickhouse):\/\/[^\s'"@]+:[^\s'"@]+@[^\s'"]+/i,
    ],
    exclude: [PLACEHOLDER],
    fixExample: `const conn = \`\${process.env.DB_DIALECT}://\${process.env.DB_USER}:\${process.env.DB_PASSWORD}@\${process.env.DB_HOST}/app\`;`,
    exploitTemplate:
      'The connection string on {file}:{line} contains live database credentials. Possession gives an attacker a direct path to the data store, including the ability to dump tables or drop the database.',
  },
  {
    id: 'CS1008',
    name: 'JWT / session signing secret exposed',
    category: 'secrets',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-321',
    description: 'The secret used to sign or verify JWTs / session cookies is committed to the repository.',
    impact: 'Whoever knows the signing secret can forge arbitrary tokens — impersonating any user, including administrators (authentication bypass).',
    remediation: 'Rotate the signing secret, store it in the platform secret store, and invalidate outstanding sessions after rotation.',
    scope: 'line',
    patterns: [
      /\b(?:jwt[_-]?secret|jwt[_-]?signing[_-]?key|token[_-]?secret|session[_-]?secret|signing[_-]?secret|cookie[_-]?secret)\s*[:=]\s*["'][^"']{6,}["']/i,
    ],
    exclude: [PLACEHOLDER],
    fixExample: `const jwtSecret = process.env.JWT_SECRET;
if (!jwtSecret || jwtSecret.length < 32) throw new Error('JWT_SECRET missing or too short');`,
    exploitTemplate:
      'The signing secret on {file}:{line} lets an attacker mint valid tokens for any subject. They can escalate to an admin session simply by signing {"sub":"admin","role":"admin"} — no credential theft needed.',
  },
  {
    id: 'CS1009',
    name: 'Package registry token exposed',
    category: 'secrets',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-798',
    description: 'An npm, PyPI, RubyGems or Docker registry publishing token is embedded in code.',
    impact: 'The token can publish malicious versions of the organisation’s packages — a direct software supply-chain attack against every consumer.',
    remediation: 'Revoke and rotate the token; use trusted publishing / OIDC with least-privilege, read-only tokens in CI.',
    references: ['https://owasp.org/www-project-proactive-controls/'],
    scope: 'line',
    patterns: [/\bnpm_[A-Za-z0-9]{30,}\b/, /\bpypi-[A-Za-z0-9_\-]{20,}\b/, /\brubygems_[A-Za-z0-9_\-]{20,}\b/],
    exclude: [PLACEHOLDER],
    exploitTemplate:
      'The registry token `{matched}` found in {file} can publish new package versions. An attacker could ship a trojanised release that installs on every downstream build — the classic npm/PyPI supply-chain compromise.',
  },
  {
    id: 'CS1010',
    name: 'High-entropy secret assigned to credential variable',
    category: 'secrets',
    severity: 'medium',
    confidence: 'low',
    cwe: 'CWE-798',
    description:
      'A long random-looking literal (base64/hex) is assigned to a secret-shaped name. This pattern frequently catches API secrets that slip past specific-token rules.',
    impact: 'If the value is a live credential it is fully disclosed to anyone reading the code.',
    remediation: 'Verify whether the value is live; if so rotate it and move it to environment configuration.',
    scope: 'line',
    patterns: [
      /\b(?:secret|token|key|credential|password|pwd|salt|nonce)\w*\s*[:=]\s*["'][A-Za-z0-9+/_-]{28,}={0,2}["']/i,
    ],
    exclude: [PLACEHOLDER, /\b(?:randomBytes|uuid|generate|derive|hash|createHmac|createHash)\b/i],
    exploitTemplate:
      'The high-entropy literal on {file}:{line} matches the shape of a real credential. Even at medium confidence it should be rotated and externalised, because repository history preserves it indefinitely.',
  },
];
