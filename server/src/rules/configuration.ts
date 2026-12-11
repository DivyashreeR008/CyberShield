/**
 * CyberShield rule category: insecure configuration
 * (Docker, CI/CD, Kubernetes, cloud, framework and platform settings).
 */
import type { RuleDefinition } from '../types';

export const configRules: RuleDefinition[] = [
  {
    id: 'CS5001',
    name: 'Debug mode enabled',
    category: 'configuration',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-489',
    owasp: 'A05:2021 – Security Misconfiguration',
    description: 'The application runs with debug/development mode switched on.',
    impact:
      'Debug mode exposes interactive debuggers (Werkzeug/PIN), stack traces, internal configuration and often disables security checks — a direct route to remote code execution.',
    remediation: 'Gate debug behind an explicit development-only environment variable and ensure it defaults to false in production.',
    references: ['https://owasp.org/www-community/vulnerabilities/Improper_Error_and_Exception_Handling'],
    scope: 'line',
    patterns: [
      /\bDEBUG\s*=\s*True\b/,
      /\bdebug\s*=\s*True\b/,
      /\bFLASK_DEBUG\s*=\s*1\b/,
      /\bapp\.run\s*\([^)]*debug\s*=\s*True/i,
      /\bNODE_ENV\s*=\s*["']?development["']?/i,
    ],
    exclude: [/test|spec|example|README/i],
    fixExample: `app.run(debug=os.environ.get('FLASK_DEBUG', '0') == '1')`,
    exploitTemplate:
      'With debug enabled at {file}:{line} the framework exposes a debugger console and verbose traces. An attacker triggers an error, opens the debugger, and executes code on the server.',
  },
  {
    id: 'CS5002',
    name: 'Container explicitly runs as root',
    category: 'configuration',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-250',
    description: 'The Dockerfile sets USER root (or reverts to root) for the runtime process.',
    impact: 'A container escape or application RCE instantly yields root inside the container, defeating defence-in-depth and enabling host pivot attempts.',
    remediation: 'Create a dedicated non-root user and switch to it with USER before CMD/ENTRYPOINT.',
    references: ['https://docs.docker.com/build/building/best-practices/'],
    scope: 'file',
    matchPath: [/dockerfile/i],
    patterns: [/^\s*USER\s+root\s*$/mi],
    fixExample: `RUN addgroup --system app && adduser --system --ingroup app app
USER app`,
    exploitTemplate:
      'The container defined at {file} runs its main process as UID 0. Any code-execution flaw becomes root in the container, maximising the impact of a breakout.',
  },
  {
    id: 'CS5003',
    name: 'Container has no USER directive',
    category: 'configuration',
    severity: 'medium',
    confidence: 'medium',
    cwe: 'CWE-250',
    description: 'The Dockerfile never switches away from the default root user.',
    impact: 'Without an explicit USER, every process — including the application — runs as root inside the container.',
    remediation: 'Add a non-root USER instruction near the end of the Dockerfile.',
    scope: 'file',
    matchPath: [/dockerfile/i],
    patterns: [/FROM\s+/i],
    absence: /^\s*USER\s+/mi,
    fixExample: `USER node   # or any non-root account created earlier`,
    exploitTemplate:
      'The image built from {file} defaults to root because no USER directive exists. The blast radius of any runtime compromise is maximised.',
  },
  {
    id: 'CS5004',
    name: 'Base image pinned to mutable tag',
    category: 'configuration',
    severity: 'medium',
    confidence: 'high',
    cwe: 'CWE-829',
    description: 'The Dockerfile uses the `:latest` tag (or an equivalent mutable alias) for its base image.',
    impact: 'Builds are not reproducible: a compromised or breaking upstream push silently changes every future deployment — a classic supply-chain vector.',
    remediation: 'Pin to a specific version (and ideally a digest): FROM node:22.11.0-bookworm-slim@sha256:…',
    scope: 'file',
    matchPath: [/dockerfile/i],
    patterns: [/^\s*FROM\s+\S+:latest(?:\s+AS\s+\S+)?\s*$/mi, /^\s*FROM\s+\S+:\s*latest/mi],
    fixExample: `FROM node:22.11.0-bookworm-slim@sha256:ab12…`,
    exploitTemplate:
      'The FROM instruction at {file} tracks a moving tag. A single upstream compromise rewrites the image contents for every subsequent build with no code review.',
  },
  {
    id: 'CS5005',
    name: 'Base image has no version tag',
    category: 'configuration',
    severity: 'low',
    confidence: 'high',
    cwe: 'CWE-829',
    description: 'The Dockerfile pulls a base image without any tag, implicitly using `latest`.',
    impact: 'Unversioned builds drift over time and cannot be reproduced or audited during an incident.',
    remediation: 'Specify an explicit version tag and digest for every base image.',
    scope: 'file',
    matchPath: [/dockerfile/i],
    patterns: [/^\s*FROM\s+(?!scratch)(?:[\w.-]+\/)?[\w.-]+(?:\s+AS\s+\S+)?\s*$/mi],
    exclude: [/@sha256:/],
    fixExample: `FROM python:3.12.7-slim`,
    exploitTemplate: 'The untagged FROM at {file} silently tracks `latest`, making builds non-reproducible and reviewable only at build time.',
  },
  {
    id: 'CS5006',
    name: 'Secret passed as Docker build ARG',
    category: 'configuration',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-798',
    description: 'A build argument carries a token/password/secret into the image build.',
    impact: 'ARG values persist in image history and layer metadata — anyone who pulls the image recovers the secret.',
    remediation: 'Pass secrets with BuildKit `--mount=type=secret` or inject them at runtime; never bake credentials into images.',
    references: ['https://docs.docker.com/build/building/secrets/'],
    scope: 'file',
    matchPath: [/dockerfile/i],
    patterns: [/^\s*ARG\s+.*(?:TOKEN|PASSWORD|SECRET|APIKEY|API_KEY|CREDENTIAL|PRIVATE_KEY)/mi],
    fixExample: `RUN --mount=type=secret,id=npm_token \
    npm ci --access restricted`,
    exploitTemplate:
      'The ARG declared at {file} is stored in the image config. docker history or a registry API call discloses the secret to anyone with pull access.',
  },
  {
    id: 'CS5007',
    name: 'Overly permissive CORS policy',
    category: 'configuration',
    severity: 'medium',
    confidence: 'high',
    cwe: 'CWE-942',
    description: 'Cross-origin requests are allowed from any origin (`*`, allow-all flag, or unbounded origin list).',
    impact: 'Any malicious website can call the API with the victim’s ambient credentials and read the responses.',
    remediation: 'Allow-list exact trusted origins and avoid wildcard + credentials combinations.',
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS'],
    scope: 'line',
    patterns: [
      /Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']/i,
      /\borigin\s*:\s*["']\*["']/i,
      /\bcors\(\s*\)/,
      /\bCORS_ORIGIN_ALLOW_ALL\s*=\s*True\b/,
      /allowedOrigins\s*[:=]\s*\[[^\]]*["']\*["']/i,
      /AllowedOrigin\s*=\s*["']\*["']/i,
    ],
    exclude: [/localhost|127\.0\.0\.1/],
    fixExample: `app.use(cors({
  origin: ['https://app.cybershield.example'],
  credentials: true,
}));`,
    exploitTemplate:
      'The CORS policy at {file:{line}} reflects any origin. A drive-by page can exfiltrate authenticated API responses directly from the victim’s browser.',
  },
  {
    id: 'CS5008',
    name: 'World-writable permissions',
    category: 'configuration',
    severity: 'medium',
    confidence: 'high',
    cwe: 'CWE-732',
    description: 'Files or directories are made readable/writable by everyone (chmod 777, mode 0777, umask 000).',
    impact: 'Any local user (or compromised low-privilege process) can modify scripts/configs — a privilege-escalation stepping stone.',
    remediation: 'Grant the minimum required mode (typically 750/640) to a specific owner/group.',
    scope: 'line',
    patterns: [
      /chmod\s+(?:-R\s+)?(?:0?777|a\+rwx|o\+rwx)\b/,
      /\bmode\s*[:=]\s*0?777\b/,
      /\bumask\s+000\b/,
      /\bpermissions?\s*[:=]\s*0?777\b/i,
      /chmod\s+777/,
    ],
    fixExample: `chmod 750 /var/app/secrets && chown app:app /var/app/secrets`,
    exploitTemplate:
      'The permission change at {file}:{line} grants every account write access. An attacker with any local foothold can overwrite the target and escalate privileges.',
  },
  {
    id: 'CS5009',
    name: 'Kubernetes container running privileged',
    category: 'configuration',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-250',
    description: 'A pod/container spec sets privileged: true.',
    impact: 'Privileged containers have near-host capabilities (device access, host mounts) — a small foothold becomes full node compromise.',
    remediation: 'Drop privileges, use securityContext.runAsNonRoot, and grant only the specific capabilities required.',
    references: ['https://kubernetes.io/docs/concepts/security/pod-security-standards/'],
    scope: 'line',
    patterns: [/\bprivileged\s*:\s*true\b/i],
    fixExample: `securityContext:
  privileged: false
  runAsNonRoot: true
  allowPrivilegeEscalation: false`,
    exploitTemplate:
      'The workload at {file}:{line} requests privileged mode. From inside the container an attacker can access host devices and mounts, escaping to the node.',
  },
  {
    id: 'CS5010',
    name: 'Secret echoed in CI logs',
    category: 'configuration',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-532',
    description: 'A CI step prints a `${{ secrets.* }}` value (or a known token env var) to the job log.',
    impact: 'Workflow logs are readable by anyone with repository access — and often retained indefinitely — leaking the secret to every contributor.',
    remediation: 'Never echo secrets; mark sensitive values as masked and pass them only to the consuming step’s environment.',
    scope: 'window',
    windowRadius: 2,
    patterns: [
      /(?:^|[\s\-])(?:echo|print|printf|Write-Output|Write-Host)\s+["']?\$\{\{\s*secrets\./mi,
      /(?:^|[\s\-])(?:echo|print|printf|Write-Output)\s+["']?\$\{?(?:GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|API_KEY|AWS_SECRET)/mi,
      /\bprintenv\b[^\n]*(?:TOKEN|SECRET|PASSWORD)/i,
    ],
    fixExample: `# Just use the secret — GitHub masks it automatically
- run: npm publish
  env:
    NODE_AUTH_TOKEN: \${{ secrets.NPM_TOKEN }}`,
    exploitTemplate:
      'The step at {file}:{line} writes a secret into the job log. Every collaborator (and anyone who later gains read access) can copy it verbatim.',
  },
  {
    id: 'CS5011',
    name: 'Dangerous pull_request_target checkout',
    category: 'configuration',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-829',
    description:
      'A workflow uses `pull_request_target` while checking out or executing code from the pull request head.',
    impact:
      'The workflow runs with the base repo’s (write-capable) token in the context of untrusted PR code — the attacker gets the secrets and a write token simply by opening a PR.',
    remediation: 'Use `pull_request` for build/test jobs, or check out base only and never execute PR-controlled code under `pull_request_target`.',
    references: ['https://securitylab.github.com/resources/github-actions-untrusted-input/'],
    scope: 'file',
    patterns: [/pull_request_target/],
    require: [/checkout|ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head/i],
    fixExample: `on:
  pull_request:   # NOT pull_request_target for build/test jobs`,
    exploitTemplate:
      'The workflow at {file} combines pull_request_target with PR-controlled code. An attacker forks the repo, opens a PR that modifies the workflow’s target script, and inherits the base repository’s secrets and GITHUB_TOKEN write access.',
  },
  {
    id: 'CS5012',
    name: 'Sensitive file committed to repository',
    category: 'configuration',
    severity: 'critical',
    confidence: 'high',
    cwe: 'CWE-200',
    description: 'An environment file, keystore or private key file is tracked in version control.',
    impact: 'These files contain production credentials by definition; every clone and fork receives them, and history retains them after deletion.',
    remediation: 'Remove the file, rotate all credentials inside it, purge history, and add the pattern to .gitignore.',
    scope: 'file',
    matchPath: [
      /(^|\/)\.env$/,
      /(^|\/)\.env\.[\w.-]+$/,
      /(^|\/)id_(?:rsa|ed25519|dsa|ecdsa)(?:\.pub)?$/,
      /\.(?:p12|pfx|jks|keystore|bks)$/,
      /(^|\/)\.npmrc$/,
      /(^|\/)\.netrc$/,
    ],
    patterns: [/.*/],
    fixExample: `.env
*.pem
*.p12
.id_rsa`,
    exploitTemplate:
      'The file {file} is tracked by git. Anyone with repository read access can extract its contents — and history preserves every previous version even after deletion.',
  },
  {
    id: 'CS5013',
    name: 'Key/credential material file committed',
    category: 'configuration',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-200',
    description: 'A PEM key, credential store or HTPasswd file is committed to the repository.',
    impact: 'Private keys and stored credentials become available to every clone; rotating them may require redeploying all environments.',
    remediation: 'Move the file out of git, rotate its contents, scrub history, and ignore the pattern.',
    scope: 'file',
    matchPath: [
      /\.(?:pem|ppk|asc|pkcs8)$/,
      /(^|\/)credentials(?:\.[\w-]+)?\.json$/,
      /(^|\/)\.htpasswd$/,
      /(^|\/)wallet\.json$/,
      /(^|\/)service[-_]?account.*\.json$/,
      /(^|\/)gcp[-_]?credentials.*\.json$/,
    ],
    patterns: [/.*/],
    fixExample: `# mount at runtime instead of committing
docker run -v /run/secrets/app.pem:/app/app.pem:ro …`,
    exploitTemplate:
      'The credential file {file} is in version control. Possession of the repository yields the key material directly, with no exploitation required.',
  },
  {
    id: 'CS5014',
    name: 'Framework security setting disabled',
    category: 'configuration',
    severity: 'medium',
    confidence: 'medium',
    cwe: 'CWE-16',
    description: 'A recognised framework security control is explicitly turned off (Django cookie/SSL settings, allowed-hosts wildcard).',
    impact: 'Disabling secure-cookie, SSL redirect or host checks enables session theft over HTTP and host-header attacks.',
    remediation: 'Re-enable the security setting and fix the deployment topology that made it inconvenient.',
    scope: 'line',
    patterns: [
      /\b(?:SESSION_COOKIE_SECURE|CSRF_COOKIE_SECURE|SECURE_SSL_REDIRECT|SECURE_HSTS_INCLUDE_SUBDOMAINS)\s*=\s*False\b/,
      /\bALLOWED_HOSTS\s*=\s*\[[^\]]*["']\*["']/,
      /\bSECURE_CONTENT_TYPE_NOSNIFF\s*=\s*False\b/,
    ],
    fixExample: `SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
ALLOWED_HOSTS = ['app.example.com']`,
    exploitTemplate:
      'The setting disabled at {file}:{line} removes a platform security control. Cookies now travel over plain HTTP and host-header validation is gone, enabling session theft and cache poisoning.',
  },
  {
    id: 'CS5015',
    name: 'Public object-storage ACL',
    category: 'configuration',
    severity: 'high',
    confidence: 'high',
    cwe: 'CWE-732',
    description: 'An S3/GCS bucket (or object) is granted public read/write access via ACL policy.',
    impact: 'Stored data — backups, uploads, PII — becomes world-readable or world-writable (defacement/data destruction).',
    remediation: 'Remove public ACLs, block public access at the account level, and serve objects through pre-signed URLs.',
    references: ['https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html'],
    scope: 'line',
    patterns: [
      /\bacl\s*[:=]\s*["']public-read(?:-write)?["']/i,
      /<AllowedPrincipal>/,
      /["']PublicRead["']|["']PublicReadWrite["']/,
      /\bs3\s+[\w.-]+\s+--acl\s+public/i,
      /\bpublic_access_block\b[^}]*block_public_(?:acl|policy)\s*:\s*false/i,
    ],
    fixExample: `aws s3api put-bucket-public-access-block \\
  --bucket my-bucket \\
  --public-access-block-configuration BlockPublicAcls=true,BlockPublicPolicy=true`,
    exploitTemplate:
      'The ACL at {file}:{line} exposes the bucket to the internet. Anyone who guesses or enumerates the name can read (or overwrite) its contents.',
  },
  {
    id: 'CS5016',
    name: 'Secret embedded as plain Kubernetes env value',
    category: 'configuration',
    severity: 'high',
    confidence: 'medium',
    cwe: 'CWE-798',
    description: 'A Kubernetes manifest sets an environment variable named like a secret to a literal value.',
    impact: 'The manifest is committed and often rendered by CI — the credential leaks to everyone who can read the chart, plus `kubectl describe` output.',
    remediation: 'Reference a Secret object with valueFrom.secretKeyRef (or an ExternalSecret/SealedSecrets workflow).',
    scope: 'window',
    windowRadius: 3,
    patterns: [/^\s*-\s*name\s*:\s*.*(?:PASSWORD|TOKEN|SECRET|API_?KEY|PRIVATE_?KEY)\s*$/mi],
    require: [/value\s*:/],
    exclude: [/secretKeyRef|valueFrom|externalSecret|sealedSecret|\$\{\{/i],
    fixExample: `- name: DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: app-db
      key: password`,
    exploitTemplate:
      'The literal at {file}:{line} embeds a credential directly in the manifest. Every reader of the repository (and of kubectl output) obtains it.',
  },
  {
    id: 'CS5017',
    name: 'TLS / hook verification bypassed in tooling',
    category: 'configuration',
    severity: 'medium',
    confidence: 'medium',
    cwe: 'CWE-295',
    description: 'Git or a package manager is configured to skip certificate or hook verification (--no-verify, sslVerify false).',
    impact: 'Disabling verification enables MITM on fetched code; disabling hooks skips the very controls (linters, secret scans) meant to stop bad commits.',
    remediation: 'Restore verification and fix the certificate chain; remove blanket --no-verify usage.',
    scope: 'line',
    patterns: [
      /git\s+config\s+.*http\.sslVerify\s+false/i,
      /\bsslVerify\s*=\s*false\b/i,
      /\bgit\s+commit[^\n]*--no-verify\b/i,
      /\bgit\s+push[^\n]*--no-verify\b/i,
    ],
    fixExample: `git config --global http.sslVerify true`,
    exploitTemplate:
      'The command at {file}:{line} disables transport verification or local quality gates, silently permitting tampered code to enter the build.',
  },
  {
    id: 'CS5018',
    name: 'Public HTTP endpoint used for sensitive traffic',
    category: 'configuration',
    severity: 'medium',
    confidence: 'medium',
    cwe: 'CWE-319',
    description: 'A URL destined for API, webhook or update traffic uses plain http:// instead of https://.',
    impact: 'Credentials, tokens and payloads crossing this endpoint are readable and modifiable by any network attacker.',
    remediation: 'Use https:// everywhere and redirect any residual http traffic; consider HSTS.',
    scope: 'line',
    patterns: [
      /\bhttp:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org|net)|schemas\.|www\.w3\.org|json-schema|registry\.npmjs|pypi\.org)/i,
    ],
    require: [/(?:url|endpoint|api|webhook|host|base|registry|index|download|repo|feed|callback)/i],
    exclude: [/(?:pip|apt|curl|wget|npm\s+install|yarn\s+add)/i],
    fixExample: `const API_BASE = 'https://api.internal.example';`,
    exploitTemplate:
      'The endpoint at {file}:{line} travels unencrypted. A passive network observer captures the request (including any auth header) and an active one can rewrite the response.',
  },

  {
    id: 'CS5019',
    name: 'Remote ADD instruction in Dockerfile',
    category: 'configuration',
    severity: 'medium',
    confidence: 'high',
    cwe: 'CWE-829 / CWE-494',
    description:
      'The Dockerfile uses ADD to download files from remote HTTP or HTTPS URLs.',
    impact:
      'Remote downloads through ADD can introduce untrusted files into Docker images and make builds less reproducible.',
    remediation:
      'Use COPY for local files. For remote files, use curl or wget to download them and verify their checksum.',
    scope: 'file',
    matchPath: [
      /(?:^|\/)Dockerfile(?:\.[^/]*)?$/i,
      /\.dockerfile$/i,
    ],
    patterns: [
      /^\s*ADD(?:\s+--[^\s]+)*\s+https?:\/\/\S+/im,
    ],
    fixExample: `RUN curl -LO https://example.com/app.tar.gz \
    && echo "<EXPECTED_SHA256>  app.tar.gz" | sha256sum -c -`,
    exploitTemplate:
      'The Dockerfile at {file} downloads a remote file using ADD. If the remote file is compromised or changes unexpectedly, the image may contain untrusted code.',
  },

];
