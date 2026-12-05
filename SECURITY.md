# Security Policy

CyberShield scans source code, stores GitHub and AI credentials, and can publish results to GitHub. We take security reports seriously and appreciate responsible disclosure.

## Supported versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |
| `< 1.0` | No |

Only the latest `main` branch and the latest `1.x` release are actively supported with security fixes. If you are running an older commit, please reproduce the issue on `main` before reporting it when possible.

## Reporting a vulnerability

**Please do not open a public GitHub issue for a security vulnerability.**

Use GitHub's private vulnerability reporting for this repository:

<https://github.com/DivyashreeR008/CyberShield/security/advisories/new>

If private reporting is unavailable, contact the project maintainer privately through GitHub at <https://github.com/DivyashreeR008> and ask for a secure reporting channel. Do not include exploit details in a public issue, pull request, discussion, or social media post.

Please include:

- A clear description of the vulnerability and its impact
- The affected version, commit, or branch
- Reproduction steps or a minimal proof of concept
- Any required configuration, such as GitHub or AI settings
- Whether secrets, tokens, or user data may have been exposed
- A suggested fix or mitigation, if you have one

## What to expect

This is a volunteer-maintained project, so response times are best effort:

- We aim to acknowledge a report within **3 business days**.
- We aim to complete initial triage within **7 business days**.
- We will keep you informed about the investigation and the expected fix timeline.
- We will coordinate public disclosure with you after a fix or mitigation is available.
- We will credit reporters in the advisory or release notes unless you prefer to remain anonymous.

Please give us a reasonable opportunity to investigate and fix the issue before publishing details.

## Scope

In scope:

- The CyberShield server, REST API, and webhook receiver
- The CyberShield Security Center client
- Detection rules and scanner behaviour that could cause a security-relevant false negative or unsafe recommendation
- GitHub integration, token handling, and PR comment publishing
- AI provider configuration, prompt construction, and data handling
- SQLite schema, credential storage, and backup/restore behaviour
- Authentication, authorization, CORS, and security-header configuration once implemented

Out of scope:

- Vulnerabilities in third-party dependencies that are already publicly disclosed and have an upstream fix; report those to the dependency maintainer and open a regular issue for the upgrade
- Findings that are merely false positives in the scanner, unless the false positive creates a concrete security risk
- Issues that require access to a user's local machine, database, or already-compromised credentials
- Social engineering, spam, or denial-of-service testing against infrastructure you do not own
- Reports that only affect an unsupported version and cannot be reproduced on `main`

## Safe harbour

We support good-faith security research. If you make a reasonable effort to avoid privacy violations, data destruction, and disruption to other users, we will not pursue legal action for research conducted under this policy.

Please:

- Test only against your own local instance or a repository you are authorized to use
- Do not access, modify, or exfiltrate data that does not belong to you
- Do not run automated scans against GitHub or third-party services without permission
- Stop testing and report immediately if you encounter real user data or secrets
- Do not publicly disclose the issue before a fix is available

## Security best practices for users

- Keep CyberShield on a trusted network or behind an authenticated reverse proxy. The current release does not include built-in user authentication.
- Use a dedicated, least-privilege GitHub token.
- Store tokens in the local database or environment, never in source code or screenshots.
- Protect `data/cybershield.db` and any backups; they may contain credentials and scan results.
- Review scanner findings in context before acting on them.
- Keep Node.js and dependencies up to date.

See [README.md](README.md) for the current security limitations and [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow.

## Credit

We are happy to credit security researchers who report valid issues and follow this policy. Let us know how you would like to be acknowledged.
