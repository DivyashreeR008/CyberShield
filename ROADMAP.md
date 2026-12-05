# CyberShield Roadmap

This is a lightweight, living roadmap. The authoritative backlog is the GitHub issue tracker, and the current contributor roadmap is the [KWoC 2026 issue board](https://github.com/DivyashreeR008/CyberShield/issues?q=is%3Aissue+label%3A%22KWoC+2026%22).

The project intentionally avoids fixed delivery dates. Priorities may change after security reports, contributor availability, or maintainer review.

## Current focus: KWoC 2026

CyberShield has **32 scoped KWoC 2026 issues**:

- **12 easy** — documentation, tests, small UI improvements, and a Docker rule
- **14 medium** — scanner rules, API/UI features, accessibility, AI hardening, webhooks, deployment, and database safety
- **6 hard** — end-to-end tests, repository import, inline review comments, GitHub checks, authentication, and migrations

Start with [`good first issue`](https://github.com/DivyashreeR008/CyberShield/issues?q=is%3Aissue+label%3A%22good+first+issue%22) or [`difficulty: easy`](https://github.com/DivyashreeR008/CyberShield/issues?q=is%3Aissue+label%3A%22difficulty%3A+easy%22). Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

## Foundations

- Contributor guide, code of conduct, security policy, issue forms, and pull request template
- Continuous integration for typecheck, tests, and the production build
- Client test runner with Vitest and React Testing Library
- End-to-end smoke tests with Playwright
- Reproducible Docker and Compose deployment

## Scanner and AI

- Add high-signal rules for NoSQL injection, open redirects, and remote Docker `ADD`
- Reduce false positives through safe/vulnerable fixtures and taint-aware conditions
- Redact secrets before sending snippets to external LLM providers
- Harden prompts against instructions embedded in source comments
- Cache AI analyses by finding fingerprint, model, and prompt version
- Keep the offline CyberShield AI engine fully functional without external services

## GitHub integration

- Connect a repository from the UI and import its open pull requests
- Publish inline review comments on changed lines
- Publish scan results as a GitHub check run with annotations
- Deduplicate webhook deliveries and support an optional repository allow-list
- Improve rate-limit handling and permission error messages

## Security and data

- Add authentication for the Security Center before public deployment
- Restrict CORS and tighten production security headers
- Add versioned SQLite migrations with pre-migration backups
- Add safe database backup and restore commands
- Keep credentials masked in API responses and out of logs

## Product and experience

- Paginate pull requests and preserve filters in the URL
- Add repository search and sorting
- Link findings to the exact GitHub file and line
- Export filtered findings as CSV
- Add bulk triage actions for analysts
- Improve keyboard and screen-reader accessibility across dialogs, toasts, and navigation

## How roadmap items are chosen

A roadmap item is most likely to be accepted when it:

1. Improves the security outcome for users.
2. Fits the project's local-first, dependency-light design.
3. Has a clear scope, acceptance criteria, and test plan.
4. Can be reviewed as a focused pull request.
5. Does not require a hosted service or a paid dependency.

To propose a new item, open a feature request using the repository's issue form. For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.
