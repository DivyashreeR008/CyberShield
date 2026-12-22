# Contributing to CyberShield

Thank you for helping make CyberShield better. This project welcomes contributions from the **KWoC 2026** community and from anyone interested in application security, developer tooling, or open source.

CyberShield is a full-stack GitHub pull request security scanner. Contributions can be code, tests, documentation, design feedback, bug reports, or careful reviews of another contributor's pull request.

## Code of conduct

By participating in this project, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Please be welcoming, patient, and constructive, especially with first-time contributors.

## Security reports

**Do not open a public issue for a security vulnerability.** Follow the private reporting process in [SECURITY.md](SECURITY.md).

## Ways to contribute

- Pick an issue from the [KWoC 2026 issue board](https://github.com/DivyashreeR008/CyberShield/issues?q=is%3Aissue+label%3A%22KWoC+2026%22).
- Start with issues labeled `difficulty: easy` or `good first issue`.
- Review the [roadmap](ROADMAP.md) for current themes and priorities.
- Improve documentation, tests, accessibility, or developer experience.
- Report reproducible bugs using the bug report form.
- Suggest scoped improvements using the feature request form.
- Review pull requests and ask thoughtful questions.

## First-time contributor workflow

1. Find an issue you understand and comment on it with a short plan.
2. Wait for a maintainer or mentor to assign it to you. This avoids duplicated work.
3. Fork the repository and create a focused branch.
4. Make the smallest complete change that satisfies the issue.
5. Run the checks listed below.
6. Open a pull request and link the issue with `Closes #<number>`.

If you are blocked, comment on the issue with what you tried and where you are stuck. Do not disappear silently after claiming an issue.

## Prerequisites

- **Node.js 22.5 or newer** — required for the built-in `node:sqlite` module. Node 24+ is recommended.
- **npm 10+**
- **Git**
- A modern browser for UI work
- Optional: Docker, for container-related issues

## Quick start

```bash
git clone https://github.com/DivyashreeR008/CyberShield.git
cd CyberShield
npm install
npm run seed
npm run dev
```

Open:

- Security Center UI: `http://localhost:5173`
- API: `http://127.0.0.1:4000`

`npm run seed` loads the demo environment. If demo repositories already exist, the command skips them. To reset the demo data deliberately:

```bash
npm run seed -- --force
```

For a production-style local run:

```bash
npm run build
npm start
```

Then open `http://127.0.0.1:4000`.

## Project layout

| Path | Purpose |
| --- | --- |
| `client/` | React 19 + Vite Security Center UI |
| `server/` | Express API, scan engine, rules, AI provider, GitHub integration, SQLite |
| `server/src/rules/` | Detection rule catalog, grouped by category |
| `server/src/engine/` | Scanner, taint analysis, snippets, scoring |
| `server/src/routes/` | REST API and webhook routes |
| `server/test/` | Server test suites using `node:test` |
| `scripts/` | Development and maintenance scripts |
| `docs/` | Screenshots and supporting documentation |
| `data/` | Local SQLite database and backups (gitignored) |

## Commands

| Command | What it does |
| --- | --- |
| `npm run dev` | Start the API and Vite dev server together |
| `npm run dev:server` | Start only the API with watch mode |
| `npm run dev:client` | Start only the Vite UI |
| `npm test` | Run the server test suite |
| `npm run test:client` | Run the client test suite (`npm test --workspace client`) |
| `npm run typecheck` | Typecheck server and client |
| `npm run build` | Build server and client for production |
| `npm start` | Run the production server from the built output |
| `npm run seed` | Seed demo data if the database is empty |
| `npm run seed -- --force` | Reset and reseed the demo environment |

Before opening a pull request, run:

```bash
npm test
npm run typecheck
npm run build
```

If a command fails, include the relevant error output in your pull request or issue. Do not commit generated build output or local databases.

## Environment and data

- Copy `.env.example` to `.env` only if you need local overrides.
- Never commit `.env`, GitHub tokens, AI API keys, webhook secrets, or `data/cybershield.db`.
- The Settings page can also store GitHub, AI, and scanner settings in the local database.
- Use a dedicated, least-privilege GitHub token for manual testing.
- The demo seed is safe to use for UI work and does not call GitHub.
- If you change the database schema, include a migration and tests (see issue #29).

## Branch and commit conventions

Use a short, descriptive branch name:

```text
feat/repo-search
fix/webhook-duplicates
docs/contributing-guide
test/hash-utilities
```

Prefer Conventional Commit-style messages that match the existing history:

```text
feat(scanner): add NoSQL injection rule
fix(api): validate finding status
docs: add contributor guide
test(server): cover fingerprint stability
```

Keep commits reviewable. Avoid mixing unrelated refactors into a feature or documentation pull request.

## Coding guidelines

### General

- Match the existing TypeScript and React style.
- Keep changes scoped to the linked issue.
- Prefer clear names and small functions over clever abstractions.
- Do not add a runtime dependency without discussing it in the issue first.
- Do not log tokens, secrets, full request bodies, or personal data.
- Update documentation when behaviour or setup changes.

### Server

- Validate request input and return useful HTTP status codes.
- Keep GitHub and AI failures isolated so a scan can still complete.
- Use the existing logger rather than `console.log` in application code.
- Add tests for new behaviour and edge cases.
- Never call the real GitHub API or an external LLM from automated tests.

### Client

- Use the existing UI primitives in `client/src/components/ui.tsx`.
- Preserve the responsive desktop and mobile layouts.
- Include screenshots or a short recording for visual changes.
- Prefer accessible markup: labels, focus states, keyboard support, and semantic landmarks.
- Client tests use Vitest, jsdom, and React Testing Library (`npm test --workspace client` or `npm run test:client`). Avoid asserting Tailwind class names.

### Detection rules

When adding a rule:

1. Read the `RuleDefinition` interface in `server/src/types.ts`.
2. Add the rule to the appropriate file in `server/src/rules/`.
3. Use a unique ID, accurate CWE/OWASP metadata, and a realistic remediation example.
4. Add vulnerable and safe fixtures to `server/test/scanner.test.ts`.
5. Update the rule counts in `README.md` and the count assertion in `server/test/api.test.ts`.
6. Explain any known false-positive trade-offs in the pull request.

Rules should be high-signal. A rule that fires on safe, common code is worse than no rule.

## Tests

- Server tests use Node's built-in test runner (`node:test`) and `assert/strict`.
- Tests must use temporary databases and must not touch `data/cybershield.db`.
- Add a regression test for every bug fix.
- Include a short "how to test" section in the pull request.
- For scanner changes, show one vulnerable example and one safe example.

## Pull request process

1. Fill in the pull request template.
2. Link the issue with `Closes #<number>` or `Part of #<number>`.
3. Make sure the CI checks pass.
4. Respond to review comments with code or a clear explanation.
5. Keep the branch up to date if the maintainer asks.

A maintainer will review the pull request. Small, focused pull requests are reviewed faster than large ones. Do not force-push over review comments unless the maintainer asks you to.

## Communication

- Ask implementation questions directly on the issue.
- Use the project's KWoC 2026 communication channel for general questions and mentor coordination.
- Be patient: maintainers and mentors are volunteers.
- If you need to step away from an issue, say so so someone else can pick it up.

## License

By contributing, you agree that your contributions are licensed under the repository's [MIT License](LICENSE).
