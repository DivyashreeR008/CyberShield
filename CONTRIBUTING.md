# Contributing to CyberShield

Thank you for helping make CyberShield better. This project welcomes contributions from the **KWoC 2026** and **[WOCS 2026](#winter-of-code-social-2026)** communities and from anyone interested in application security, developer tooling, or open source.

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
- Report reproducible bugs using the [bug report form](.github/ISSUE_TEMPLATE/bug_report.yml).
- Suggest scoped improvements using the [feature request form](.github/ISSUE_TEMPLATE/feature_request.yml).
- Review pull requests and ask thoughtful questions.

## First-time contributor workflow

1. Find an issue you understand and comment on it with a short plan.
2. Wait for a maintainer or mentor to assign it to you. This avoids duplicated work.
3. Fork the repository, sync with `upstream/main`, and create a focused branch from it.
4. Make the smallest complete change that satisfies the issue.
5. Run the checks listed below.
6. Open a pull request and link the issue with `Closes #<number>`.

If you are blocked, comment on the issue with what you tried and where you are stuck. Do not disappear silently after claiming an issue.

## Winter of Code Social 2026

CyberShield takes part in Winter of Code Social (WOCS) 2026.

1. **Claim an issue.** Pick one from the [WOCS issue list](https://github.com/DivyashreeR008/CyberShield/issues?q=is%3Aissue+is%3Aopen+label%3Awocs), comment with a short plan, and wait for a maintainer or mentor to assign it to you before you start.
2. **Open a pull request.** Work on a small, focused branch, link the issue with `Closes #<number>`, and run `npm test`, `npm run typecheck`, and `npm run build` first.
3. **Get scored.** Only merged pull requests labeled `wocs` **and** one of `level 1`, `level 2`, or `level 3` earn points. Maintainers add these labels before merge.

The [AI policy](#ai-policy) below applies to every contribution.

## AI policy

- AI-assisted contributions are allowed.
- You must understand and be able to explain every change you submit.
- Disclose AI tool use in the pull request description.

## Prerequisites

- **Node.js 22.5 or newer** — required for the built-in `node:sqlite` module. Node 24+ is recommended (CI runs on Node 24).
- **npm 10+**
- **Git**
- A modern browser for UI work
- Optional: Docker, for container-related issues

## Quick start

```bash
git clone https://github.com/<your-username>/CyberShield.git
cd CyberShield
git remote add upstream https://github.com/DivyashreeR008/CyberShield.git
npm install
npm run seed
npm run dev
```

Open:

- Security Center UI: `http://localhost:5173`
- API: `http://127.0.0.1:4000` (the Vite dev server proxies `/api` here; override the target with `CYBERSHIELD_API` if `PORT` differs)

`npm run seed` loads the demo environment. If demo repositories already exist, the command skips them. To reset the demo data deliberately (this deletes existing demo repositories, their related records, and demo activity, while leaving non-demo repositories alone):

```bash
npm run seed -- --force
```

The `--` separator tells npm to forward `--force` to the seed script. Back up `data/cybershield.db` first, or set `DATABASE_URL` to a temporary path when testing reseeding.

For a production-style local run (Express serves both the built UI and the API on one port):

```bash
npm run build
npm start
```

Then open `http://127.0.0.1:4000`. If you hit setup, port, or SQLite errors, see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Project layout

| Path | Purpose |
| --- | --- |
| `client/` | React 19 + Vite Security Center UI |
| `client/src/pages/` | Route-level Security Center pages |
| `client/src/components/` | Shared layout, tables, charts, dialogs, and UI primitives |
| `client/src/lib/` | API client, hooks, types, and formatting helpers |
| `server/` | Express API, scan engine, rules, AI provider, GitHub integration, SQLite |
| `server/src/rules/` | Detection rule catalog, grouped by category |
| `server/src/engine/` | Scanner, taint analysis, snippets, scoring |
| `server/src/routes/api.ts` | REST API endpoints (`server/src/routes/webhooks.ts` handles GitHub webhooks) |
| `server/src/ai/` | Built-in analysis engine, OpenAI-compatible provider, and secret redaction |
| `server/src/github/` | GitHub REST client and webhook HMAC verification |
| `server/src/seed/` | Demo fixtures and seeder |
| `server/src/utils/` | Diff parser, hashing, and CSV helpers |
| `server/test/` | Server test suites using `node:test` |
| `scripts/` | Development and maintenance scripts |
| `docs/` | Architecture, troubleshooting, and screenshots |
| `.github/` | Issue forms, pull request template, and CI workflow |
| `data/` | Local SQLite database and backups (gitignored) |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for component boundaries, the scan pipeline, and data model.

## Commands

| Command | What it does |
| --- | --- |
| `npm ci` | Clean install from `package-lock.json` (used in CI) |
| `npm run dev` | Start the API and Vite dev server together |
| `npm run dev:server` | Start only the API with watch mode |
| `npm run dev:client` | Start only the Vite UI |
| `npm test` | Run the server test suite |
| `npm run test:client` | Run the client test suite (`npm test --workspace client`) |
| `npm run typecheck` | Typecheck server and client |
| `npm run build` | Build server and client for production |
| `npm start` | Run the production server from the built output |
| `npm run seed` | Seed demo data if no demo repositories exist |
| `npm run seed -- --force` | Reset and reseed the demo environment (`--` forwards the flag) |

Before opening a pull request, run (the same checks run in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

```bash
npm test
npm run typecheck
npm run build
```

If a command fails, include the relevant error output in your pull request or issue. Do not commit generated build output or local databases.

## Environment and data

- Copy `.env.example` to `.env` only if you need local overrides. Environment values initialize defaults on first run; changes made in **Settings** are persisted in SQLite.
- Never commit `.env`, GitHub tokens, AI API keys, webhook secrets, or `data/cybershield.db`, and never paste them into issues, pull requests, logs, or screenshots.
- Stored secrets are masked in API responses (`first4••••••••last4`). Use a dedicated, least-privilege GitHub token for manual testing.
- `AI_MODE=offline` is the default, so local development works without an external API key or network calls.
- The demo seed is safe to use for UI work and does not call GitHub. Set `DATABASE_URL` to a separate SQLite file (absolute or relative to the project root) to test seeding or schema changes without touching `data/cybershield.db`.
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

1. Fill in the [pull request template](.github/PULL_REQUEST_TEMPLATE.md).
2. Link the issue with `Closes #<number>` or `Part of #<number>`.
3. Make sure the CI checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) pass.
4. Respond to review comments with code or a clear explanation.
5. Keep the branch up to date if the maintainer asks.

A maintainer will review the pull request. Small, focused pull requests are reviewed faster than large ones. Do not force-push over review comments unless the maintainer asks you to.

## Communication

- Ask implementation questions publicly on the GitHub issue.
- Use the project's KWoC 2026 communication channel for general questions and mentor coordination.
- Do not share tokens, secrets, or private vulnerability details in public channels.
- Be patient: maintainers and mentors are volunteers.
- If you need to step away from an issue, say so so someone else can pick it up.

## Related documentation

- [README.md](README.md) — project overview, configuration table, API reference, and security limitations
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — component boundaries, scan lifecycle, and data model
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — common setup, port, SQLite, webhook, and AI issues
- [ROADMAP.md](ROADMAP.md) — current themes and priorities
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards and enforcement
- [SECURITY.md](SECURITY.md) — private vulnerability reporting
- [KWoC 2026 issue board](https://github.com/DivyashreeR008/CyberShield/issues?q=is%3Aissue+label%3A%22KWoC+2026%22) — scoped contributor issues

## License

By contributing, you agree that your contributions are licensed under the repository's [MIT License](LICENSE).

### Browser smoke tests

From the project root, use Node 24 and run:

```sh
npm ci
npx playwright install chromium
npm run test:e2e
```

On Linux CI use `npx playwright install --with-deps chromium` instead of the install
command above. To use an existing Chromium binary, set
`PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH` to its absolute path.

The command builds the React client, then starts the real API and client on
`127.0.0.1:43117`. Leave that port free. The runner refuses to reuse another server.
It seeds a unique temporary SQLite file, overrides database and integration settings,
and removes the directory on normal shutdown. No GitHub credentials are required.
The suite checks API readiness and demo data before exercising the dashboard,
findings, pull request tabs and 390 × 844 layouts. Failure screenshots are written to
`test-results/`. Run the full command again after client changes to refresh the build.

### Adding a SQLite migration

Append a step in `server/src/migrations.ts` with the next consecutive version, a descriptive
name and a synchronous `up(db)`. Keep earlier steps unchanged. The runner owns the
transaction and `PRAGMA user_version`, so do not commit or change the version in a step.
Test both a fresh database and an upgrade from the previous version in
`server/test/migrations.test.ts`. Run `npm test` against temporary files only.

Before testing an upgrade manually, set `DATABASE_URL` to an absolute path in a temporary
directory. Backups contain the same private settings as the original. Keep them private.
