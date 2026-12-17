# Troubleshooting

Run commands from the repository root. Never include tokens, webhook secrets, private code, or sensitive database contents in public reports.

## Setup and Node

**Symptom:** `ERR_UNKNOWN_BUILTIN_MODULE` for `node:sqlite` or startup fails on an old Node release. **Cause:** CyberShield requires Node 22.5 or newer. **Fix:** Check `node --version` and `npm --version`, install a supported Node version (Node 24+ recommended), then follow the [setup instructions](../README.md#quick-start).

## Port already in use

**Symptom:** API startup reports `EADDRINUSE` on 4000, or Vite opens a different port than 5173. **Cause:** another process holds the port; Vite automatically tries another port. **Fix:** Stop the process you recognize as using the port, or set `PORT` for the API and `CYBERSHIELD_API` for Vite to the matching API URL. Check the Vite terminal for its actual URL. Do not terminate an unfamiliar process without checking it first.

## Seed skipped

**Symptom:** `npm run seed` says demo repositories already exist. **Cause:** seeding is intentionally skipped when demo repositories are present. **Fix:** Continue with the existing data, or, only if you intend to replace demo repositories, their related records and demo activity, back up anything needed and run `npm run seed -- --force`. Demo fixtures and simulated comments are not live GitHub repositories or comments; do not treat them as real data.

## SQLite errors

**Symptom:** database is locked, cannot be opened, or WAL files remain. **Cause:** another process may hold a lock, or the configured database path or permissions may be wrong. **Fix:** Stop CyberShield processes cleanly, check `DATABASE_URL` and directory permissions, and retry. SQLite uses WAL; do not delete `-wal` or `-shm` files as a routine fix, as they may contain uncheckpointed data. Preserve a consistent backup with `npm run db:backup` before recovery; investigate persistent locking rather than forcing a reset.

## Backup and restore

**Symptom:** `npm run db:restore -- <file>` refuses to run because WAL/SHM files exist, the file is locked, or validation fails. **Cause:** the CyberShield server is still running, stale `-wal`/`-shm` files remain from an unclean shutdown, or the incoming file is corrupt or not a CyberShield SQLite database. **Fix:**

1. **Always stop the CyberShield server first** before restoring (`npm run dev` or `npm start`).
2. Run `npm run db:restore -- data/backups/<backup-file>.db`. Restore automatically creates a pre-restore safety backup in `data/backups/` before replacing the active database.
3. Only if you have confirmed no CyberShield process is running and stale `-wal`/`-shm` sidecar files remain from a crash, pass `-- --force` (`npm run db:restore -- <file> --force`).
4. If validation rejects the file (`SQLite 3 header`, `PRAGMA integrity_check`, or missing CyberShield tables), do not bypass it—pick an earlier verified backup from `data/backups/`. Never share backup files publicly because they may contain stored tokens and secrets.

## Vite proxy errors

**Symptom:** the UI loads but `/api` requests fail with a proxy or connection error. **Cause:** the API is not listening at Vite's target. **Fix:** Start both services with `npm run dev`, check the server terminal, and open `http://127.0.0.1:4000/api/health`. If using a different API address, set `CYBERSHIELD_API` to it before starting Vite.

## GitHub access

**Symptom:** GitHub requests return 401, 403, 404, or a rate-limit error. **Cause:** an expired or missing token, insufficient repository access or permissions, an incorrect repository, or an exhausted rate limit. **Fix:** Check repository access and use Settings → GitHub integration → Test connection. Use a token with read access to contents and pull requests, plus write access for PR comments if posting; classic tokens need `repo` for private repositories or `public_repo` for public ones. Check the response's rate-limit reset and retry after it; do not paste credentials into an issue.

## Webhooks

**Symptom:** webhook delivery returns 403. **Cause:** no webhook secret is configured in CyberShield. **Fix:** Set a secret in Settings or `GITHUB_WEBHOOK_SECRET` and configure the same secret in GitHub's webhook settings.

**Symptom:** webhook delivery returns 401. **Cause:** the signature is missing or does not match the configured secret and raw payload. **Fix:** Check the matching secrets, payload URL and GitHub delivery details; redeliver after correcting configuration. Keep signature verification enabled and keep the secret private.

## AI provider

**Symptom:** a scan reports an AI provider fallback or uses CyberShield AI instead of the configured model. **Cause:** the endpoint, credentials, model or response may be invalid or unavailable. **Fix:** Check the scan error, endpoint and model in Settings and use Test AI connection. The built-in engine provides fallback analysis; avoid sharing keys or unredacted snippets when requesting help.

## Production UI missing

**Symptom:** `npm start` does not show the UI or a client route returns 404. **Cause:** the client build is absent. The root returns a plain-text API message when the build directory is missing. **Fix:** Run `npm run build` then `npm start`, or use `npm run dev` during development.

## Tests and data

**Symptom:** concern that tests might change the local database. **Cause:** the application normally uses `data/cybershield.db`, but tests configure an isolated temporary database. **Fix:** Run `npm test` from the root; the test suite does not use the normal database. Review failure output without publishing secrets. See [CONTRIBUTING.md](../CONTRIBUTING.md) for the full checks.
