# log-kit project guidelines

`@andrewpopov/log-kit`: one fleet logger for Node services on `pino`: a single JSON line schema (v1), word levels, redaction on by default, HTTP request logging, synchronous stdout. Entry points `.` (`src/index.ts`), `./express` (`src/express.ts`) and `./schema/log-line.json`. Behaviour and exports: the README `## API`. Fleet-wide boundaries: `packages-meta`.

## Commands and gates

Run each through `lane run --repo log-kit --lane default -- <cmd>` (`~/proj/CLAUDE.md`, *Tests and lanes*; lanes in `.lane-broker.json`: `default`, `prepush`).

| Command | What it does |
|---|---|
| `npm run typecheck` | `tsc --noEmit -p tsconfig.typecheck.json` |
| `npm test` | `vitest run` (`src/*.test.ts`, including `schema.test.ts` and `pack.test.ts`) |
| `npm run compile` | `rm -rf dist && tsc` |
| `npm run verify:dist-fresh` | fails when committed `dist/` differs from a fresh compile (commit `src/` and `dist/` first) |
| `npm run verify:pack` | packs the tarball and checks CJS and ESM named exports in a throwaway project |
| `npm run audit:runtime` / `audit:development` | `npm audit --audit-level=high` (runtime only / all) |
| `npm run verify` | typecheck, test, compile, verify:dist-fresh, verify:pack, both audits |

`.githooks/pre-push` (enabled by `npm run hooks`) runs `npm install --prefer-offline`, fails if the lockfile moves, runs `deploy-kit verify-pins`, then `npm run verify`.

## Architecture rules

- The core (`src/` except `src/express.ts`) never imports `express`; `express` is an optional peer (`>=4`) loaded only by `./express`.
- Schema v1 is the contract: `{v, time, level, app}` plus `msg`, optional `proc`, `req_id`, `err`, `http`, then free-form fields. `level` is the word, never pino's number. No `pid` or `hostname`.
- Reserved envelope keys `v, time, level, app, proc, msg` can never be set by a caller; a collision is relocated to `ctx.<key>`, never dropped (`src/reserved.ts`).
- Output is synchronous: `pino.destination({ fd: 1, sync: true })`, or `{ file }`. No worker transports.
- Every caller value reaches output through `sanitize` / `sanitizeString` (`src/sanitize.ts`, `src/redact-policy.ts`, `src/redact-string.ts`), and every error through `serializeError` (`src/serialize-error.ts`). Do not add a second path. Pino's default `err` serializer is replaced by an identity on purpose.
- Config errors are typed `LogConfigError` with a `code`.
- The heartbeat `msg` `log heartbeat` and the request `msg` values `request completed` / `request aborted` are contracts that alerts key on; do not change them.
- Output is CommonJS so CJS and ESM consumers both work. `dist/` is tracked because consumers install from a git tag.

## Conventions

- Tests capture output through `createLoggerWithStream` (`src/logger.ts`, not exported from the package), never by patching `process.stdout`.
- A user-visible change adds a fragment under `.changes/unreleased/`; never hand-edit `CHANGELOG.md` (`RELEASING.md`).
- Every export is a compatibility commitment. Code standards: `agent_brain/knowledge/shared-package-standards.md`.

## Pointers

- `README.md` `## API`: every export, with the detailed sections (Errors, Redaction, Reserved envelope keys, HTTP, Heartbeat) it links.
- `schema/log-line.json`: the line schema, shipped in the tarball.
- `packages-meta`: fleet architecture and composition rules.
