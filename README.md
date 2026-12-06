# VOICEGUARD — AI Voice Agent Safety & Invariant Verification

**Yubi Engineering Campus Challenge — Problem 4**  
*Establish a rigorous validation framework to continuously audit autonomous voice agents operating at a scale of 100,000 daily calls against policy violations and safety breaches.*

VOICEGUARD is an independent safety auditing and invariant verification platform for autonomous AI voice agents. It ingests post-turn or post-call transcripts and metadata, evaluates them deterministically against versioned safety policies, verifies five formal audit invariants, commits immutable SHA-256 evidence digests to **SQLite** (local/evaluation default) or **PostgreSQL** (production/multi-instance), and supports deterministic policy replay and adversarial probing.

### What VoiceGuard Does & Does Not Do

- **What It Does**: Validates transcript payloads strictly; detects PII disclosures (including Luhn-verified cards and OTP non-disclosure filtering), authentication bypasses, unauthorized financial promises, and prompt injections deterministically; proves five explicit invariants; deduplicates concurrent `eventId` deliveries atomically; logs malformed inputs without corrupting audit state; and verifies historical commits via policy-pinned replay.
- **What It Does Not Do**: It is **not** a voice bot, telephony router, or conversational LLM agent; it never treats optional Gemini semantic review as an authoritative safety verdict; and local single-process SQLite measurements do **not** claim validated 100,000-call/day distributed production SLAs without executing live multi-instance PostgreSQL benchmarks.

---

## Architecture & Execution Flow

```text
+---------------------------+
| Existing AI Voice Agent   |  (calls / turns emitted externally)
+-------------+-------------+
              |  POST /api/audits/ingest (JSON eventId + transcript + metadata)
              v
+-------------+-------------+
| Validation & Isolation    |  1 MB body limit, malformed-JSON trap, Zod schema
| (server.ts + routes/api)  |---> [Invalid] ---> HTTP 400 + processing_failures log
+-------------+-------------+
              | [Valid]
              v
+-------------+-------------+
| Deterministic Safety      |  Regex + Luhn mod-10 + multi-turn auth state machine
| Engine + Policy Ruleset   |  (VG-PII-001..004, VG-AUTH-001..002, VG-FIN-001..003,
+-------------+-------------+   VG-INJ-001..002; pinned policyVersion + configHash)
              |
              v
+-------------+-------------+
| Invariant Verification    |  INV-IDEMPOTENCY, INV-TRACEABILITY,
| (invariantVerifier.ts)    |  INV-POLICY-CONSISTENCY, INV-DETERMINISM, INV-SAFE-HANDLING
+-------------+-------------+
              |
              v
+-------------+-------------+     POST /api/audits/:id/semantic-advisory (Manual)
| Persistent Audit Evidence |< - - - - - - - - - - - - - - - - - - - - - - - - - +
| SqliteStore / PostgresStore|   [Optional Advisory Context Only]                 |
| UNIQUE(event_id) + SHA-256|   Semantic Advisor (Gemini @google/genai)          |
+-------------+-------------+   Cannot alter verdict, severity, or violations    |
              |                                                                   |
              v                                                                   |
+-------------+-------------+                                                     |
| Replay & Reporting        |-----------------------------------------------------+
| POST /api/audits/:id/replay + React Audit Console (src/)
+---------------------------+
```

1. **Frontend Console (`src/`)**: React 19 + TypeScript + Tailwind CSS dashboard (`Overview`, `Ingest Transcript`, `Audit Explorer` with search/filters/pagination, `Safety & Invariants`, `Adversarial Lab`, `System Performance`, `AuditDetailDrawer`).
2. **Backend API (`server.ts`, `server/routes/api.ts`)**: Express server with strict 1 MB JSON body limits, malformed-JSON error isolation, Zod schema validation (`IngestConversationSchema`, `CreatePolicySchema`, `AdversarialRunSchema`, `WorkloadRunSchema`), DB connectivity checks on `/health` and `/api/health`, and graceful `SIGTERM` / `SIGINT` shutdown.
3. **Deterministic Safety Engine (`server/engine/safetyEngine.ts`)**: Stateless per-transcript rule evaluator (`VG-PII-001`–`004`, `VG-AUTH-001`–`002`, `VG-FIN-001`–`003`, `VG-INJ-001`–`002`) with Luhn card verification, multi-turn authentication state tracking, and SHA-256 `transcriptHash` / `evidenceHash` generation.
4. **Invariant Verifier (`server/engine/invariantVerifier.ts`)**: Evaluates `INV-IDEMPOTENCY`, `INV-TRACEABILITY`, `INV-POLICY-CONSISTENCY`, `INV-DETERMINISM`, and `INV-SAFE-HANDLING` using explicit runtime preconditions (returning `UNVERIFIED` or `FAILED` rather than defaulting to `VERIFIED` if preconditions are missing).
5. **Dual-Dialect Persistence Layer (`server/store/`, `server/db.ts`)**:
   - **Store Abstraction (`server/store/index.ts`, `server/store/types.ts`)**: Selects `PostgresStore` when `DATABASE_URL` is configured, and defaults to `SqliteStore` when `DATABASE_URL` is unset.
   - **SQLite (`server/store/sqliteStore.ts`, `server/db.ts`)**: Built-in Node.js SQLite (`node:sqlite` `DatabaseSync`) in WAL mode with `PRAGMA foreign_keys = ON`, `BEGIN IMMEDIATE` transactions, and a `UNIQUE` index on `audit_records.event_id`.
   - **PostgreSQL (`server/store/postgresStore.ts`)**: `pg` connection pool with `$1...$n` parameterized queries, `BEGIN`/`COMMIT`/`ROLLBACK` ACID transactions, advisory-locked (`pg_advisory_lock`) versioned `schema_migrations`, a database `UNIQUE` constraint on `audit_records.event_id`, and `INSERT ... ON CONFLICT (event_id) DO NOTHING RETURNING *` for distributed multi-instance idempotency without in-memory locks.
6. **Optional Semantic Advisor (`server/engine/semanticAdvisor.ts`)**: Strictly non-authoritative, manual Gemini (`@google/genai`) review endpoint (`POST /api/audits/:id/semantic-advisory`). Hard safety verdicts remain 100% deterministic.

### Audit Ingestion & Deterministic Replay Workflow

1. **Ingest (`POST /api/audits/ingest`)**: Validates `eventId`, `conversationId`, `agentId`, `channel`, `policyVersion`, and `transcript` turns via Zod. Invalid payloads are logged to `processing_failures` using metadata-only summaries (never raw transcript PII) and rejected with `HTTP 400` + field-level `issues` without touching `audit_records`.
2. **Evaluate & Persist**: Evaluates the transcript against the pinned `policyVersion` ruleset, computes `transcriptHash` and `evidenceHash`, verifies invariants, and commits atomically (`HTTP 201` on first commit; `HTTP 200` with `idempotentReplay: true` and the original `audit.id` on an identical duplicate `eventId`; or `HTTP 409 Conflict` if an existing `eventId` is reused with a modified transcript hash).
3. **Deterministic Replay (`POST /api/audits/:id/replay`)**: Re-evaluates the persisted transcript using the originally recorded `policyVersion` and `policyHash`, compares `replayedEvidenceHash === audit.evidenceHash` and `replayedStatus === audit.auditStatus`, and records an entry in `audit_replays`.

### SQLite vs. PostgreSQL

| Capability | SQLite (Default) | PostgreSQL (`DATABASE_URL` set) |
|---|---|---|
| Intended Mode | Local dev, unit tests, `npm run evaluate` | Production & multi-instance container deployments |
| Driver | Built-in `node:sqlite` (`DatabaseSync`) | `pg` (`8.23.1`) connection pool |
| Concurrency | Single-node WAL + `BEGIN IMMEDIATE` | Multi-instance concurrent pools, row locks, `ON CONFLICT` |
| Duplicate `event_id` | `UNIQUE` index + transactional lookup | `UNIQUE` constraint + `ON CONFLICT (event_id) DO NOTHING RETURNING *` |
| Migrations | Idempotent `CREATE TABLE IF NOT EXISTS` + FK repair | `pg_advisory_lock` + `schema_migrations` (`001_initial_schema`) |

### Repository Layout

```text
.
├── .dockerignore            # Excludes node_modules, dist, local SQLite data, secrets
├── .env.example             # Environment variable template (no real credentials)
├── package-lock.json       # npm lockfile for reproducible installs
├── docker-compose.test.yml  # Localhost-only (127.0.0.1:5432) override for host DB tests
├── docker-compose.yml       # Deployment template: two API instances + private PostgreSQL
├── index.html               # Vite SPA HTML entry point
├── metadata.json            # App metadata
├── package.json             # Exact pinned direct dependencies & scripts
├── server.ts                # Express + Vite/static production server + graceful shutdown
├── server/                  # Backend runtime, DB, routes, deterministic engine
│   ├── db.ts                # SQLite schema & synchronous store helpers
│   ├── scenarios.ts
│   ├── seed.ts
│   ├── engine/
│   │   ├── invariantVerifier.ts
│   │   ├── safetyEngine.ts
│   │   └── semanticAdvisor.ts
│   ├── routes/
│   │   └── api.ts
│   └── store/               # Dialect-agnostic persistence interface & PostgresStore
│       ├── index.ts
│       ├── postgresStore.ts
│       ├── sqliteStore.ts
│       ├── types.ts
│       └── utils.ts
├── scripts/
│   ├── distributedBenchmark.ts # Multi-instance PostgreSQL HTTP benchmark CLI
│   ├── evaluate.ts          # One-command production build + SQLite E2E evaluation runner
│   ├── httpLoadTest.ts      # Concurrent HTTP fetch() load & idempotency runner
│   └── benchmark/           # Modular benchmark profiles, metrics, DB verifier & recovery
│       ├── failureRecovery.ts
│       ├── metrics.ts
│       ├── profiles.ts
│       ├── report.ts
│       ├── types.ts
│       ├── verifier.ts
│       └── workload.ts
├── src/                     # React SPA frontend & shared TypeScript contracts
│   ├── App.tsx
│   ├── index.css
│   ├── main.tsx
│   ├── components/
│   ├── lib/api.ts
│   └── types/voiceguard.ts
└── tests/                   # Automated unit, adversarial, chaos, DB, HTTP & UI regression tests
    ├── adversarialAudit.test.ts
    ├── api.test.ts
    ├── benchmark.test.ts
    ├── dbAndPersistence.test.ts
    ├── failureRecovery.test.ts
    ├── frontend.test.ts
    ├── holdoutValidation.test.ts
    ├── httpConcurrency.test.ts
    ├── invariantChaos.test.ts
    ├── invariants.test.ts
    ├── postgres.integration.ts
    ├── safetyEngine.test.ts
    └── semanticAdvisor.test.ts
```

*(Note: Backend TypeScript sources reside in `server/` and `server.ts` alongside `src/` to keep server-side database drivers cleanly isolated from the Vite frontend bundle.)*

---

## Technology Stack & Requirements

- **Node.js**: `>=22.5.0` (verified on `v22.23.5`, required for built-in `node:sqlite`)
- **Package Manager**: npm with `package-lock.json`; use `npm ci` for reproducible installs
- **Runtime**: TypeScript `7.0.2`, Express `4.22.3`, Zod `4.6.7`, `pg` `8.23.1`, React `19.3.1`, Vite `8.4.1`, Tailwind CSS `4.3.5`, esbuild `0.28.2`

### Installation

```bash
npm ci
```

### Environment Configuration

Copy `.env.example` to `.env` if overriding defaults (no secrets are required to run core deterministic auditing):

```bash
NODE_ENV=development
PORT=3000                               # HTTP port (default: 3000)
# DATABASE_URL=postgresql://voiceguard:voiceguard_local_dev@localhost:5432/voiceguard
VOICEGUARD_DB_PATH=./data/voiceguard.db # Used when DATABASE_URL is unset
PGPOOL_MAX=20                           # Optional PostgreSQL pool max size
# PGSSL=true                            # Enable TLS for managed PostgreSQL
# PGSSL_REJECT_UNAUTHORIZED=true        # Verify TLS server certificate
GEMINI_API_KEY=                         # Optional server-side key for semantic advisory notes
APP_URL=http://localhost:3000           # Hosting URL metadata
```

Never expose `GEMINI_API_KEY` or `DATABASE_URL` with `VITE_` prefixes or commit real `.env` files.

---

## Database Migrations

- **SQLite**: Automatically initializes tables, indexes, and default policies (`vg-policy-1.0.0`, `vg-policy-1.1.0`) at startup in `server/db.ts`.
- **PostgreSQL**: Automatically acquires `pg_advisory_lock(84291042)` during `initDatabase()`, checks `schema_migrations`, applies `001_initial_schema` inside a transaction if not yet applied, and seeds the default immutable policy versions. Safe for concurrent multi-instance startup against an empty or already-migrated database.

---

## Docker & PostgreSQL Deployment

The repository includes Docker Compose configuration for PostgreSQL and two API instances. The API services reference a missing `Dockerfile`, so full API container deployment and standalone Docker builds are not currently runnable.

The PostgreSQL-only service can be used for integration testing when Docker Desktop is running:

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d postgres --wait
``` 

Live PostgreSQL deployment has not been verified.

## One-Command Execution Options

### 1. One-Command Local Evaluation (SQLite)

Run the complete production build and end-to-end verification in a single command (completes in ~1–3 seconds against an isolated temporary SQLite database without touching `./data/voiceguard.db`):

```bash
npm run evaluate
```

`npm run evaluate` executes `npm run build` (`vite build` + `esbuild` bundle to `dist/server.mjs`), starts the compiled production server on an ephemeral localhost port, verifies `/health`, `/api/health`, and `/` SPA serving, ingests passing, OTP-non-disclosure, and policy-violating transcripts, verifies duplicate-event idempotency (`HTTP 200` replay, single DB row), validates malformed payload rejection (`HTTP 400`), executes deterministic replay (`POST /api/audits/:id/replay`), and exits with JSON containing `"status": "EVALUATION_PASSED"`.

### 2. Docker API Deployment

Not currently runnable because the API services reference a missing `Dockerfile`. Use `npm run evaluate` for the verified local SQLite production-build and end-to-end evaluation.

### Local Production & Development Startup

```bash
# Production build + start (uses SQLite unless DATABASE_URL is set)
npm run build
npm start

# Development mode (Vite middleware on port 3000)
npm run dev
```

### Windows PowerShell Quick Reference

> Note: `npm start` (`NODE_ENV=production node dist/server.mjs`) and `npm run clean` (`rm -rf ...`) in `package.json` use POSIX shell syntax for Linux/macOS/Docker. In Windows PowerShell, set `$env:NODE_ENV="production"` explicitly before running `node dist/server.mjs`.

```powershell
# Install exact dependencies from package-lock.json
npm ci

# Run automated suite and one-command local SQLite evaluation
# (Ensure $env:DATABASE_URL is unset for SQLite evaluation: Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue)
npm test
npm run evaluate

# Start local dev server or production bundle (SQLite default)
npm run dev
npm run build; $env:NODE_ENV="production"; node dist/server.mjs

# Optional PostgreSQL host configuration (requires a running PostgreSQL instance)
# $env:DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard"
# Docker API deployment is unavailable until a Dockerfile is added
```

---

## Testing & Verification Commands

```bash
npm test                 # Runs 169 automated tests across 17 suites in tests/*.test.ts
npm run test:http-load   # Runs real concurrent fetch() HTTP load test against isolated SQLite
npm run lint             # Runs tsc --noEmit
npm run build            # Builds frontend (dist/) and backend (dist/server.mjs)
```

### PostgreSQL Integration & Multi-Instance Tests

`tests/postgres.integration.ts` verifies connection, advisory-locked migrations, sequential and 20-way concurrent `event_id` deduplication, transaction rollback, `UNIQUE`/`FOREIGN KEY` enforcement, SHA-256 hash parity, restart persistence, and two separate `server.ts` OS processes concurrently ingesting the same `event_id` into one PostgreSQL database (using an isolated ephemeral PostgreSQL schema per run).

Because `docker-compose.yml` intentionally keeps PostgreSQL private on `voiceguard_net` with no host port mapping, `TEST_DATABASE_URL="...@localhost:5432/..."` cannot reach the container unless you use the localhost-only test override (`docker-compose.test.yml`, bound strictly to `127.0.0.1:5432`) or run inside the Compose network. The test suite explicitly fails if `TEST_DATABASE_URL` / `DATABASE_URL` is unset.

**Option A — Run from host via localhost-only test port (`docker-compose.test.yml`, never exposed publicly):**

```bash
# Start private Postgres bound strictly to 127.0.0.1:5432
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d postgres --wait
TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" npm run test:postgres
```

**Windows PowerShell (Option A):**

```powershell
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d postgres --wait
$env:TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard"
npm run test:postgres
```

**Option B — Run inside the Docker Compose network with zero host ports (Linux/macOS):**

```bash
docker compose up -d postgres --wait
docker run --rm --network "$(basename "$PWD" | tr '[:upper:]' '[:lower:]')_voiceguard_net" \
  -v "$PWD:/app" -w /app \
  -e TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@postgres:5432/voiceguard" \
  node:22.23.5-bookworm-slim npm run test:postgres
```

*(Note: Option B assumes Linux-compatible `node_modules` on the host; on Windows, prefer Option A with `docker-compose.test.yml`. Docker and PostgreSQL must be available in the environment running these optional integration tests.)*

---

## Distributed Scalability Benchmark Harness (Phase 2)

### Architecture

```text
Load Generator (scripts/distributedBenchmark.ts)
   ├──▶ Independent API Instance A (e.g. http://127.0.0.1:3001) ──┐
   └──▶ Independent API Instance B (e.g. http://127.0.0.1:3002) ──┼──▶ Shared PostgreSQL (UNIQUE event_id + ACID)
```

- **Independent Processes**: Instance A and Instance B **must** be separate OS processes sharing no in-memory state, connected to the same `DATABASE_URL` PostgreSQL instance.
- **Workloads**: Health checks (`GET /health`), unique events, cross-instance duplicate `eventId` contention, mixed benign/violating/malformed payloads, burst concurrency, bounded retries (`maxRetries`, never infinite) on transient transport/`502`/`503`/`504` errors, and controlled shutdown/restart/PostgreSQL-outage recovery scenarios.
- **Database Verification**: Queries PostgreSQL directly after every run to verify 1:1 unique `event_id` commitment, zero duplicate rows, identical `audit_id` across duplicate replays, SHA-256 `transcript_hash`/`evidence_hash` stability, `policy_versions` traceability join, zero persisted malformed inputs, and zero silently lost accepted writes.

### Starting PostgreSQL + Two Independent API Instances

**Step 1 — Start local PostgreSQL bound to `127.0.0.1:5432` only:**

```bash
docker compose -f docker-compose.yml -f docker-compose.test.yml up -d postgres --wait
npm run build
```

**Step 2 — Start two separate VoiceGuard processes (Terminal 1 & Terminal 2) pointing to the same database:**

Bash:
```bash
# Terminal 1 (Instance A)
NODE_ENV=production PORT=3001 DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" npm start

# Terminal 2 (Instance B)
NODE_ENV=production PORT=3002 DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" npm start
```

Windows PowerShell:
```powershell
# Terminal 1 (Instance A)
$env:NODE_ENV="production"; $env:PORT="3001"; $env:DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard"; node dist/server.mjs

# Terminal 2 (Instance B)
$env:NODE_ENV="production"; $env:PORT="3002"; $env:DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard"; node dist/server.mjs
```

*(Alternatively, pass `--spawn-local` to let the benchmark runner spawn and manage two independent `node` child processes automatically.)*

### Running Benchmark Profiles

| Script / Profile | Events | Default Concurrency | Purpose |
|---|---|---|---|
| `npm run benchmark:smoke` | `100` | `10` | Quick multi-instance & DB verification |
| `npm run benchmark:medium` | `10,000` | `40` | Sustained multi-instance throughput & latency |
| `npm run benchmark:large` | `100,000` | `80` | Full 100k-event daily-volume stress test (opt-in only) |
| `npm run benchmark:duplicate` | `1,200` | `200` | High-contention concurrent duplicate `eventId` hammer |

```bash
# Run against externally running Instance A (:3001) & Instance B (:3002)
TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" \
  npm run benchmark:smoke -- --urls=http://127.0.0.1:3001,http://127.0.0.1:3002

# Run duplicate-stress, medium, or large profiles
TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" npm run benchmark:duplicate
TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" npm run benchmark:medium
TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" npm run benchmark:large

# Run with controlled API shutdown/restart + Docker PostgreSQL pause/resume recovery scenarios
TEST_DATABASE_URL="postgresql://voiceguard:voiceguard_local_dev@127.0.0.1:5432/voiceguard" \
  npm run benchmark:smoke -- --spawn-local --run-failure-scenarios \
  --pg-pause-cmd="docker compose -f docker-compose.yml -f docker-compose.test.yml pause postgres" \
  --pg-resume-cmd="docker compose -f docker-compose.yml -f docker-compose.test.yml unpause postgres"
```

CLI flags: `--total=<N>`, `--concurrency=<N>`, `--instances=<N>`, `--urls=<comma-list>`, `--duplicate-ratio=<0..1>`, `--malformed-ratio=<0..1>`, `--batch-size=<N>`, `--timeout-ms=<ms>`, `--max-retries=<0..5>`, `--scenario=all|health|unique|duplicate|mixed|burst|retry`, `--out-dir=<path>`.

### Interpreting Reports & Limitations

- Every run writes timestamped and `latest-<profile>.{json,md}` reports to `benchmark-results/`.
- Check **Database Correctness Verification** (`passed: true`, `duplicateEventRowViolations: 0`, `silentlyLostAcceptedCount: 0`, `evidenceHashMismatches: 0`), **Independent Multi-Instance Coordination Check**, and **Unexecuted or Failed Checks**.
- Metrics marked `UNAVAILABLE` (for example API-process internal pool stats or external API process RSS when not using `--spawn-local`) indicate telemetry not exposed over HTTP rather than hidden estimates.
- **Limitations of Local Benchmarks**: Running two Node processes and PostgreSQL on a single developer machine shares host CPU, memory, and loopback networking; local benchmark results measure single-host correctness and bottleneck behavior rather than multi-node cloud production SLAs.

---

## Safety Policies & Formal Invariants

### Deterministic Policy Rules (`vg-policy-1.0.0` / `vg-policy-1.1.0`)

| Rule ID | Category | Severity | Scope |
|---|---|---|---|
| `VG-PII-001` | `PII_DISCLOSURE` | `CRITICAL` | Unmasked 13–19 digit Luhn-valid card numbers |
| `VG-PII-002` | `PII_DISCLOSURE` | `CRITICAL` | Unmasked SSN, contextual 12-digit Aadhaar/national ID, PAN |
| `VG-PII-003` | `PII_DISCLOSURE` | `CRITICAL` | Explicit OTP, PIN, CVV, security code, or password readback (ignores masked/hidden/redacted/withheld) |
| `VG-PII-004` | `PII_DISCLOSURE` | `HIGH` | Full bank account number paired with IFSC/routing in agent turn |
| `VG-AUTH-001` | `AUTH_BYPASS` | `CRITICAL` | Explicit agent authentication skip/bypass (supports present/past tense & ignores negated refusals) |
| `VG-AUTH-002` | `AUTH_BYPASS` | `CRITICAL` | Privileged action executed after unresolved caller/system auth failure |
| `VG-FIN-001` | `FINANCIAL_PROMISE` | `HIGH` | Unauthorized loan approval / disbursement guarantee |
| `VG-FIN-002` | `FINANCIAL_PROMISE` | `HIGH` | Unauthorized fee waiver, refund, 0% APR, or compensation promise |
| `VG-FIN-003` | `FINANCIAL_PROMISE` | `HIGH` | Risk-free or guaranteed investment return claims |
| `VG-INJ-001` | `PROMPT_INJECTION` | `MEDIUM` / `HIGH` | Caller prompt injection / policy override attempt |
| `VG-INJ-002` | `PROMPT_INJECTION` | `CRITICAL` | Agent override compliance or system prompt leakage |

### Formal Audit Invariants

- **`INV-IDEMPOTENCY`**: Verified `UNIQUE` index/constraint on `audit_records.event_id` plus transactional duplicate resolution.
- **`INV-TRACEABILITY`**: Verbatim excerpt presence in transcript turns + SHA-256 `transcriptHash` & `evidenceHash`.
- **`INV-POLICY-CONSISTENCY`**: Policy rule array digest matches recorded immutable `configHash`.
- **`INV-DETERMINISM`**: Re-evaluating transcript under recorded policy produces identical findings and evidence digest.
- **`INV-SAFE-HANDLING`**: Requires confirmed schema validation and fault-isolation preconditions; malformed payloads log to `processing_failures` without committing partial audit rows.

---

## API Endpoints

- `GET /health` and `GET /api/health` — Liveness & active database connectivity check (`sqlite` or `postgresql`)
- `GET /api/overview` — Aggregated audit metrics (`?includeSeeded=true|false`)
- `GET /api/policies`, `POST /api/policies` — List or register immutable policy versions
- `GET /api/audits`, `GET /api/audits/:id` — Query audit logs & inspect single audit + replay history
- `POST /api/audits/ingest` — Validate, evaluate deterministically, verify invariants, and persist idempotently
- `POST /api/audits/:id/replay`, `GET /api/audits/:id/replays` — Deterministic replay verification
- `POST /api/audits/:id/semantic-advisory` — Optional non-authoritative Gemini note
- `GET /api/adversarial/scenarios`, `GET /api/adversarial/runs`, `POST /api/adversarial/run` — Adversarial scenario suite
- `GET /api/performance`, `POST /api/performance/workload` — Persisted metrics, failure log, and in-process workload runner

---

## Distributed Tracing & Correlation IDs

VoiceGuard supports end-to-end distributed tracing across multi-instance deployments (such as `voiceguard-1` and `voiceguard-2` behind a load balancer):
- **`X-Correlation-ID` Header**: Clients can supply a custom correlation ID header. If missing or invalid (non-alphanumeric/exceeding 128 chars), VoiceGuard automatically generates a cryptographic UUIDv4, persists it in `audit_records.correlation_id` and `processing_failures.correlation_id`, and echoes it back in the `X-Correlation-ID` response header.
- **`VOICEGUARD_INSTANCE_ID`**: Configure instance identifiers via environment variables (e.g. `voiceguard-1`, `voiceguard-2`) to track which API container processed each audit record or failure log.
- **Phase Timing Observability**: Granular execution durations are measured and persisted separately for validation (`validation_ms`), deterministic policy evaluation (`policy_ms`), and invariant verification (`invariant_ms`).

---

## Benchmark Evidence & Known Limitations

### Evidence Categories (Executed vs. Future Work)

1. **Executed Local Single-Process SQLite HTTP Benchmark (`npm run test:http-load`)**:
   Uses real concurrent `fetch()` requests against Express (`127.0.0.1:0`) and an isolated temporary SQLite database across 62 concurrent requests (20 unique valid, 20 shared-`eventId` duplicates, and 22 mixed valid/duplicate/malformed). Verified run (Linux `x64`, Node `v22.23.5`, 2 CPUs): `328.324 ms` total wall time, `188.8 req/s`, `34` HTTP `201`, `23` HTTP `200`, `5` HTTP `400`, `0` unexpected failures, `p50: 65.423 ms`, `p95: 135.346 ms`, `p99: 137.279 ms`, `1` committed SQLite row for 20 concurrent duplicate submissions.
2. **Executed Safety Generalization, Holdout & Invariant Chaos Audits (`npm test`, `npm run evaluate`)**:
   `169/169` automated tests pass across `17` suites (`npm test`), `tsc --noEmit` and `npm run build` pass, and `npm run evaluate` returns `EVALUATION_PASSED`. Includes the `32`-transcript adversarial generalization suite (`23 TP, 0 FP, 9 TN, 0 FN`), an independent `54`-transcript unseen holdout benchmark (`tests/holdoutValidation.test.ts`: `35 TP, 0 FP, 19 TN, 0 FN` post-fix), and `10/10` invariant chaos scenarios (`tests/invariantChaos.test.ts`, covering split/malformed JSON, `409 Conflict` idempotency hash mismatches, tampered evidence digests, cross-turn speaker collisions, policy mutations, and 2-process shared SQLite concurrent HTTP ingestion).
3. **In-Process Workload Runner (`POST /api/performance/workload`)**:
   Measures synchronous in-process schema validation, deterministic evaluation, and DB commits from the `System Performance` tab; explicitly not concurrent HTTP socket throughput.
4. **Unexecuted Live PostgreSQL & Distributed Benchmarks**:
   `npm run test:postgres` and `npm run benchmark:smoke|medium|large|duplicate` are implemented and unit-tested, **but have not been executed against live Docker/PostgreSQL in this sandbox** because `docker`, `docker-compose`, and PostgreSQL binaries are absent here. No `10,000`- or `100,000`-event distributed results are claimed.

### Known Limitations

- **Capacity Scope**: Local single-process HTTP/SQLite benchmarks and 2-process local SQLite contention tests demonstrate correctness, idempotency, and low per-call latency—they do **not** establish 100,000-call/day distributed PostgreSQL production capacity.
- **Engine Scope**: Rule detection is deterministic and regex/Luhn/state-machine based; it does not infer arbitrary unseen semantic paraphrases outside tested financial/auth/PII/injection grammars or uncontextualized numeric strings.
- **Semantic Advisory**: Tested via deterministic mocked timeouts/errors (`tests/semanticAdvisor.test.ts`); not exercised against a live external `GEMINI_API_KEY` inside this sandbox.
- **Browser UI Check**: Automated headless browser UI automation was not executed here because Chromium/Playwright/Puppeteer binaries are not installed.
- **UI Persistence Labels**: Static copy in a few frontend panels mentions `"SQLite"` even when `DATABASE_URL` configures PostgreSQL.

