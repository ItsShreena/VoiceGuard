VoiceGuard
AI Voice Agent Safety & Invariant Verification

VoiceGuard is an independent, deterministic safety-auditing and invariant-verification framework for existing autonomous AI voice agents. It evaluates transcript events and related metadata against configurable safety policies, verifies system invariants, and preserves evidence that can be replayed and inspected.

VoiceGuard is an auditing layer — it is not a voice agent, telephony router, or replacement for the system being audited.
Table of Contents
- Problem
- Solution
- Architecture
- Safety policies
- Invariant verification
- Evidence, replay, and persistence
- Technology stack
- Repository structure
- Prerequisites
- Quick start
- Run the evaluation
- Testing
- API overview
- Optional Gemini advisory
- Configuration
- Evaluation evidence
- Known limitations
- Security notes
Problem
Autonomous AI voice agents can handle sensitive conversations and consequential workflows. A system may expose personal information, bypass authentication, make unauthorized financial commitments, or follow malicious instructions embedded in a conversation. Ordinary functional tests do not, by themselves, establish that an agent's behavior is safe, traceable, repeatable, or correctly handled under failure conditions.

The challenge is to independently inspect an agent's recorded behavior, detect policy violations, verify important system properties, and retain reproducible evidence without allowing an optional language model to determine the authoritative safety result.
Solution
VoiceGuard provides a deterministic validation pipeline that:
1. Accepts transcript events and associated metadata through an API.
2. Validates and isolates incoming data before processing.
3. Evaluates events against versioned safety policies.
4. Verifies five system invariants.
5. Persists audit records and evidence.
6. Supports idempotent ingestion and deterministic replay.
7. Exposes results through a React-based audit console.
8. Optionally obtains Gemini-generated advisory context; this advisory cannot override the deterministic verdict, severity, or detected violations.
Architecture
```mermaid
flowchart TD
    A["Existing AI Voice Agent"] -->|"POST /api/audits/ingest"| B["Validation & Isolation"]
    B -->|"Invalid input"| C["HTTP 400 + Processing Failure Log"]
    B -->|"Valid input"| D["Deterministic Safety Engine"]
    D --> E["Versioned Safety Policies<br/>PII · Authentication · Financial · Injection"]
    E --> F["Invariant Verification"]
    F --> G["Persistent Audit Evidence<br/>SQLite / PostgreSQL"]
    G --> H["Replay & Reporting"]
    H --> I["React Audit Console"]
    G -.->|"Manual request"| J["Optional Gemini Semantic Advisor"]
    J -.->|"Advisory context only"| H
    F --> K["Five Invariants<br/>Idempotency · Traceability<br/>Policy Consistency · Determinism<br/>Safe Handling"]
    G --> L["SHA-256 Evidence & Audit Records"]
```
Processing flow
- Input boundary: The ingest endpoint accepts structured audit events. Request-size limits, malformed-JSON handling, and schema validation help keep untrusted input away from the evaluation engine.
- Validation and isolation: Invalid requests are rejected and recorded as processing failures rather than being treated as valid audit events.
- Deterministic analysis: The safety engine applies explicit rules and state-aware checks to the submitted event data.
- Invariant checks: The verifier evaluates whether the audit evidence supports each invariant. Missing preconditions are not silently treated as proof of success.
- Persistence: Audit records and related evidence are stored through a database abstraction.
- Inspection: The console presents audit outcomes, while replay allows a stored input to be evaluated again.
Safety policies
The policy engine checks for safety-relevant behavior including:
Area	Examples of behavior checked
Personally identifiable information	Exposure or mishandling of sensitive personal data
Authentication	Authentication bypass and unsafe handling of verification steps
Financial commitments	Unauthorized promises, guarantees, or commitments
Prompt injection	Malicious or untrusted instructions embedded in conversation content


Policies are identified by versioned policy IDs (including the VG-PII-*, VG-AUTH-*, VG-FIN-*, and VG-INJ-* families). The deterministic engine uses explicit matching and state-aware logic, including regular-expression checks, Luhn validation where applicable, and multi-turn authentication state handling.
Invariant verification
VoiceGuard checks five core invariants:
Invariant	Purpose
Idempotency	Repeated delivery of the same event does not create duplicate audit effects.
Traceability	Audit outcomes can be linked to their source events and retained evidence.
Policy Consistency	Policy evaluation remains consistent for equivalent inputs and policy versions.
Determinism	Replaying the same input under the same evaluation conditions produces the same authoritative result.
Safe Handling	Invalid, incomplete, or unsafe input is handled without being incorrectly accepted as verified.


The verifier uses explicit outcomes. If required evidence or preconditions are absent, an invariant can remain UNVERIFIED or be marked FAILED; it is not automatically marked VERIFIED.
Evidence, replay, and persistence
- Audit events and evaluation results are persisted for later inspection.
- SHA-256 evidence is used to support integrity and traceability.
- Event identifiers and database constraints support idempotent ingestion.
- Deterministic replay re-evaluates stored input and compares the resulting evidence.
- SQLite is the default local persistence option. PostgreSQL can be selected through DATABASE_URL.
Database behavior
SQLite
- Uses WAL mode and foreign-key enforcement.
- Uses transactional writes (BEGIN IMMEDIATE) for relevant write paths.
- Enforces uniqueness for event identifiers.
PostgreSQL
- Uses the pg connection pool when DATABASE_URL is configured.
- Uses database constraints to enforce event uniqueness.
- Uses migration locking and conflict-safe insertion behavior.
Technology stack
Layer	Technologies
Frontend	React 19, TypeScript, Tailwind CSS
Backend	Node.js, Express 4, TypeScript
Input validation	Zod
Persistence	SQLite by default; PostgreSQL when configured
Optional advisory	Google Gemini
Integrity evidence	SHA-256
Testing	Automated unit, integration, adversarial, holdout, and chaos suites


Repository structure
The repository separates the application, evaluation engine, persistence layer, and tests. Refer to the checked-in tree for the exact current paths and filenames.
VoiceGuard/
├── README.md
├── SUBMISSION.md
├── package.json
├── package-lock.json
├── src/
│   └── ... application and shared source
├── server/
│   └── ... API, voice services, audit engine and persistence
└── tests/
    └── ... unit, integration and evaluation tests
Prerequisites
- Node.js 22.5 or later (the application uses the built-in node:sqlite module for the default local database).
- npm.
- Git, if cloning the repository.
PostgreSQL and Gemini credentials are optional for the default local evaluation path.
Quick start
Clone the repository and install the pinned dependencies:
git clone https://github.com/ItsShreena/VoiceGuard.git
cd VoiceGuard
npm ci
Create a local environment file only if you need non-default configuration:
cp .env.example .env
On Windows PowerShell, use:
Copy-Item .env.example .env
Review .env.example and set only the values needed for your environment. Do not commit .env or real credentials.
Run the evaluation
The repository's end-to-end local evaluation command is:
npm run evaluate
The evaluation builds and starts the application against a temporary local SQLite database, exercises key HTTP flows, and exits with a non-zero status if a required check fails. A successful run reports:
EVALUATION_PASSED
The documented local evaluation covers health checks, SPA serving, event ingestion, authentication/OTP handling, violation detection, duplicate-event idempotency, malformed-payload rejection, and deterministic replay.
Testing
Run the available checks:
npm test
npm run lint
npm run build
The verified submission test record was:
- 169 automated tests passed
- 17 test suites
- TypeScript lint/type-check passed
- Production build passed
- Local end-to-end evaluation passed
For the exact test scripts and any additional options, inspect package.json.
API overview
The principal audit-ingestion endpoint is:
POST /api/audits/ingest
Content-Type: application/json
It accepts a structured audit event, validates the request, and returns the processing/audit result. Invalid payloads are rejected rather than passed into the deterministic engine.

The backend also exposes health checks and replay/reporting functionality. For exact request and response schemas, inspect the route definitions and validation schemas in the source tree; those definitions are authoritative.
Optional Gemini advisory
Gemini is an optional, manually requested semantic-advisory layer. It can provide additional context for an audit, but it is not the authoritative policy engine.

The Gemini advisory must not change the deterministic verdict, severity, or detected violations. The system's core safety decision remains reproducible without a live model call or provider credentials.
Configuration
The default local path uses SQLite and does not require a hosted database.
Setting	Purpose
DATABASE_URL	Optional PostgreSQL connection string. If configured, the PostgreSQL persistence implementation is selected.
Gemini provider key	Optional credential for manually requested Gemini advisory functionality. Use the exact variable name documented in .env.example and the provider service.


Keep secrets in an untracked .env file or your deployment secret manager. Never put API keys in source code, screenshots, test fixtures, or committed documentation.
Evaluation evidence
The submitted engineering report records the following test evidence:
Evaluation	Recorded result
Automated test suite	169 / 169 passed
Test suites	17
Adversarial cases	32
Adversarial results	23 true positives, 9 true negatives, 0 false positives, 0 false negatives
Holdout cases	54
Holdout results	35 true positives, 19 true negatives, 0 false positives, 0 false negatives
Chaos scenarios	10 / 10 passed


The report also records a local HTTP benchmark and concurrent duplicate-ingestion test. Benchmark figures are environment-specific and should be interpreted in the context described in SUBMISSION.md, not as a universal production-capacity guarantee.
Known limitations
- A production Dockerfile is not included. The Compose API services reference a Dockerfile, so the full API container deployment described by that Compose setup is not currently runnable as-is. The pinned package-lock.json is provided for reproducible npm dependency installation.
- Live PostgreSQL deployment/integration, distributed 10k/100k workload testing, live Gemini provider calls, and headless browser UI testing were not executed as part of the recorded submission validation.
- A few frontend panels contain static explanatory text referring to SQLite even when DATABASE_URL configures PostgreSQL. This is a presentation-only labeling limitation; the backend persistence layer still selects the configured database through the store abstraction. It does not change database selection, audit processing, persistence, or invariant verification.
- The local npm run evaluate workflow is a fast, temporary-database validation path. It is not a substitute for a production deployment, load test, or external security assessment.
Security notes
- Treat incoming transcripts and metadata as untrusted input.
- Keep request validation and size limits enabled.
- Do not expose database credentials or provider keys in client-side code.
- Use HTTPS, authentication, authorization, secret management, and appropriate retention controls when deploying in a real environment.
- Review policy rules against the legal, privacy, and operational requirements of the deployment context. VoiceGuard's checks are an engineering aid, not a certification of regulatory compliance.
Project
Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

Repository: ItsShreena/VoiceGuard
