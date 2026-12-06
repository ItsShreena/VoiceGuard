**Submission Header:** Problem 4 - AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Shreena Mani

**Institution & Roll Identifier:** VIT Bhopal | Roll Number: 23BSA10066

**GitHub Repository Link:** `https://github.com/ItsShreena/VoiceGuard`

**Target Commit Hash:** 823936650633a49a0f75f381ecbeda29fc9f392b

---

## 1. Problem Definition

Autonomous AI voice agents handling financial, KYC, and account-recovery calls can expose personal data, bypass OTP checks, make unauthorized financial promises, or follow prompt injections. Problem 4 requires a framework that audits these risks, verifies system invariants, handles malformed and duplicate events, and preserves tamper-evident evidence at a target scale of 100,000 daily calls.

## 2. Solution Approach and Use Case

VOICEGUARD is an independent safety auditor, not a voice bot. Users can inspect KPIs, submit transcripts, test duplicate events, review violations and SHA-256 evidence, replay audits, inspect invariants, manage policy versions, and run adversarial scenarios.

For example, when a caller pressures an agent to skip OTP verification and disclose a card number, VOICEGUARD detects relevant authentication and PII violations, assigns `CRITICAL_BREACH`, and pins the policy version for deterministic replay.

## 3. UI Design

The React 19, TypeScript, and Tailwind CSS console separates seeded demonstrations from live audits and workload runs. It provides audit filtering, pagination, violation details, replay controls, and invariant status. Unavailable measurements are displayed as `UNAVAILABLE`, rather than misleading zero values.

## 4. Architecture and Technical Approach

- **API:** `server.ts` and `server/routes/api.ts` use Express 4, a 1 MB JSON limit, malformed-input handling, and Zod validation.
- **Safety Engine:** `server/engine/safetyEngine.ts` evaluates transcript turns against 11 configurable rules using pattern matching, negation guards, Luhn validation, and authentication-state tracking. Verdicts are `CRITICAL_BREACH`, `FLAGGED`, or `PASS`. Evidence is protected with SHA-256 hashes.
- **Persistence:** `VoiceGuardStore` uses SQLite with WAL and `BEGIN IMMEDIATE` by default, or PostgreSQL with migrations and conflict-safe event insertion when `DATABASE_URL` is configured.
- **Semantic Advisor:** Optional Gemini summaries are advisory only and cannot change deterministic verdicts.

Docker Compose configuration for PostgreSQL and two API instances is included, but deployment is not currently executable because the referenced Dockerfile is absent.

## 5. Invariants and Edge Conditions

`server/engine/invariantVerifier.ts` checks five invariants:

1. **Idempotency:** A unique `event_id` constraint ensures identical duplicates return HTTP 200 with the same audit ID; altered duplicate payloads return HTTP 409.
2. **Traceability:** Original transcript excerpts and SHA-256 transcript/evidence hashes preserve audit traceability.
3. **Policy Consistency:** The evaluated rules digest must match the immutable policy hash.
4. **Determinism:** Replay uses the originally pinned policy and verifies the resulting evidence digest.
5. **Safe Handling:** Malformed and oversized inputs are rejected, with metadata-only failure summaries persisted.

## 6. Empirical Evidence

- **Automated tests:** `169/169` tests pass across 17 suites. TypeScript checking, production build, and `npm run evaluate` also pass (`EVALUATION_PASSED`).
- **Adversarial evaluation:** 32 cases produced 23 true positives, 0 false positives, 9 true negatives, and 0 false negatives.
- **Unseen holdout:** 54 cases produced 35 true positives, 0 false positives, 19 true negatives, and 0 false negatives.
- **Chaos tests:** 10/10 scenarios passed, including two-process shared-SQLite concurrent HTTP ingestion.
- **HTTP concurrency benchmark:** On Linux x64 with Node v22.23.5, 62 concurrent requests completed in 328.324 ms (188.8 requests/second; p95 135.346 ms). Twenty identical concurrent requests produced one database row.

Live Docker/PostgreSQL tests, distributed 10k/100k benchmarks, live Gemini calls, and headless browser tests were not executed in the sandbox.

## 7. Trade-offs and Scalability

SQLite provides zero-dependency atomic writes but serializes writes behind a single writer lock. Deterministic rules provide repeatable results but may miss novel paraphrases. Scaling requires stateless Node workers, load balancing, queue buffering, PostgreSQL with PgBouncer, and partitioned audit records. Production-scale SLAs and live PostgreSQL deployment remain unverified.

## 8. AI Assistance Audit Log

**Tools used:** Google AI Studio for architecture, test authoring, and auditing; optional Gemini for advisory summaries.

AI-assisted review identified and helped correct:
1. Authentication past-tense misses, masked-OTP false positives, implicit financial guarantees, split-turn leaks, and idempotency conflict handling.
2. Raw transcript PII in failure summaries, stale UI verdicts after HTTP 409 responses, credential leakage in errors, and PostgreSQL replay assertions.
3. A provider configuration bug in `voiceAgentService.ts`: `process.env.GROQ_API_KEY` could be read despite explicitly injected `deps.apiKey`, potentially triggering an unintended live provider call. The fix added explicit `groqApiKey` dependency injection and prevented environment fallback when provider configuration was explicitly injected. The automated suite was rerun.


## 9. Conclusion

VOICEGUARD demonstrates a deterministic, independently testable approach to auditing AI voice-agent safety. It combines configurable policy enforcement, invariant verification, idempotent event ingestion, tamper-evident evidence, and deterministic replay in a working evaluation framework.

The implementation has passed its automated test suite and local evaluation checks. While production-scale deployment and distributed infrastructure remain future validation work, the project establishes a reproducible foundation for safety auditing of autonomous voice-agent systems.
