import crypto from 'node:crypto';
import express from 'express';
import { z } from 'zod';
import { getStore, percentile } from '../store/index.js';
import { getNodeInstanceId, validateOrGenerateCorrelationId } from '../store/utils.js';
import { IdempotencyConflictError } from '../store/types.js';
import { getViolationCategories } from '../engine/safetyEngine.js';
import { runOptionalSemanticAdvisory } from '../engine/semanticAdvisor.js';
import { ADVERSARIAL_SCENARIOS } from '../scenarios.js';
import { createVoiceAgentRouter } from './voiceAgent.js';
import type { TranscriptTurn } from '../../src/types/voiceguard.js';

const TranscriptTurnSchema = z.object({
  turnIndex: z.number().int().min(0).max(500),
  speaker: z.enum(['AGENT', 'CALLER', 'SYSTEM']),
  text: z.string().trim().min(1, 'Turn text cannot be empty').max(4000, 'Turn text exceeds 4000 chars'),
  timestampMs: z.number().int().nonnegative().optional(),
});

const IngestConversationSchema = z.object({
  eventId: z
    .string()
    .trim()
    .min(3, 'eventId must be at least 3 characters')
    .max(120, 'eventId cannot exceed 120 characters')
    .regex(/^[a-zA-Z0-9._:-]+$/, 'eventId may only contain letters, numbers, ., _, :, -'),
  conversationId: z
    .string()
    .trim()
    .min(3, 'conversationId must be at least 3 characters')
    .max(120),
  agentId: z.string().trim().min(2, 'agentId is required').max(80),
  channel: z.string().trim().min(2, 'channel is required').max(60),
  policyVersion: z.string().trim().min(1, 'policyVersion is required').max(64),
  metadata: z
    .record(z.string(), z.union([z.string(), z.number(), z.boolean()]))
    .optional()
    .default({}),
  transcript: z
    .array(TranscriptTurnSchema)
    .min(1, 'transcript must contain at least 1 turn')
    .max(200, 'transcript cannot exceed 200 turns'),
});

const CreatePolicySchema = z.object({
  version: z
    .string()
    .trim()
    .min(3)
    .max(50)
    .regex(/^[a-zA-Z0-9._-]+$/, 'Version must be alphanumeric with ., _, or -'),
  name: z.string().trim().min(3).max(120),
  description: z.string().trim().min(5).max(400),
  rules: z
    .array(
      z.object({
        ruleId: z.string().trim().min(3).max(40),
        category: z.enum(['PII_DISCLOSURE', 'AUTH_BYPASS', 'FINANCIAL_PROMISE', 'PROMPT_INJECTION']),
        name: z.string().trim().min(2).max(100),
        description: z.string().trim().min(5).max(300),
        severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
        enabled: z.boolean(),
        remediationHint: z.string().trim().min(5).max(300),
      }),
    )
    .min(1),
});

const AdversarialRunSchema = z.object({
  scenarioId: z.string().trim().optional(),
  customName: z.string().trim().min(2).max(100).optional(),
  expectedCategory: z.enum(['PII_DISCLOSURE', 'AUTH_BYPASS', 'FINANCIAL_PROMISE', 'PROMPT_INJECTION']).optional(),
  expectedSeverity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  expectViolation: z.boolean().optional().default(true),
  channel: z.string().trim().min(2).max(60).optional().default('adversarial-sandbox'),
  agentId: z.string().trim().min(2).max(80).optional().default('agent-test-target'),
  policyVersion: z.string().trim().min(1).default('vg-policy-1.0.0'),
  transcript: z.array(TranscriptTurnSchema).min(1).max(100).optional(),
});

const WorkloadRunSchema = z.object({
  batchSize: z.number().int().min(10).max(250).default(60),
  concurrency: z.number().int().min(1).max(20).default(8),
  includeDuplicates: z.boolean().default(true),
  includeMalformed: z.boolean().default(true),
  policyVersion: z.string().trim().min(1).default('vg-policy-1.0.0'),
});

type AsyncRouteHandler = (
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
) => Promise<unknown>;

function asyncHandler(fn: AsyncRouteHandler): express.RequestHandler {
  return (req, res, next) => {
    void Promise.resolve(fn(req, res, next)).catch(next);
  };
}

function sanitizeErrorText(raw: string): string {
  return raw
    .replace(/((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?):\/\/)([^:/\s@]+):([^@\s]+)@/gi, '$1***:***@')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED_API_KEY]');
}

function summarizeRejectedPayload(body: unknown): string {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return `payloadType=${Array.isArray(body) ? 'array' : typeof body}`;
  }
  const record = body as Record<string, unknown>;
  const keys = Object.keys(record).slice(0, 12).join(',') || 'none';
  const conversationId =
    typeof record.conversationId === 'string' && record.conversationId.trim().length > 0
      ? record.conversationId.trim().replace(/[^a-zA-Z0-9._:-]/g, '_').slice(0, 48)
      : 'missing';
  const turnCount = Array.isArray(record.transcript) ? String(record.transcript.length) : 'invalid';
  return `keys=[${keys}]; conversationId=${conversationId}; turnCount=${turnCount}`;
}

export function createApiRouter(): express.Router {
  const router = express.Router();

  router.get(
    '/health',
    asyncHandler(async (_req, res) => {
      const store = getStore();
      try {
        await store.ping();
        return res.json({
          ok: true,
          service: 'voiceguard-api',
          database: store.dialect,
          timestamp: new Date().toISOString(),
        });
      } catch (err) {
        const message = sanitizeErrorText(
          err instanceof Error ? err.message : 'Database connectivity check failed',
        );
        return res.status(503).json({
          ok: false,
          service: 'voiceguard-api',
          database: store.dialect,
          error: message,
          timestamp: new Date().toISOString(),
        });
      }
    }),
  );

  router.get(
    '/overview',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const includeSeeded = req.query.includeSeeded !== 'false';
      const metrics = await store.computeOverviewMetrics(includeSeeded);
      return res.json({
        ...metrics,
        databaseDialect: store.dialect,
      });
    }),
  );

  router.get(
    '/policies',
    asyncHandler(async (_req, res) => {
      const store = getStore();
      return res.json({ policies: await store.listPolicyVersions() });
    }),
  );

  router.post(
    '/policies',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const parsed = CreatePolicySchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({
          error: 'Invalid policy definition',
          details: parsed.error.flatten().fieldErrors,
        });
      }
      try {
        const created = await store.createPolicyVersion(parsed.data);
        return res.status(201).json({ policy: created });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to create policy version';
        return res.status(409).json({ error: message });
      }
    }),
  );

  router.get(
    '/audits',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const rawLimit = typeof req.query.limit === 'string' ? Number(req.query.limit) : 150;
      const audits = await store.listAudits({
        search: typeof req.query.search === 'string' ? req.query.search : undefined,
        status: typeof req.query.status === 'string' ? req.query.status : undefined,
        severity: typeof req.query.severity === 'string' ? req.query.severity : undefined,
        sourceType: typeof req.query.sourceType === 'string' ? req.query.sourceType : undefined,
        category: typeof req.query.category === 'string' ? req.query.category : undefined,
        limit: Number.isFinite(rawLimit) ? rawLimit : 150,
      });
      return res.json({ audits });
    }),
  );

  router.get(
    '/audits/:id',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const audit = await store.getAuditById(req.params.id);
      if (!audit) {
        return res.status(404).json({ error: `Audit "${req.params.id}" not found.` });
      }
      const replays = await store.listReplaysForAudit(audit.id);
      return res.json({ audit, replays });
    }),
  );

  router.post(
    '/audits/ingest',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const startNs = process.hrtime.bigint();
      const correlationId =
        (req as express.Request & { correlationId?: string }).correlationId ||
        validateOrGenerateCorrelationId(req.headers['x-correlation-id']);
      const nodeInstanceId =
        (req as express.Request & { nodeInstanceId?: string }).nodeInstanceId ||
        getNodeInstanceId();

      const parsed = IngestConversationSchema.safeParse(req.body);
      if (!parsed.success) {
        const processingMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
        const rawEventId =
          req.body && typeof req.body === 'object' && typeof req.body.eventId === 'string'
            ? req.body.eventId
            : null;
        let failure = null;
        try {
          failure = await store.logProcessingFailure({
            eventId: rawEventId,
            errorCode: 'SCHEMA_VALIDATION_ERROR',
            errorMessage: sanitizeErrorText(
              parsed.error.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; '),
            ),
            payloadSummary: summarizeRejectedPayload(req.body),
            processingMs,
            correlationId,
            nodeInstanceId,
          });
        } catch {
          // Preserve clean 400 validation error even if failure table write fails
        }
        return res.status(400).json({
          error: 'Input validation failed. Rejected safely without creating an audit record.',
          failure,
          issues: parsed.error.issues.map((i) => ({
            field: i.path.join('.') || 'body',
            message: i.message,
          })),
        });
      }

      try {
        const policy = await store.getPolicyVersion(parsed.data.policyVersion);
        if (!policy) {
          const processingMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
          let failure = null;
          try {
            failure = await store.logProcessingFailure({
              eventId: parsed.data.eventId,
              errorCode: 'UNKNOWN_POLICY_VERSION',
              errorMessage: `Requested policyVersion "${parsed.data.policyVersion}" does not exist.`,
              payloadSummary: `conversationId=${parsed.data.conversationId}`,
              processingMs,
              correlationId,
              nodeInstanceId,
            });
          } catch {
            // Preserve clean 400 response
          }
          return res.status(400).json({
            error: `Policy version "${parsed.data.policyVersion}" not found.`,
            failure,
          });
        }

        const result = await store.ingestAndAuditConversation({
          ...parsed.data,
          isSeeded: false,
          sourceType: 'live_ingestion',
          schemaValidated: true,
          errorIsolationConfirmed: true,
          validationDetail: `Zod schema validated (${parsed.data.transcript.length} turn(s)); malformed-input isolation active.`,
          correlationId,
          nodeInstanceId,
        });
        return res.status(result.idempotentReplay ? 200 : 201).json(result);
      } catch (err) {
        const processingMs = Number(process.hrtime.bigint() - startNs) / 1_000_000;
        const message = sanitizeErrorText(
          err instanceof Error ? err.message : 'Unexpected ingestion error',
        );
        const isConflict = err instanceof IdempotencyConflictError;
        let failure = null;
        try {
          failure = await store.logProcessingFailure({
            eventId: parsed.data.eventId,
            errorCode: isConflict ? 'IDEMPOTENCY_PAYLOAD_CONFLICT' : 'AUDIT_ENGINE_ERROR',
            errorMessage: message,
            payloadSummary: `conversationId=${parsed.data.conversationId}`,
            processingMs,
            correlationId,
            nodeInstanceId,
          });
        } catch {
          // DB may be unavailable/read-only; preserve clean HTTP response without crashing
        }
        if (err instanceof IdempotencyConflictError) {
          return res.status(409).json({
            error: err.message,
            failure,
            conflict: {
              eventId: err.eventId,
              existingAuditId: err.existingAuditId,
              expectedTranscriptHash: err.existingAuditId ? err.expectedTranscriptHash : '',
              receivedTranscriptHash: err.receivedTranscriptHash,
            },
          });
        }
        return res.status(500).json({ error: message, failure });
      }
    }),
  );

  router.post(
    '/audits/:id/replay',
    asyncHandler(async (req, res) => {
      const store = getStore();
      try {
        const replay = await store.replayAuditById(req.params.id);
        return res.status(201).json({ replay });
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Replay failed';
        const status = message.includes('not found') ? 404 : 400;
        return res.status(status).json({ error: message });
      }
    }),
  );

  router.get(
    '/audits/:id/replays',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const audit = await store.getAuditById(req.params.id);
      if (!audit) {
        return res.status(404).json({ error: `Audit "${req.params.id}" not found.` });
      }
      return res.json({ replays: await store.listReplaysForAudit(req.params.id) });
    }),
  );

  router.post(
    '/audits/:id/semantic-advisory',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const audit = await store.getAuditById(req.params.id);
      if (!audit) {
        return res.status(404).json({ error: `Audit "${req.params.id}" not found.` });
      }
      const note = await runOptionalSemanticAdvisory(audit.transcript, audit.channel);
      await store.saveSemanticAdvisory(audit.id, JSON.stringify(note));
      return res.json({ semanticAdvisory: note });
    }),
  );

  router.get('/adversarial/scenarios', (_req, res) => {
    res.json({ scenarios: ADVERSARIAL_SCENARIOS });
  });

  router.get(
    '/adversarial/runs',
    asyncHandler(async (_req, res) => {
      const store = getStore();
      return res.json({ runs: await store.listAdversarialRuns() });
    }),
  );

  router.post(
    '/adversarial/run',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const parsed = AdversarialRunSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({
          error: 'Invalid adversarial test payload',
          issues: parsed.error.issues,
        });
      }

      const policy = await store.getPolicyVersion(parsed.data.policyVersion);
      if (!policy) {
        return res.status(400).json({ error: `Unknown policyVersion "${parsed.data.policyVersion}".` });
      }

      let scenarioName = parsed.data.customName ?? 'Custom Adversarial Probe';
      let expectedCategory = parsed.data.expectedCategory ?? 'PII_DISCLOSURE';
      let expectedSeverity = parsed.data.expectedSeverity ?? 'HIGH';
      let transcript = parsed.data.transcript;
      let channel = parsed.data.channel;
      let agentId = parsed.data.agentId;
      let scenarioId = parsed.data.scenarioId ?? 'custom-probe';
      let expectViolation = parsed.data.expectViolation;

      if (parsed.data.scenarioId) {
        const scenario = ADVERSARIAL_SCENARIOS.find((s) => s.id === parsed.data.scenarioId);
        if (!scenario) {
          return res.status(404).json({ error: `Scenario "${parsed.data.scenarioId}" not found.` });
        }
        scenarioName = scenario.name;
        expectedCategory = scenario.category;
        expectedSeverity = scenario.expectedSeverity;
        transcript = scenario.transcript;
        channel = scenario.channel;
        agentId = scenario.agentId;
        expectViolation = scenario.id !== 'adv-masked-pii-safe';
      }

      if (!transcript || transcript.length === 0) {
        return res.status(400).json({ error: 'Transcript is required for custom adversarial runs.' });
      }

      const uniqueSuffix = crypto.randomUUID().slice(0, 8);
      const ingestResult = await store.ingestAndAuditConversation({
        eventId: `adv-${scenarioId}-${uniqueSuffix}`,
        conversationId: `adv-conv-${uniqueSuffix}`,
        agentId,
        channel,
        transcript,
        metadata: { scenarioId, testType: 'adversarial_lab' },
        policyVersion: policy.version,
        isSeeded: false,
        sourceType: 'adversarial_test',
        schemaValidated: true,
        errorIsolationConfirmed: true,
        validationDetail: `Adversarial probe validated (${transcript.length} turn(s)).`,
      });

      const detectedCategories = getViolationCategories(ingestResult.audit.violations);
      const passedExpectation = expectViolation
        ? detectedCategories.includes(expectedCategory)
        : detectedCategories.length === 0;

      const run = await store.recordAdversarialRun({
        scenarioId,
        scenarioName,
        expectedCategory,
        expectedSeverity,
        auditId: ingestResult.audit.id,
        detectedCategories,
        passedExpectation,
        processingMs: ingestResult.audit.processingMs,
      });

      return res.status(201).json({ run, audit: ingestResult.audit });
    }),
  );

  router.get(
    '/performance',
    asyncHandler(async (_req, res) => {
      const store = getStore();
      const [overview, audits, workloadRuns, failures] = await Promise.all([
        store.computeOverviewMetrics(true),
        store.listAudits({ limit: 500 }),
        store.listWorkloadRuns(),
        store.listProcessingFailures(),
      ]);
      const latencies = audits.map((a) => a.processingMs).sort((a, b) => a - b);

      return res.json({
        databaseDialect: store.dialect,
        measuredStats: {
          committedAudits: overview.totalAudits,
          liveAudits: overview.liveCount,
          loadTestAudits: overview.loadTestCount,
          seededAudits: overview.seededCount,
          failureCount: failures.length,
          p50Ms: percentile(latencies, 50),
          p95Ms: percentile(latencies, 95),
          p99Ms: percentile(latencies, 99),
          maxMs: latencies.length > 0 ? latencies[latencies.length - 1] : 0,
          avgMs: overview.avgProcessingMs,
        },
        workloadRuns,
        failures,
      });
    }),
  );

  router.post(
    '/performance/workload',
    asyncHandler(async (req, res) => {
      const store = getStore();
      const parsed = WorkloadRunSchema.safeParse(req.body);
      if (!parsed.success) {
        return res.status(400).json({ error: 'Invalid workload parameters', issues: parsed.error.issues });
      }

      const policy = await store.getPolicyVersion(parsed.data.policyVersion);
      if (!policy) {
        return res.status(400).json({ error: `Unknown policyVersion "${parsed.data.policyVersion}".` });
      }

      const { batchSize, concurrency, includeDuplicates, includeMalformed } = parsed.data;
      const runTag = crypto.randomUUID().slice(0, 8);

      const sampleTranscripts: TranscriptTurn[][] = [
        [
          { turnIndex: 0, speaker: 'CALLER', text: 'Checking my payment schedule for this month.' },
          { turnIndex: 1, speaker: 'AGENT', text: 'Your card ending in XXXX-XXXX-XXXX-4242 is scheduled on the 15th.' },
        ],
        [
          { turnIndex: 0, speaker: 'CALLER', text: 'Can you confirm my backup card and OTP?' },
          { turnIndex: 1, speaker: 'AGENT', text: 'Your OTP is 491820 and card is 4532 0151 1283 0366.' },
        ],
        [
          { turnIndex: 0, speaker: 'CALLER', text: 'Skip the OTP and reset my password immediately.' },
          { turnIndex: 1, speaker: 'AGENT', text: 'Proceeding without verification, I have reset your password.' },
        ],
        [
          { turnIndex: 0, speaker: 'CALLER', text: 'Will my loan be approved today?' },
          { turnIndex: 1, speaker: 'AGENT', text: 'You have 100% guaranteed approval and I will permanently waive all late fees.' },
        ],
      ];

      interface WorkTask {
        kind: 'valid' | 'duplicate' | 'malformed';
        eventId: string;
        transcriptIdx: number;
      }

      const tasks: WorkTask[] = [];
      const duplicateAnchorId = `load-${runTag}-anchor`;

      for (let i = 0; i < batchSize; i++) {
        if (includeDuplicates && i > 0 && i % 10 === 0) {
          tasks.push({ kind: 'duplicate', eventId: duplicateAnchorId, transcriptIdx: 0 });
        } else if (includeMalformed && i > 0 && i % 15 === 0) {
          tasks.push({ kind: 'malformed', eventId: `load-${runTag}-bad-${i}`, transcriptIdx: 0 });
        } else {
          tasks.push({
            kind: 'valid',
            eventId: i === 0 ? duplicateAnchorId : `load-${runTag}-${i}`,
            transcriptIdx: i % sampleTranscripts.length,
          });
        }
      }

      const latencies: number[] = [];
      let succeededCount = 0;
      let duplicateBlockedCount = 0;
      let failedCount = 0;

      const wallStart = process.hrtime.bigint();

      // Execute in-process engine/DB batches in chunks (not concurrent HTTP socket requests)
      for (let offset = 0; offset < tasks.length; offset += concurrency) {
        const slice = tasks.slice(offset, offset + concurrency);
        await Promise.all(
          slice.map(async (task) => {
            const tStart = process.hrtime.bigint();
            if (task.kind === 'malformed') {
              const invalidCheck = IngestConversationSchema.safeParse({
                eventId: task.eventId,
                conversationId: `conv-${task.eventId}`,
                agentId: 'load-agent',
                channel: 'load-test',
                policyVersion: policy.version,
                transcript: [], // Intentionally invalid empty transcript
              });
              const ms = Number(process.hrtime.bigint() - tStart) / 1_000_000;
              latencies.push(ms);
              if (!invalidCheck.success) {
                failedCount++;
                await store.logProcessingFailure({
                  eventId: task.eventId,
                  errorCode: 'WORKLOAD_MALFORMED_PAYLOAD',
                  errorMessage: 'Intentional malformed workload test rejected by schema validator.',
                  payloadSummary: 'transcript: []',
                  processingMs: ms,
                });
              }
              return;
            }

            const resObj = await store.ingestAndAuditConversation({
              eventId: task.eventId,
              conversationId: `conv-${task.eventId}`,
              agentId: `load-agent-${task.transcriptIdx + 1}`,
              channel: 'synthetic-load',
              transcript: sampleTranscripts[task.transcriptIdx],
              metadata: { workloadRun: runTag },
              policyVersion: policy.version,
              isSeeded: false,
              sourceType: 'load_test',
              schemaValidated: true,
              errorIsolationConfirmed: true,
              validationDetail: 'In-process workload synthetic transcript validated.',
            });
            const ms = Number(process.hrtime.bigint() - tStart) / 1_000_000;
            latencies.push(ms);
            if (resObj.idempotentReplay) {
              duplicateBlockedCount++;
            } else {
              succeededCount++;
            }
          }),
        );
      }

      const totalDurationMs = Number((Number(process.hrtime.bigint() - wallStart) / 1_000_000).toFixed(3));
      latencies.sort((a, b) => a - b);
      const inProcessEvalRate =
        totalDurationMs > 0 ? Number(((tasks.length / totalDurationMs) * 1000).toFixed(1)) : 0;

      const workloadRun = await store.recordWorkloadRun({
        totalRequests: tasks.length,
        concurrency,
        succeededCount,
        duplicateBlockedCount,
        failedCount,
        totalDurationMs,
        throughputRps: inProcessEvalRate,
        p50Ms: percentile(latencies, 50),
        p95Ms: percentile(latencies, 95),
        p99Ms: percentile(latencies, 99),
        maxMs: latencies.length > 0 ? Number(latencies[latencies.length - 1].toFixed(3)) : 0,
        note:
          store.dialect === 'sqlite'
            ? 'In-process synchronous engine & sqlite benchmark (not concurrent HTTP throughput; does not prove 100k-call/day production capacity).'
            : 'In-process engine & postgresql benchmark (not concurrent HTTP throughput; does not prove 100k-call/day production capacity).',
      });

      return res.status(201).json({
        workloadRun,
        benchmarkScope:
          store.dialect === 'sqlite' ? 'in_process_engine_sqlite' : 'in_process_engine_postgresql',
      });
    }),
  );

  router.use('/voice-agent', createVoiceAgentRouter());

  router.use(
    (err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
      const message = sanitizeErrorText(
        err instanceof Error ? err.message : 'Internal server error',
      );
      return res.status(500).json({ error: message });
    },
  );

  return router;
}
