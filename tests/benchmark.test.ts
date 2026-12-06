import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { Pool } from 'pg';
import {
  aggregateBenchmarkMetrics,
  computePercentile,
  summarizeLatencies,
} from '../scripts/benchmark/metrics.js';
import {
  BENCHMARK_PROFILES,
  normalizeApiUrls,
  parseBenchmarkCliArgs,
} from '../scripts/benchmark/profiles.js';
import {
  renderMarkdownReport,
  writeBenchmarkReports,
} from '../scripts/benchmark/report.js';
import { runApiShutdownAndRestartScenario } from '../scripts/benchmark/failureRecovery.js';
import { evaluateCorrectnessFromOutcomes } from '../scripts/benchmark/verifier.js';
import {
  buildWorkloadPlanSlots,
  buildWorkloadTasks,
  executeWithBoundedRetry,
} from '../scripts/benchmark/workload.js';
import type { BenchmarkReport, HttpAttemptResult } from '../scripts/benchmark/types.js';

describe('VOICEGUARD Distributed Benchmark Harness — Profiles, Metrics, Retries & Verification', () => {
  it('parses required benchmark profiles and CLI configuration flags accurately', () => {
    assert.equal(BENCHMARK_PROFILES.smoke.totalEvents, 100);
    assert.equal(BENCHMARK_PROFILES.medium.totalEvents, 10_000);
    assert.equal(BENCHMARK_PROFILES.large.totalEvents, 100_000);
    assert.ok(BENCHMARK_PROFILES['duplicate-stress'].totalEvents >= 1000);

    const cfg = parseBenchmarkCliArgs(
      [
        '--profile=medium',
        '--urls=http://127.0.0.1:3001,http://127.0.0.1:3002',
        '--concurrency=50',
        '--duplicate-ratio=0.25',
        '--batch-size=250',
        '--timeout-ms=8000',
        '--scenario=burst',
      ],
      { TEST_DATABASE_URL: 'postgresql://voiceguard:pw@127.0.0.1:5432/voiceguard' },
    );

    assert.equal(cfg.profile, 'medium');
    assert.equal(cfg.totalEvents, 10_000);
    assert.equal(cfg.concurrency, 50);
    assert.equal(cfg.duplicateRatio, 0.25);
    assert.equal(cfg.batchSize, 250);
    assert.equal(cfg.timeoutMs, 8000);
    assert.equal(cfg.scenario, 'burst');
    assert.deepEqual(cfg.apiUrls, ['http://127.0.0.1:3001', 'http://127.0.0.1:3002']);
    assert.equal(cfg.instanceCount, 2);

    assert.deepEqual(normalizeApiUrls('http://127.0.0.1:3001/', 3), [
      'http://127.0.0.1:3001',
      'http://127.0.0.1:3002',
      'http://127.0.0.1:3003',
    ]);

    assert.throws(() => parseBenchmarkCliArgs(['--duplicate-ratio=1.5'], {}), /between 0 and 1/);
    assert.throws(() => parseBenchmarkCliArgs(['--profile=unknown'], {}), /Unknown profile/);
  });

  it('computes exact percentiles, RPS, per-instance splits, and retry counters from real outcomes', () => {
    assert.equal(computePercentile([], 95), 0);
    assert.deepEqual(summarizeLatencies([10, 20, 30, 40, 100]), {
      minMs: 10,
      avgMs: 40,
      p50Ms: 30,
      p95Ms: 100,
      p99Ms: 100,
      maxMs: 100,
    });

    const outcomes: HttpAttemptResult[] = [
      {
        sequence: 0,
        kind: 'unique',
        eventId: 'e1',
        targetUrl: 'http://127.0.0.1:3001',
        finalUrl: 'http://127.0.0.1:3001',
        status: 201,
        latencyMs: 12,
        attempts: 1,
        recoveredAfterRetry: false,
        idempotentReplay: false,
        auditId: 'a1',
      },
      {
        sequence: 1,
        kind: 'duplicate',
        eventId: 'e1',
        targetUrl: 'http://127.0.0.1:3002',
        finalUrl: 'http://127.0.0.1:3002',
        status: 200,
        latencyMs: 24,
        attempts: 2,
        recoveredAfterRetry: true,
        idempotentReplay: true,
        auditId: 'a1',
      },
      {
        sequence: 2,
        kind: 'malformed',
        eventId: 'e-bad',
        targetUrl: 'http://127.0.0.1:3001',
        finalUrl: 'http://127.0.0.1:3001',
        status: 400,
        latencyMs: 6,
        attempts: 1,
        recoveredAfterRetry: false,
        idempotentReplay: false,
      },
    ];

    const metrics = aggregateBenchmarkMetrics({
      outcomes,
      apiUrls: ['http://127.0.0.1:3001', 'http://127.0.0.1:3002'],
      totalElapsedMs: 100,
      uniqueCommittedAuditCount: 1,
      databasePoolStats: 'UNAVAILABLE',
    });

    assert.equal(metrics.totalRequests, 3);
    assert.equal(metrics.successfulHttpResponses, 2);
    assert.equal(metrics.createdResponses, 1);
    assert.equal(metrics.duplicateReplayResponses, 1);
    assert.equal(metrics.rejectedRequests, 1);
    assert.equal(metrics.unexpectedErrors, 0);
    assert.equal(metrics.retriedRequests, 1);
    assert.equal(metrics.recoveredAfterRetry, 1);
    assert.equal(metrics.uniqueCommittedAuditCount, 1);
    assert.equal(metrics.requestsPerSecond, 30);
    assert.equal(metrics.perInstance[0].totalRequests, 2);
    assert.equal(metrics.perInstance[1].totalRequests, 1);
    assert.equal(metrics.databasePoolStats, 'UNAVAILABLE');
  });

  it('distributes workload tasks across both API instances and targets cross-instance duplicates', () => {
    const cfg = parseBenchmarkCliArgs([
      '--profile=smoke',
      '--urls=http://127.0.0.1:3001,http://127.0.0.1:3002',
    ]);
    const tasks = buildWorkloadTasks(cfg, 'run-dist-1');

    assert.equal(tasks.length, 100);
    const url1Count = tasks.filter((t) => t.targetUrl === 'http://127.0.0.1:3001').length;
    const url2Count = tasks.filter((t) => t.targetUrl === 'http://127.0.0.1:3002').length;
    assert.ok(url1Count >= 40 && url2Count >= 40);
    assert.ok(tasks.some((t) => t.kind === 'duplicate'));
    assert.ok(tasks.some((t) => t.kind === 'malformed'));
  });

  it('performs bounded retries on transient failures with failover and never loops infinitely', async () => {
    let stopServerAfterOne: http.Server | null = null;
    let healthyServer: http.Server | null = null;
    let healthyHits = 0;

    try {
      healthyServer = http.createServer((_req, res) => {
        healthyHits++;
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            idempotentReplay: false,
            audit: { id: 'audit-failover-1', evidenceHash: 'h1', policyVersion: 'vg-policy-1.0.0' },
          }),
        );
      });
      await new Promise<void>((resolve) => healthyServer!.listen(0, '127.0.0.1', resolve));
      const healthyAddr = healthyServer.address() as { port: number };
      const healthyUrl = `http://127.0.0.1:${healthyAddr.port}`;

      // Bind and close an ephemeral port so targetUrl refuses connections immediately
      stopServerAfterOne = http.createServer();
      await new Promise<void>((resolve) => stopServerAfterOne!.listen(0, '127.0.0.1', resolve));
      const deadAddr = stopServerAfterOne.address() as { port: number };
      const deadUrl = `http://127.0.0.1:${deadAddr.port}`;
      await new Promise<void>((resolve) => stopServerAfterOne!.close(() => resolve()));

      const result = await executeWithBoundedRetry(
        {
          sequence: 0,
          kind: 'unique',
          eventId: 'evt-retry-1',
          targetUrl: deadUrl,
          payload: { eventId: 'evt-retry-1' },
        },
        {
          allUrls: [deadUrl, healthyUrl],
          timeoutMs: 2000,
          maxRetries: 2,
          failoverOnRetry: true,
          backoffBaseMs: 10,
        },
      );

      assert.equal(result.status, 201);
      assert.equal(result.attempts, 2);
      assert.equal(result.recoveredAfterRetry, true);
      assert.equal(result.finalUrl, healthyUrl);
      assert.equal(healthyHits, 1);

      // Verify hard cap stops retrying when all endpoints fail
      const failedResult = await executeWithBoundedRetry(
        {
          sequence: 1,
          kind: 'unique',
          eventId: 'evt-retry-dead',
          targetUrl: deadUrl,
          payload: { eventId: 'evt-retry-dead' },
        },
        {
          allUrls: [deadUrl],
          timeoutMs: 1000,
          maxRetries: 2,
          failoverOnRetry: false,
          backoffBaseMs: 5,
        },
      );
      assert.equal(failedResult.status, 0);
      assert.equal(failedResult.attempts, 3); // 1 initial + 2 retries max
      assert.equal(failedResult.recoveredAfterRetry, false);
    } finally {
      await new Promise<void>((resolve) =>
        healthyServer ? healthyServer.close(() => resolve()) : resolve(),
      );
    }
  });

  it('detects correctness passes and catches duplicate rows, audit ID mismatches, hash drift, and lost requests', () => {
    const validOutcomes: HttpAttemptResult[] = [
      {
        sequence: 0,
        kind: 'unique',
        eventId: 'e-ok-1',
        targetUrl: 'http://127.0.0.1:3001',
        finalUrl: 'http://127.0.0.1:3001',
        status: 201,
        latencyMs: 5,
        attempts: 1,
        recoveredAfterRetry: false,
        idempotentReplay: false,
        auditId: 'aud-1',
      },
      {
        sequence: 1,
        kind: 'duplicate',
        eventId: 'e-ok-1',
        targetUrl: 'http://127.0.0.1:3002',
        finalUrl: 'http://127.0.0.1:3002',
        status: 200,
        latencyMs: 4,
        attempts: 1,
        recoveredAfterRetry: false,
        idempotentReplay: true,
        auditId: 'aud-1',
      },
      {
        sequence: 2,
        kind: 'malformed',
        eventId: 'e-bad-1',
        targetUrl: 'http://127.0.0.1:3001',
        finalUrl: 'http://127.0.0.1:3001',
        status: 400,
        latencyMs: 2,
        attempts: 1,
        recoveredAfterRetry: false,
        idempotentReplay: false,
      },
    ];

    const pass = evaluateCorrectnessFromOutcomes({
      outcomes: validOutcomes,
      snapshot: {
        committedRowsByEvent: new Map([['e-ok-1', 'aud-1']]),
        duplicateRowCountViolations: 0,
        evidenceHashCheckedCount: 1,
        evidenceHashMismatches: 0,
        policyTraceabilityMismatches: 0,
        rejectedEventsPersistedCount: 0,
      },
    });
    assert.equal(pass.passed, true);

    const fail = evaluateCorrectnessFromOutcomes({
      outcomes: [
        ...validOutcomes,
        {
          sequence: 3,
          kind: 'unique',
          eventId: 'e-lost-2',
          targetUrl: 'http://127.0.0.1:3002',
          finalUrl: 'http://127.0.0.1:3002',
          status: 500,
          latencyMs: 8,
          attempts: 1,
          recoveredAfterRetry: false,
          idempotentReplay: false,
        },
      ],
      snapshot: {
        committedRowsByEvent: new Map([['e-ok-1', 'aud-different']]),
        duplicateRowCountViolations: 1,
        evidenceHashCheckedCount: 1,
        evidenceHashMismatches: 1,
        policyTraceabilityMismatches: 1,
        rejectedEventsPersistedCount: 1,
      },
    });

    assert.equal(fail.passed, false);
    assert.equal(fail.duplicateEventRowViolations, 1);
    assert.equal(fail.duplicateAuditIdMismatches, 1);
    assert.equal(fail.evidenceHashMismatches, 1);
    assert.equal(fail.policyTraceabilityMismatches, 1);
    assert.equal(fail.rejectedEventsPersistedCount, 1);
    assert.equal(fail.unexpected500Count, 1);
  });

  it('renders and writes both machine-readable JSON and Markdown benchmark reports', () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vg-bench-report-'));
    try {
      const sampleReport: BenchmarkReport = {
        runId: 'vgbench_test_1',
        generatedAt: '2026-12-03T10:00:00.000Z',
        environment: {
          nodeVersion: process.version,
          platform: 'linux',
          release: '6.x',
          arch: 'x64',
          cpuCount: 2,
          totalMemoryMb: 4096,
        },
        configuration: {
          profile: 'smoke',
          scenario: 'all',
          apiInstanceCount: 2,
          apiUrls: ['http://127.0.0.1:3001', 'http://127.0.0.1:3002'],
          spawnLocal: false,
          databaseType: 'postgresql',
          totalEvents: 100,
          concurrency: 10,
          duplicateRatio: 0.2,
          malformedRatio: 0.05,
          batchSize: 50,
          timeoutMs: 10000,
          maxRetries: 2,
        },
        healthChecks: [
          { url: 'http://127.0.0.1:3001', ok: true, status: 200, database: 'postgresql' },
          { url: 'http://127.0.0.1:3002', ok: true, status: 200, database: 'postgresql' },
        ],
        metrics: aggregateBenchmarkMetrics({
          outcomes: [],
          apiUrls: ['http://127.0.0.1:3001', 'http://127.0.0.1:3002'],
          totalElapsedMs: 10,
          uniqueCommittedAuditCount: 0,
          databasePoolStats: 'UNAVAILABLE',
        }),
        correctness: {
          passed: true,
          checkedAt: '2026-12-03T10:00:00.000Z',
          databaseVerified: true,
          expectedUniqueAcceptedEvents: 0,
          committedUniqueEventsInDb: 0,
          duplicateEventRowViolations: 0,
          duplicateAuditIdMismatches: 0,
          extraRowsCreatedByDuplicates: 0,
          evidenceHashCheckedCount: 0,
          evidenceHashMismatches: 0,
          policyTraceabilityMismatches: 0,
          rejectedEventsPersistedCount: 0,
          unexpected500Count: 0,
          unexpectedValidFailures: 0,
          unexpectedMalformedOutcomes: 0,
          silentlyLostAcceptedCount: 0,
          details: ['All checks passed'],
        },
        independentInstanceCheck: {
          executed: true,
          passed: true,
          sharedEventId: 'vgbench_test_1-indep',
          instancesTested: ['http://127.0.0.1:3001', 'http://127.0.0.1:3002'],
          totalConcurrentRequests: 20,
          created201Count: 1,
          duplicate200Count: 19,
          uniqueAuditIdsReturned: ['aud-1'],
          crossInstanceReadPassed: true,
          crossInstanceReplayPassed: true,
          committedDbRows: 1,
          detail: 'OK',
        },
        failureRecoveryScenarios: [
          {
            scenarioId: 'R2-POSTGRES-OUTAGE-RECOVERY',
            name: 'PostgreSQL Temporary Outage & Recovery',
            status: 'NOT_EXECUTED',
            expectedFailureModel: 'Outage rejects cleanly',
            observedOutcome: 'Not executed in unit test',
            duplicateRowsFound: null,
            recoveredRequests: 0,
            durationMs: 0,
          },
        ],
        unexecutedOrFailedChecks: ['R2-POSTGRES-OUTAGE-RECOVERY (NOT_EXECUTED)'],
      };

      const md = renderMarkdownReport(sampleReport);
      assert.match(md, /VOICEGUARD Distributed Benchmark Report/);
      assert.match(md, /UNAVAILABLE/);
      assert.match(md, /NOT_EXECUTED/);

      const paths = writeBenchmarkReports(tempDir, sampleReport);
      assert.ok(fs.existsSync(paths.jsonPath));
      assert.ok(fs.existsSync(paths.markdownPath));
      const parsedJson = JSON.parse(fs.readFileSync(paths.latestJsonPath, 'utf8')) as BenchmarkReport;
      assert.equal(parsedJson.runId, 'vgbench_test_1');
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('preserves exact zero elapsedMs and zero RPS for empty outcome sets', () => {
    const emptyMetrics = aggregateBenchmarkMetrics({
      outcomes: [],
      apiUrls: ['http://127.0.0.1:3001', 'http://127.0.0.1:3002'],
      totalElapsedMs: 0,
      uniqueCommittedAuditCount: 0,
      databasePoolStats: 'UNAVAILABLE',
    });

    assert.equal(emptyMetrics.totalRequests, 0);
    assert.equal(emptyMetrics.totalElapsedMs, 0);
    assert.equal(emptyMetrics.requestsPerSecond, 0);
    assert.equal(emptyMetrics.latencyMs.p95Ms, 0);
    assert.equal(Number.isFinite(emptyMetrics.requestsPerSecond), true);
  });

  it('respects exact totalEvents when duplicateRatio is 1.0 and builds 100k planned slots cleanly', () => {
    const fullDupCfg = parseBenchmarkCliArgs([
      '--profile=custom',
      '--total=50',
      '--duplicate-ratio=1',
      '--malformed-ratio=0',
      '--urls=http://127.0.0.1:3001,http://127.0.0.1:3002',
    ]);
    const tasks = buildWorkloadTasks(fullDupCfg, 'run-full-dup');
    assert.equal(tasks.length, 50);
    assert.equal(tasks.filter((t) => t.kind === 'unique').length, 1);
    assert.equal(tasks.filter((t) => t.kind === 'duplicate').length, 49);

    const largeCfg = parseBenchmarkCliArgs([
      '--profile=large',
      '--urls=http://127.0.0.1:3001,http://127.0.0.1:3002',
    ]);
    const largeSlots = buildWorkloadPlanSlots(largeCfg);
    assert.equal(largeSlots.length, 100_000);
    assert.equal(largeSlots.filter((s) => s.kind === 'malformed').length, 1000);
    assert.equal(largeSlots.filter((s) => s.kind === 'duplicate').length, 15_000);
    assert.equal(largeSlots.filter((s) => s.kind === 'unique').length, 84_000);
  });

  it('fails correctness if valid requests time out / return 404 or malformed controls do not return 400', () => {
    const allTimedOut = evaluateCorrectnessFromOutcomes({
      outcomes: [
        {
          sequence: 0,
          kind: 'unique',
          eventId: 'e-timeout-1',
          targetUrl: 'http://127.0.0.1:3001',
          finalUrl: 'http://127.0.0.1:3001',
          status: 0,
          latencyMs: 50,
          attempts: 3,
          recoveredAfterRetry: false,
          idempotentReplay: false,
          error: 'fetch failed',
        },
        {
          sequence: 1,
          kind: 'unique',
          eventId: 'e-notfound-2',
          targetUrl: 'http://127.0.0.1:3002',
          finalUrl: 'http://127.0.0.1:3002',
          status: 404,
          latencyMs: 3,
          attempts: 1,
          recoveredAfterRetry: false,
          idempotentReplay: false,
        },
        {
          sequence: 2,
          kind: 'malformed',
          eventId: 'e-bad-accepted',
          targetUrl: 'http://127.0.0.1:3001',
          finalUrl: 'http://127.0.0.1:3001',
          status: 201,
          latencyMs: 4,
          attempts: 1,
          recoveredAfterRetry: false,
          idempotentReplay: false,
        },
      ],
      snapshot: {
        committedRowsByEvent: new Map(),
        duplicateRowCountViolations: 0,
        evidenceHashCheckedCount: 0,
        evidenceHashMismatches: 0,
        policyTraceabilityMismatches: 0,
        rejectedEventsPersistedCount: 0,
      },
    });

    assert.equal(allTimedOut.passed, false);
    assert.equal(allTimedOut.unexpectedValidFailures, 2);
    assert.equal(allTimedOut.unexpectedMalformedOutcomes, 1);
  });

  it('executes deterministic R1 shutdown, failover retry, and restart recovery without duplicates', async () => {
    const committedByEvent = new Map<string, string>();
    let seq = 1;

    const handleRequest = (req: http.IncomingMessage, res: http.ServerResponse) => {
      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, database: 'postgresql' }));
        return;
      }
      if (req.method === 'POST' && req.url === '/api/audits/ingest') {
        const chunks: Buffer[] = [];
        req.on('data', (c) => chunks.push(Buffer.from(c)));
        req.on('end', () => {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { eventId: string };
          const existing = committedByEvent.get(parsed.eventId);
          if (existing) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ idempotentReplay: true, audit: { id: existing } }));
            return;
          }
          const auditId = `aud-r1-${seq++}`;
          committedByEvent.set(parsed.eventId, auditId);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ idempotentReplay: false, audit: { id: auditId } }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    };

    const server1 = http.createServer(handleRequest);
    await new Promise<void>((resolve) => server1.listen(0, '127.0.0.1', resolve));
    const port1 = (server1.address() as { port: number }).port;
    const url1 = `http://127.0.0.1:${port1}`;

    let server2: http.Server | null = http.createServer(handleRequest);
    await new Promise<void>((resolve) => server2!.listen(0, '127.0.0.1', resolve));
    const port2 = (server2.address() as { port: number }).port;
    const url2 = `http://127.0.0.1:${port2}`;

    const mockPool = {
      query: async (sql: string) => {
        if (sql.includes('HAVING COUNT(*) != 1')) {
          return { rows: [] };
        }
        return { rows: [{ count: String(committedByEvent.size) }] };
      },
    } as unknown as Pool;

    try {
      const result = await runApiShutdownAndRestartScenario({
        urls: [url1, url2],
        pool: mockPool,
        runId: 'vgbench_unit_r1',
        timeoutMs: 5000,
        maxRetries: 2,
        targetUrl: url2,
        stopTarget: async () => {
          const current = server2;
          server2 = null;
          if (current) {
            await new Promise<void>((resolve) => current.close(() => resolve()));
          }
        },
        restartTarget: async () => {
          server2 = http.createServer(handleRequest);
          await new Promise<void>((resolve) => server2!.listen(port2, '127.0.0.1', resolve));
        },
      });

      assert.equal(result.status, 'PASSED');
      assert.equal(result.recoveredRequests, 10);
      assert.equal(result.duplicateRowsFound, 0);
      assert.equal(committedByEvent.size, 17);
    } finally {
      await new Promise<void>((resolve) => server1.close(() => resolve()));
      await new Promise<void>((resolve) => (server2 ? server2.close(() => resolve()) : resolve()));
    }
  });
});
