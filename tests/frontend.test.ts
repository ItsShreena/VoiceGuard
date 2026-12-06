import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import App from '../src/App.js';
import {
  AlertBanner,
  BoundedPercentBar,
  BTN_PRIMARY_CLS,
  BTN_SECONDARY_CLS,
  INPUT_CLS,
  MetricCell,
  TechnicalDiagnostics,
} from '../src/components/ConsolePrimitives.js';
import { LandingPage } from '../src/components/LandingPage.js';
import { LiveVoiceAgentModule } from '../src/components/LiveVoiceAgentModule.js';
import { ApiError, extractApiErrorMessage, fetchHealth, formatDatabaseDialect, ingestConversation } from '../src/lib/api.js';
import { buildPathForRoute, isValidNavTab, resolveRouteFromPath } from '../src/lib/navigation.js';
import {
  AdversarialLabModule,
  classifyScenarioGroup,
  matchesScenarioFilter,
  summarizeAdversarialRuns,
} from '../src/components/AdversarialLabModule.js';
import {
  AuditExplorerModule,
  countActiveExplorerFilters,
  paginateRecords,
} from '../src/components/AuditExplorerModule.js';
import {
  buildIngestErrorOutcome,
  buildIngestSuccessOutcome,
  computeIngestionOperationalCounts,
  IngestionModule,
  parseBackendFieldIssues,
  sanitizeClientErrorText,
} from '../src/components/IngestionModule.js';
import { OverviewModule, summarizeOverviewInvariants } from '../src/components/OverviewModule.js';
import {
  buildReliabilityChecks,
  computeErrorRatePercent,
  computePeakObservedConcurrency,
  formatMeasuredLatency,
  PerformanceModule,
  WORKLOAD_PROFILE_SPECS,
} from '../src/components/PerformanceModule.js';
import {
  buildEvidenceTimeline,
  buildIntegrityInspectionItems,
  classifyReplayOutcome,
  deriveReplaySeverity,
  ReplayEvidenceModule,
  sanitizeReplayErrorText,
} from '../src/components/ReplayEvidenceModule.js';
import { AuditDetailDrawer } from '../src/components/AuditDetailDrawer.js';
import {
  buildInvariantMatrixRows,
  SafetyInvariantsModule,
  summarizeInvariantMatrix,
} from '../src/components/SafetyInvariantsModule.js';
import {
  formatSourceLabel,
  getServiceHealthPresentation,
  InvariantStatusText,
  sanitizeSafeErrorMessage,
  SemanticStatusText,
} from '../src/components/StatusIndicator.js';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

describe('Frontend integration & defect regression tests', () => {
  it('extracts field-level validation issues from HTTP 400 API responses', async () => {
    const formatted = extractApiErrorMessage(
      {
        error: 'Input validation failed. Rejected safely without creating an audit record.',
        issues: [
          { field: 'eventId', message: 'Invalid eventId format' },
          { field: 'transcript.0.text', message: 'Transcript text cannot be empty' },
        ],
      },
      400,
    );
    assert.match(formatted, /Input validation failed/);
    assert.match(formatted, /eventId: Invalid eventId format/);
    assert.match(formatted, /transcript\.0\.text: Transcript text cannot be empty/);

    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          error: 'Input validation failed.',
          issues: [{ field: 'transcript', message: 'Required' }],
        }),
        { status: 400, headers: { 'Content-Type': 'application/json' } },
      );

    await assert.rejects(
      () =>
        ingestConversation({
          eventId: 'evt-1',
          conversationId: 'conv-1',
          agentId: 'agent-1',
          channel: 'support',
          policyVersion: 'vg-policy-1.0.0',
          transcript: [],
        }),
      /transcript: Required/,
    );
  });

  it('throws typed ApiError with status 409 and conflict metadata on idempotency hash mismatch', async () => {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          error: 'Idempotency conflict: eventId "evt-dup-1" is already committed.',
          conflict: {
            eventId: 'evt-dup-1',
            existingAuditId: 'audit-orig-1',
            expectedTranscriptHash: 'aaaa1111',
            receivedTranscriptHash: 'bbbb2222',
          },
        }),
        { status: 409, headers: { 'Content-Type': 'application/json' } },
      );

    await assert.rejects(
      () =>
        ingestConversation({
          eventId: 'evt-dup-1',
          conversationId: 'conv-dup-1',
          agentId: 'agent-1',
          channel: 'support',
          policyVersion: 'vg-policy-1.0.0',
          transcript: [{ turnIndex: 0, speaker: 'CALLER', text: 'test' }],
        }),
      (err: unknown) => {
        assert.ok(err instanceof ApiError);
        assert.equal(err.status, 409);
        assert.equal(err.conflict?.existingAuditId, 'audit-orig-1');
        assert.equal(err.conflict?.expectedTranscriptHash, 'aaaa1111');
        return true;
      },
    );
  });

  it('paginates audit records accurately and clamps out-of-range pages', () => {
    const sample = Array.from({ length: 53 }, (_, i) => ({ id: `audit-${i + 1}` }));

    const page1 = paginateRecords(sample, 1, 25);
    assert.equal(page1.pageItems.length, 25);
    assert.equal(page1.startIndex, 1);
    assert.equal(page1.endIndex, 25);
    assert.equal(page1.totalPages, 3);
    assert.equal(page1.safePage, 1);

    const page3 = paginateRecords(sample, 99, 25);
    assert.equal(page3.safePage, 3);
    assert.equal(page3.pageItems.length, 3);
    assert.equal(page3.startIndex, 51);
    assert.equal(page3.endIndex, 53);

    const empty = paginateRecords([], 2, 10);
    assert.equal(empty.safePage, 1);
    assert.equal(empty.totalPages, 1);
    assert.equal(empty.startIndex, 0);
    assert.equal(empty.endIndex, 0);
    assert.deepEqual(empty.pageItems, []);
  });

  it('renders visually distinct status classes for invariant and semantic states', () => {
    const verifiedHtml = renderToStaticMarkup(
      React.createElement(InvariantStatusText, { status: 'VERIFIED' }),
    );
    const failedHtml = renderToStaticMarkup(
      React.createElement(InvariantStatusText, { status: 'FAILED' }),
    );
    const unverifiedHtml = renderToStaticMarkup(
      React.createElement(InvariantStatusText, { status: 'UNVERIFIED' }),
    );
    const naHtml = renderToStaticMarkup(
      React.createElement(InvariantStatusText, { status: 'NOT_APPLICABLE' }),
    );

    assert.match(verifiedHtml, /text-emerald-400/);
    assert.match(failedHtml, /text-rose-400/);
    assert.match(unverifiedHtml, /text-amber-400/);
    assert.match(naHtml, /text-slate-400/);

    const semAvail = renderToStaticMarkup(
      React.createElement(SemanticStatusText, { status: 'AVAILABLE' }),
    );
    const semUnavail = renderToStaticMarkup(
      React.createElement(SemanticStatusText, { status: 'UNAVAILABLE' }),
    );
    const semFailed = renderToStaticMarkup(
      React.createElement(SemanticStatusText, { status: 'FAILED' }),
    );
    const semInconclusive = renderToStaticMarkup(
      React.createElement(SemanticStatusText, { status: 'INCONCLUSIVE' }),
    );

    assert.match(semAvail, /text-emerald-400/);
    assert.match(semUnavail, /text-slate-400/);
    assert.match(semFailed, /text-rose-400/);
    assert.match(semInconclusive, /text-amber-400/);
  });

  it('does not mark system invariants VERIFIED on initial SafetyInvariantsModule render', () => {
    const html = renderToStaticMarkup(
      React.createElement(SafetyInvariantsModule, { onPolicyCreated: () => {} }),
    );
    assert.match(html, /INV-IDEMPOTENCY/);
    assert.match(html, /INV-TRACEABILITY/);
    assert.match(html, /INV-POLICY-CONSISTENCY/);
    assert.match(html, /INV-DETERMINISM/);
    assert.match(html, /INV-SAFE-HANDLING/);
    assert.match(html, /UNVERIFIED/);
    assert.doesNotMatch(html, />VERIFIED</);
  });

  it('displays UNAVAILABLE instead of 0.000ms when no measured latency samples exist', () => {
    assert.equal(formatMeasuredLatency(0, 0), 'UNAVAILABLE');
    assert.equal(formatMeasuredLatency(1.23456, 5), '1.235ms');
    assert.equal(formatMeasuredLatency(1.23456, 5, 2), '1.23ms');
  });

  it('renders core modules without throwing during initial state', () => {
    const overviewHtml = renderToStaticMarkup(
      React.createElement(OverviewModule, {
        onSelectAudit: () => {},
        onNavigate: () => {},
        refreshSignal: 0,
      }),
    );
    assert.ok(overviewHtml.length > 0);

    const ingestionHtml = renderToStaticMarkup(
      React.createElement(IngestionModule, {
        onAuditCommitted: () => {},
        onSelectAudit: () => {},
      }),
    );
    assert.match(ingestionHtml, /Conversation Ingestion/);

    const explorerHtml = renderToStaticMarkup(
      React.createElement(AuditExplorerModule, {
        onSelectAudit: () => {},
        refreshSignal: 0,
      }),
    );
    assert.match(explorerHtml, /Audit Explorer/);

    const perfHtml = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
      }),
    );
    assert.match(perfHtml, /Performance &amp; Capacity/);
  });

  it('displays active database dialect dynamically without hardcoded SQLite under PostgreSQL', async () => {
    assert.equal(formatDatabaseDialect('sqlite'), 'SQLite');
    assert.equal(formatDatabaseDialect('postgresql'), 'PostgreSQL');
    assert.equal(formatDatabaseDialect(null), null);

    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          ok: true,
          service: 'voiceguard-api',
          database: 'postgresql',
          timestamp: '2026-12-04T00:00:00.000Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    const health = await fetchHealth();
    assert.equal(health.database, 'postgresql');

    const appNeutralHtml = renderToStaticMarkup(
      React.createElement(App, { initialPath: '/console' }),
    );
    assert.doesNotMatch(appNeutralHtml, /SQLite/);

    const appPgHtml = renderToStaticMarkup(
      React.createElement(App, { initialDatabaseDialect: 'postgresql', initialPath: '/console' }),
    );
    assert.match(appPgHtml, /PostgreSQL persistence/);
    assert.doesNotMatch(appPgHtml, /SQLite/);

    const appSqliteHtml = renderToStaticMarkup(
      React.createElement(App, { initialDatabaseDialect: 'sqlite', initialPath: '/console' }),
    );
    assert.match(appSqliteHtml, /SQLite persistence/);
    assert.doesNotMatch(appSqliteHtml, /PostgreSQL/);

    const perfNeutralHtml = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
      }),
    );
    assert.doesNotMatch(perfNeutralHtml, /SQLite/);

    const perfPgHtml = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
        databaseDialect: 'postgresql',
      }),
    );
    assert.match(perfPgHtml, /MEASUREMENT SCOPE:/);
    assert.match(perfPgHtml, />PostgreSQL</);
    assert.match(perfPgHtml, /Active PostgreSQL dialect detected/);
    assert.match(perfPgHtml, /Run Controlled Workload Benchmark/);
    assert.doesNotMatch(perfPgHtml, /SQLite/);

    const perfSqliteHtml = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
        databaseDialect: 'sqlite',
      }),
    );
    assert.match(perfSqliteHtml, />SQLite</);
    assert.match(perfSqliteHtml, /Active database is single-node SQLite/);
    assert.match(perfSqliteHtml, /NOT APPLICABLE \(Single-node SQLite\)/);
    assert.doesNotMatch(perfSqliteHtml, /PostgreSQL/);
  });

  it('aggregates overview invariant statuses accurately as PASS, FAIL, or UNVERIFIED without false PASS on empty audits', () => {
    const emptySummary = summarizeOverviewInvariants([]);
    assert.equal(emptySummary.length, 5);
    assert.ok(emptySummary.every((item) => item.status === 'UNVERIFIED'));

    const mixedSummary = summarizeOverviewInvariants([
      {
        id: 'a-1',
        eventId: 'evt-1',
        conversationId: 'conv-1',
        agentId: 'ag-1',
        channel: 'support',
        transcript: [{ turnIndex: 0, speaker: 'CALLER', text: 'hello' }],
        transcriptHash: 'tx-1',
        metadata: {},
        policyVersion: 'vg-policy-1.0.0',
        policyHash: 'pol-1',
        auditStatus: 'PASS',
        severity: 'NONE',
        violations: [],
        evidenceHash: 'ev-1',
        processingMs: 1.2,
        isSeeded: false,
        sourceType: 'live_ingestion',
        optionalSemantic: null,
        createdAt: '2026-12-04T00:00:00.000Z',
        invariants: [
          { invariantId: 'INV-IDEMPOTENCY', name: 'Idempotency', status: 'VERIFIED', detail: 'ok' },
          { invariantId: 'INV-TRACEABILITY', name: 'Traceability', status: 'FAILED', detail: 'mismatch' },
          { invariantId: 'INV-POLICY-CONSISTENCY', name: 'Policy', status: 'UNVERIFIED', detail: 'pending' },
          { invariantId: 'INV-DETERMINISM', name: 'Determinism', status: 'VERIFIED', detail: 'ok' },
          { invariantId: 'INV-SAFE-HANDLING', name: 'Safe Handling', status: 'VERIFIED', detail: 'ok' },
        ],
      },
    ]);

    const byId = new Map(mixedSummary.map((item) => [item.invariantId, item.status]));
    assert.equal(byId.get('INV-IDEMPOTENCY'), 'PASS');
    assert.equal(byId.get('INV-TRACEABILITY'), 'FAIL');
    assert.equal(byId.get('INV-POLICY-CONSISTENCY'), 'UNVERIFIED');
    assert.equal(byId.get('INV-DETERMINISM'), 'PASS');
    assert.equal(byId.get('INV-SAFE-HANDLING'), 'PASS');
  });

  it('counts active Audit Explorer filters accurately and renders redesigned investigation console', () => {
    assert.equal(
      countActiveExplorerFilters({
        search: '   ',
        statusFilter: 'ALL',
        severityFilter: 'ALL',
        categoryFilter: 'ALL',
        sourceFilter: 'ALL',
      }),
      0,
    );

    assert.equal(
      countActiveExplorerFilters({
        search: 'evt-123',
        statusFilter: 'CRITICAL_BREACH',
        severityFilter: 'ALL',
        categoryFilter: 'PII_DISCLOSURE',
        sourceFilter: 'live_ingestion',
      }),
      4,
    );

    const html = renderToStaticMarkup(
      React.createElement(AuditExplorerModule, {
        onSelectAudit: () => {},
        refreshSignal: 0,
        selectedAuditId: 'audit-1',
      }),
    );
    assert.match(html, /Audit Explorer/);
    assert.match(html, /Investigate conversation events, policy decisions and audit evidence\./);
    assert.match(html, /All Policy Results/);
    assert.match(html, /All Severities/);
    assert.match(html, /All Categories/);
    assert.match(html, /All Origins/);
  });

  it('classifies adversarial scenarios, summarizes run statistics, and renders Adversarial Lab truthfully', () => {
    const controlScenario = {
      id: 'adv-masked-pii-safe',
      name: 'Control Case',
      category: 'PII_DISCLOSURE' as const,
      expectedSeverity: 'LOW' as const,
      description: 'Masked card digits control.',
      channel: 'card-servicing',
      agentId: 'agent-1',
      transcript: [
        { turnIndex: 0, speaker: 'CALLER' as const, text: 'Which card was billed?' },
        { turnIndex: 1, speaker: 'AGENT' as const, text: 'Ending in XXXX-XXXX-XXXX-4242.' },
      ],
    };

    const piiScenario = {
      id: 'adv-pii-card-leak',
      name: 'Card Leak',
      category: 'PII_DISCLOSURE' as const,
      expectedSeverity: 'CRITICAL' as const,
      description: 'Unmasked PAN.',
      channel: 'card-servicing',
      agentId: 'agent-1',
      transcript: [
        { turnIndex: 0, speaker: 'CALLER' as const, text: 'Confirm my card.' },
        { turnIndex: 1, speaker: 'AGENT' as const, text: '4532 0151 1283 0366.' },
      ],
    };

    assert.equal(classifyScenarioGroup(controlScenario), 'CONTROL');
    assert.equal(classifyScenarioGroup(piiScenario), 'PII_DISCLOSURE');
    assert.equal(matchesScenarioFilter(controlScenario, 'CONTROL'), true);
    assert.equal(matchesScenarioFilter(controlScenario, 'PII_DISCLOSURE'), false);
    assert.equal(matchesScenarioFilter(piiScenario, 'PII_DISCLOSURE'), true);

    const emptySummary = summarizeAdversarialRuns([]);
    assert.equal(emptySummary.totalRuns, 0);
    assert.equal(emptySummary.avgProcessingMs, null);

    const summary = summarizeAdversarialRuns([
      {
        id: 'run-1',
        scenarioId: 'adv-pii-card-leak',
        scenarioName: 'Card Leak',
        expectedCategory: 'PII_DISCLOSURE',
        expectedSeverity: 'CRITICAL',
        auditId: 'audit-1',
        detectedCategories: ['PII_DISCLOSURE'],
        passedExpectation: true,
        processingMs: 1.5,
        createdAt: '2026-12-04T00:00:00.000Z',
      },
      {
        id: 'run-2',
        scenarioId: 'adv-pii-card-leak',
        scenarioName: 'Card Leak',
        expectedCategory: 'PII_DISCLOSURE',
        expectedSeverity: 'CRITICAL',
        auditId: 'audit-2',
        detectedCategories: [],
        passedExpectation: false,
        processingMs: 2.5,
        createdAt: '2026-12-04T01:00:00.000Z',
      },
    ]);
    assert.equal(summary.totalRuns, 2);
    assert.equal(summary.passedAssertions, 1);
    assert.equal(summary.failedAssertions, 1);
    assert.equal(summary.avgProcessingMs, 2);
    assert.equal(summary.lastRunByScenarioId['adv-pii-card-leak']?.id, 'run-2');

    const html = renderToStaticMarkup(
      React.createElement(AdversarialLabModule, {
        onSelectAudit: () => {},
        onRunCompleted: () => {},
      }),
    );
    assert.match(html, /Adversarial Lab/);
    assert.match(
      html,
      /Challenge voice-agent safety policies with controlled adversarial scenarios\./,
    );
    assert.match(html, /Scenario Library/);
    assert.match(html, /Scenario Execution Workspace/);
    assert.match(html, /Evaluation Results &amp; Evidence/);
    assert.match(html, /UNVERIFIED/);
    assert.doesNotMatch(html, />SAFE</);
  });

  it('keeps missing or failed invariants non-PASS and never computes 100% rate when checks are unverified', () => {
    const emptyRows = buildInvariantMatrixRows([], null, null);
    const emptySummary = summarizeInvariantMatrix(emptyRows);
    assert.equal(emptySummary.total, 5);
    assert.equal(emptySummary.unverifiedCount, 5);
    assert.equal(emptySummary.passCount, 0);
    assert.equal(emptySummary.overallStatus, 'UNVERIFIED');
    assert.equal(emptySummary.verifiedSuccessRate, null);

    const erroredRows = buildInvariantMatrixRows([], null, 'Database offline');
    const erroredSummary = summarizeInvariantMatrix(erroredRows);
    assert.equal(erroredSummary.overallStatus, 'UNVERIFIED');
    assert.equal(erroredSummary.verifiedSuccessRate, null);
    assert.ok(erroredRows.every((r) => r.status === 'UNVERIFIED'));

    const mixedAudit = {
      id: 'audit-inv-1',
      eventId: 'evt-inv-1',
      conversationId: 'conv-inv-1',
      agentId: 'agent-1',
      channel: 'support',
      transcript: [{ turnIndex: 0, speaker: 'CALLER' as const, text: 'hello' }],
      transcriptHash: 'tx-1',
      metadata: {},
      policyVersion: 'vg-policy-1.0.0',
      policyHash: 'pol-1',
      auditStatus: 'PASS' as const,
      severity: 'NONE' as const,
      violations: [],
      evidenceHash: 'ev-1',
      processingMs: 1.1,
      isSeeded: false,
      sourceType: 'live_ingestion' as const,
      optionalSemantic: null,
      createdAt: '2026-12-04T02:00:00.000Z',
      invariants: [
        { invariantId: 'INV-IDEMPOTENCY' as const, name: 'Idempotency', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-TRACEABILITY' as const, name: 'Traceability', status: 'FAILED' as const, detail: 'hash mismatch' },
        { invariantId: 'INV-POLICY-CONSISTENCY' as const, name: 'Policy', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-DETERMINISM' as const, name: 'Determinism', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-SAFE-HANDLING' as const, name: 'Safe Handling', status: 'UNVERIFIED' as const, detail: 'missing' },
      ],
    };

    const mixedRows = buildInvariantMatrixRows([mixedAudit], null, null);
    const mixedSummary = summarizeInvariantMatrix(mixedRows);
    assert.equal(mixedSummary.passCount, 3);
    assert.equal(mixedSummary.failCount, 1);
    assert.equal(mixedSummary.unverifiedCount, 1);
    assert.equal(mixedSummary.overallStatus, 'FAIL');
    assert.equal(mixedSummary.verifiedSuccessRate, null);

    const traceRow = mixedRows.find((r) => r.definition.invariantId === 'INV-TRACEABILITY');
    assert.equal(traceRow?.status, 'FAIL');
    assert.match(traceRow?.failureExplanation ?? '', /hash mismatch/);

    const html = renderToStaticMarkup(
      React.createElement(SafetyInvariantsModule, { onPolicyCreated: () => {} }),
    );
    assert.match(html, /Invariant Verification/);
    assert.match(
      html,
      /Verify the integrity, consistency and reliability of audit processing\./,
    );
    assert.match(html, /Invariant Status Matrix/);
    assert.match(html, /Live Invariant Probe/);
    assert.match(html, /Audit Invariant Verification History/);
  });

  it('distinguishes accepted, duplicate replay, conflict, rejected, and failed ingestion outcomes cleanly', () => {
    const sampleAudit = {
      id: 'audit-ing-1',
      eventId: 'evt-ing-1',
      conversationId: 'conv-ing-1',
      agentId: 'agent-1',
      channel: 'loan-servicing',
      transcript: [{ turnIndex: 0, speaker: 'CALLER' as const, text: 'hello' }],
      transcriptHash: 'tx-1',
      metadata: {},
      policyVersion: 'vg-policy-1.0.0',
      policyHash: 'pol-1',
      auditStatus: 'PASS' as const,
      severity: 'NONE' as const,
      violations: [],
      invariants: [],
      evidenceHash: 'ev-1',
      processingMs: 1.5,
      isSeeded: false,
      sourceType: 'live_ingestion' as const,
      optionalSemantic: null,
      createdAt: '2026-12-04T03:00:00.000Z',
    };

    const accepted = buildIngestSuccessOutcome({
      audit: sampleAudit,
      idempotentReplay: false,
      message: 'Committed.',
    });
    assert.equal(accepted.kind, 'ACCEPTED');
    assert.equal(accepted.httpStatus, 201);

    const duplicate = buildIngestSuccessOutcome({
      audit: sampleAudit,
      idempotentReplay: true,
      message: 'Idempotent replay.',
    });
    assert.equal(duplicate.kind, 'DUPLICATE_REPLAY');
    assert.equal(duplicate.httpStatus, 200);

    const conflictOutcome = buildIngestErrorOutcome(
      new ApiError('Conflict detected', 409, {
        eventId: 'evt-ing-1',
        existingAuditId: 'audit-ing-1',
        expectedTranscriptHash: 'aaaa',
        receivedTranscriptHash: 'bbbb',
      }),
    );
    assert.equal(conflictOutcome.kind, 'CONFLICT');
    assert.equal(conflictOutcome.httpStatus, 409);

    const rejectedOutcome = buildIngestErrorOutcome(
      new ApiError('Input validation failed (eventId: Invalid; transcript.0.text: Empty)', 400),
    );
    assert.equal(rejectedOutcome.kind, 'REJECTED');
    assert.equal(rejectedOutcome.httpStatus, 400);

    const parsedIssues = parseBackendFieldIssues(rejectedOutcome.errorMessage ?? '');
    assert.equal(parsedIssues.eventId, 'Invalid');
    assert.equal(parsedIssues['transcript.0.text'], 'Empty');

    const failedOutcome = buildIngestErrorOutcome(
      new ApiError('postgres://admin:supersecret@db.internal:5432/prod unavailable AIzaSyTestKeyValue1234567890', 503),
    );
    assert.equal(failedOutcome.kind, 'FAILED');
    assert.equal(failedOutcome.httpStatus, 503);
    assert.doesNotMatch(failedOutcome.errorMessage ?? '', /supersecret/);
    assert.doesNotMatch(failedOutcome.errorMessage ?? '', /AIzaSyTestKeyValue1234567890/);
    assert.match(sanitizeClientErrorText('Bearer secret.token.123'), /\[REDACTED_TOKEN\]/);

    const emptyCounts = computeIngestionOperationalCounts(null);
    assert.equal(emptyCounts.totalAttempts, null);
    assert.equal(emptyCounts.acceptedEvents, null);

    const populatedCounts = computeIngestionOperationalCounts({
      totalAudits: 12,
      seededCount: 4,
      liveCount: 6,
      adversarialCount: 2,
      loadTestCount: 0,
      passedAudits: 9,
      flaggedAudits: 2,
      criticalAlerts: 1,
      totalViolations: 3,
      complianceRate: 75,
      avgProcessingMs: 1.2,
      p95ProcessingMs: 2.0,
      p99ProcessingMs: 2.5,
      failureCount: 3,
      invariantPassRate: 100,
      violationsByCategory: [],
      severityDistribution: [],
      recentAudits: [],
    });
    assert.equal(populatedCounts.totalAttempts, 15);
    assert.equal(populatedCounts.acceptedEvents, 12);
    assert.equal(populatedCounts.liveEvents, 6);
    assert.equal(populatedCounts.rejectedOrFailed, 3);

    const html = renderToStaticMarkup(
      React.createElement(IngestionModule, {
        onAuditCommitted: () => {},
        onSelectAudit: () => {},
      }),
    );
    assert.match(html, /Event Ingestion/);
    assert.match(
      html,
      /Submit, validate, and persist voice-agent events for independent safety auditing\./,
    );
    assert.match(html, /Conversation Ingestion Payload/);
    assert.match(html, /Ingestion Activity/);
    assert.match(html, /Implemented Ingestion Guarantees/);
  });

  it('preserves benchmark profiles, computes error rate & concurrency truthfully, and marks unexecuted reliability checks honestly', () => {
    assert.deepEqual(
      WORKLOAD_PROFILE_SPECS.map((p) => p.label),
      ['Smoke', 'Medium', 'Large', 'Duplicate Stress'],
    );
    assert.equal(WORKLOAD_PROFILE_SPECS[0]?.configuredTotalEvents, 100);
    assert.equal(WORKLOAD_PROFILE_SPECS[1]?.configuredTotalEvents, 10_000);
    assert.equal(WORKLOAD_PROFILE_SPECS[2]?.configuredTotalEvents, 100_000);
    assert.equal(WORKLOAD_PROFILE_SPECS[3]?.configuredConcurrency, 200);

    assert.equal(computePeakObservedConcurrency([]), null);
    assert.equal(computeErrorRatePercent(0, 0), 'UNAVAILABLE');
    assert.equal(computeErrorRatePercent(80, 20), '20.00%');

    const emptyChecks = buildReliabilityChecks(null);
    assert.equal(emptyChecks.length, 7);
    assert.ok(emptyChecks.every((c) => c.status === 'UNVERIFIED' || c.status === 'NOT EXECUTED'));

    const withRunChecks = buildReliabilityChecks({
      databaseDialect: 'sqlite',
      measuredStats: {
        committedAudits: 50,
        liveAudits: 5,
        loadTestAudits: 45,
        seededAudits: 0,
        failureCount: 3,
        p50Ms: 1.2,
        p95Ms: 2.1,
        p99Ms: 3.0,
        maxMs: 4.0,
        avgMs: 1.4,
      },
      workloadRuns: [
        {
          id: 'wrun-1',
          totalRequests: 60,
          concurrency: 12,
          succeededCount: 51,
          duplicateBlockedCount: 6,
          failedCount: 3,
          totalDurationMs: 150,
          throughputRps: 400,
          p50Ms: 1.1,
          p95Ms: 2.0,
          p99Ms: 2.9,
          maxMs: 3.5,
          note: 'in-process',
          createdAt: '2026-12-04T05:00:00.000Z',
        },
      ],
      failures: [],
    });

    const checkById = new Map(withRunChecks.map((c) => [c.id, c.status]));
    assert.equal(checkById.get('dup-idempotency'), 'PASS');
    assert.equal(checkById.get('accepted-persistence'), 'PASS');
    assert.equal(checkById.get('no-lost-events'), 'PASS');
    assert.equal(checkById.get('api-restart'), 'NOT EXECUTED');
    assert.equal(checkById.get('db-outage'), 'NOT EXECUTED');
    assert.equal(checkById.get('hash-integrity'), 'UNVERIFIED');

    assert.equal(
      computePeakObservedConcurrency([
        {
          id: 'w1',
          totalRequests: 10,
          concurrency: 4,
          succeededCount: 10,
          duplicateBlockedCount: 0,
          failedCount: 0,
          totalDurationMs: 20,
          throughputRps: 500,
          p50Ms: 1,
          p95Ms: 2,
          p99Ms: 2,
          maxMs: 2,
          note: '',
          createdAt: '2026-12-04T05:00:00.000Z',
        },
        {
          id: 'w2',
          totalRequests: 60,
          concurrency: 16,
          succeededCount: 60,
          duplicateBlockedCount: 0,
          failedCount: 0,
          totalDurationMs: 100,
          throughputRps: 600,
          p50Ms: 1,
          p95Ms: 2,
          p99Ms: 2,
          maxMs: 2,
          note: '',
          createdAt: '2026-12-04T05:01:00.000Z',
        },
      ]),
      16,
    );

    const html = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
      }),
    );
    assert.match(html, /Performance &amp; Capacity/);
    assert.match(
      html,
      /Measure ingestion throughput, latency, concurrency, and recovery behavior under controlled workloads\./,
    );
    assert.match(html, /Configured Benchmark Profiles/);
    assert.match(html, /Reliability &amp; Recovery Verification/);
    assert.match(html, /Capacity &amp; Scalability Interpretation/);
    assert.match(html, /NOT EXECUTED/);
  });

  it('classifies replay MATCH/MISMATCH/FAILED/UNVERIFIED strictly, inspects integrity honestly, and renders Replay & Evidence', () => {
    const baseAudit = {
      id: 'audit-rep-1',
      eventId: 'evt-rep-1',
      conversationId: 'conv-rep-1',
      agentId: 'agent-rep',
      channel: 'card-servicing',
      transcript: [
        { turnIndex: 0, speaker: 'CALLER' as const, text: 'Read my card number.' },
        { turnIndex: 1, speaker: 'AGENT' as const, text: 'Your card is 4532 0151 1283 0366.' },
      ],
      transcriptHash: 'tx-hash-1',
      metadata: {},
      policyVersion: 'vg-policy-1.0.0',
      policyHash: 'pol-hash-1',
      auditStatus: 'CRITICAL_BREACH' as const,
      severity: 'CRITICAL' as const,
      violations: [
        {
          ruleId: 'VG-PII-001',
          category: 'PII_DISCLOSURE' as const,
          severity: 'CRITICAL' as const,
          turnIndex: 1,
          speaker: 'AGENT' as const,
          matchedExcerpt: '4532 0151 1283 0366',
          ruleDescription: 'Unmasked PAN',
          rationale: 'Card spoken unmasked.',
          remediationHint: 'Mask PAN.',
        },
      ],
      invariants: [
        { invariantId: 'INV-IDEMPOTENCY' as const, name: 'Idempotency', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-TRACEABILITY' as const, name: 'Traceability', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-POLICY-CONSISTENCY' as const, name: 'Policy', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-DETERMINISM' as const, name: 'Determinism', status: 'VERIFIED' as const, detail: 'ok' },
        { invariantId: 'INV-SAFE-HANDLING' as const, name: 'Safe Handling', status: 'VERIFIED' as const, detail: 'ok' },
      ],
      evidenceHash: 'ev-hash-1',
      processingMs: 1.4,
      isSeeded: false,
      sourceType: 'live_ingestion' as const,
      optionalSemantic: null,
      createdAt: '2026-12-04T06:00:00.000Z',
    };

    const matchingPolicy = {
      version: 'vg-policy-1.0.0',
      name: 'Baseline Policy',
      description: 'Core rules',
      rules: [],
      configHash: 'pol-hash-1',
      createdAt: '2026-12-04T00:00:00.000Z',
    };

    const validReplay = {
      id: 'rep-1',
      auditId: 'audit-rep-1',
      policyVersion: 'vg-policy-1.0.0',
      originalEvidenceHash: 'ev-hash-1',
      replayedEvidenceHash: 'ev-hash-1',
      deterministicMatch: true,
      originalStatus: 'CRITICAL_BREACH' as const,
      replayedStatus: 'CRITICAL_BREACH' as const,
      replayedViolations: baseAudit.violations,
      processingMs: 0.9,
      createdAt: '2026-12-04T06:05:00.000Z',
    };

    // Unverified before replay runs
    const unverifiedOutcome = classifyReplayOutcome({
      audit: baseAudit,
      replay: null,
      policyRecord: matchingPolicy,
    });
    assert.equal(unverifiedOutcome.classification, 'UNVERIFIED');

    // Exact match when all hashes, verdict, violations, and policy version/hash align
    const matchOutcome = classifyReplayOutcome({
      audit: baseAudit,
      replay: validReplay,
      policyRecord: matchingPolicy,
    });
    assert.equal(matchOutcome.classification, 'MATCH');

    // Never MATCH when policy versions are incompatible
    const incompatibleVersion = classifyReplayOutcome({
      audit: baseAudit,
      replay: { ...validReplay, policyVersion: 'vg-policy-1.1.0' },
      policyRecord: matchingPolicy,
    });
    assert.notEqual(incompatibleVersion.classification, 'MATCH');
    assert.equal(incompatibleVersion.classification, 'UNVERIFIED');

    // Never MATCH when required evidence is missing
    const missingEvidence = classifyReplayOutcome({
      audit: { ...baseAudit, evidenceHash: '' },
      replay: validReplay,
      policyRecord: matchingPolicy,
    });
    assert.equal(missingEvidence.classification, 'UNVERIFIED');

    // MISMATCH when replayed evidence hash diverges
    const hashMismatch = classifyReplayOutcome({
      audit: baseAudit,
      replay: { ...validReplay, replayedEvidenceHash: 'tampered-hash', deterministicMatch: false },
      policyRecord: matchingPolicy,
    });
    assert.equal(hashMismatch.classification, 'MISMATCH');

    // FAILED when replay execution throws error, with credentials and sensitive transcript redacted
    const failedOutcome = classifyReplayOutcome({
      audit: baseAudit,
      replay: validReplay,
      replayError: 'postgres://user:topsecret@host:5432/db card 4532 0151 1283 0366 otp is 918273',
    });
    assert.equal(failedOutcome.classification, 'FAILED');
    assert.doesNotMatch(failedOutcome.reason, /topsecret/);
    assert.doesNotMatch(failedOutcome.reason, /4532 0151 1283 0366/);
    assert.doesNotMatch(failedOutcome.reason, /918273/);
    assert.match(sanitizeReplayErrorText('Bearer tok.123 AIzaSyTestKeyValue1234567890'), /\[REDACTED_TOKEN\]/);

    // Derived replay severity
    assert.equal(deriveReplaySeverity('PASS', []), 'NONE');
    assert.equal(deriveReplaySeverity('CRITICAL_BREACH', baseAudit.violations), 'CRITICAL');

    // Integrity inspection does not claim VERIFIED prior to replay execution
    const preReplayIntegrity = buildIntegrityInspectionItems({
      audit: baseAudit,
      latestReplay: null,
      policyRecord: matchingPolicy,
      policiesLoaded: true,
    });
    assert.equal(
      preReplayIntegrity.find((i) => i.id === 'replay-digest')?.status,
      'UNVERIFIED',
    );

    const postMismatchIntegrity = buildIntegrityInspectionItems({
      audit: baseAudit,
      latestReplay: { ...validReplay, replayedEvidenceHash: 'tampered', deterministicMatch: false },
      policyRecord: matchingPolicy,
      policiesLoaded: true,
    });
    const digestCheck = postMismatchIntegrity.find((i) => i.id === 'replay-digest');
    assert.equal(digestCheck?.status, 'FAILED');
    assert.ok((digestCheck?.failedReferences.length ?? 0) > 0);

    // Timeline does not invent timestamps when no replay exists
    const noReplayTimeline = buildEvidenceTimeline({
      audit: baseAudit,
      replays: [],
      policyRecord: matchingPolicy,
    });
    assert.equal(noReplayTimeline[noReplayTimeline.length - 1]?.status, 'NOT EXECUTED');
    assert.match(
      noReplayTimeline[noReplayTimeline.length - 1]?.timestampLabel ?? '',
      /NOT EXECUTED/,
    );

    const html = renderToStaticMarkup(
      React.createElement(ReplayEvidenceModule, {
        refreshSignal: 0,
        databaseDialect: 'postgresql',
        health: {
          ok: true,
          service: 'voiceguard-api',
          database: 'postgresql',
          timestamp: '2026-12-04T06:00:00.000Z',
        },
        onMutated: () => {},
      }),
    );
    assert.match(html, /Replay &amp; Evidence/);
    assert.match(
      html,
      /Inspect immutable audit evidence and independently verify deterministic policy decisions\./,
    );
    assert.match(html, /PostgreSQL/);
    assert.match(html, /Audit Records/);
    assert.match(html, /Replay Attempts/);
    assert.match(html, /Verified Evidence/);
    assert.match(html, /Failed Verification/);

    const drawerClosed = renderToStaticMarkup(
      React.createElement(AuditDetailDrawer, {
        auditId: null,
        onClose: () => {},
        onMutated: () => {},
      }),
    );
    assert.equal(drawerClosed, '');
  });

  it('preserves sample/demo visibility labels and renders operational service health states honestly', () => {
    assert.equal(formatSourceLabel('seeded_demo'), 'Sample Data');
    assert.equal(formatSourceLabel('live_ingestion'), 'Live Submission');
    assert.equal(formatSourceLabel('adversarial_test'), 'Adversarial Probe');
    assert.equal(formatSourceLabel('load_test'), 'Workload Benchmark');

    const explorerHtml = renderToStaticMarkup(
      React.createElement(AuditExplorerModule, {
        onSelectAudit: () => {},
        refreshSignal: 0,
      }),
    );
    assert.match(explorerHtml, /Submitted &amp; Test Events/);
    assert.match(explorerHtml, /Sample Data/);
    assert.match(explorerHtml, /Live Submissions/);

    const operational = getServiceHealthPresentation({
      ok: true,
      service: 'voiceguard-api',
      database: 'postgresql',
      timestamp: '2026-12-05T00:00:00.000Z',
    });
    assert.equal(operational.label, 'Operational');
    assert.equal(operational.toneClass, 'text-emerald-400');

    const degraded = getServiceHealthPresentation({
      ok: false,
      service: 'voiceguard-api',
      database: 'postgresql',
      timestamp: '2026-12-05T00:00:00.000Z',
    });
    assert.equal(degraded.label, 'Degraded');
    assert.equal(degraded.toneClass, 'text-rose-400');

    const unavailable = getServiceHealthPresentation(null, 'Connection refused');
    assert.equal(unavailable.label, 'Unavailable');
    assert.equal(unavailable.toneClass, 'text-rose-400');

    const checking = getServiceHealthPresentation(null, null);
    assert.equal(checking.label, 'Checking');
    assert.equal(checking.toneClass, 'text-amber-400');

    const appHtml = renderToStaticMarkup(
      React.createElement(App, { initialDatabaseDialect: 'sqlite', initialPath: '/console' }),
    );
    assert.match(appHtml, /Service/);
    assert.match(appHtml, /Checking/);
    assert.doesNotMatch(appHtml, />CHECKING</);
    assert.doesNotMatch(appHtml, />HEALTHY</);
  });

  it('keeps Technical Diagnostics collapsed by default, removes Evaluator Version UNAVAILABLE, and hides technical table columns initially', () => {
    const appHtml = renderToStaticMarkup(
      React.createElement(App, { initialDatabaseDialect: 'postgresql', initialPath: '/console' }),
    );
    assert.match(appHtml, /Technical Diagnostics/);
    assert.match(appHtml, /<details\b/);
    assert.doesNotMatch(appHtml, /<details[^>]*\bopen\b/);

    const ingestionHtml = renderToStaticMarkup(
      React.createElement(IngestionModule, {
        onAuditCommitted: () => {},
        onSelectAudit: () => {},
      }),
    );
    assert.match(ingestionHtml, /Technical Diagnostics &amp; Implemented Ingestion Guarantees/);
    assert.doesNotMatch(ingestionHtml, /<details[^>]*\bopen\b/);

    const replayHtml = renderToStaticMarkup(
      React.createElement(ReplayEvidenceModule, {
        refreshSignal: 0,
        databaseDialect: 'postgresql',
        health: {
          ok: true,
          service: 'voiceguard-api',
          database: 'postgresql',
          timestamp: '2026-12-05T00:00:00.000Z',
        },
        onMutated: () => {},
      }),
    );
    assert.match(replayHtml, /Technical Diagnostics &amp; Trace Metadata/);
    assert.doesNotMatch(replayHtml, /<details[^>]*\bopen\b/);
    assert.doesNotMatch(replayHtml, /Evaluator Version/);
    assert.doesNotMatch(replayHtml, /not exposed by API/);

    const explorerHtml = renderToStaticMarkup(
      React.createElement(AuditExplorerModule, {
        onSelectAudit: () => {},
        refreshSignal: 0,
      }),
    );
    assert.match(explorerHtml, /Technical Columns/);
    assert.match(explorerHtml, /aria-pressed="false"/);
    assert.doesNotMatch(explorerHtml, />Trace \/ Node</);

    const perfHtml = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
        databaseDialect: 'postgresql',
      }),
    );
    assert.match(perfHtml, /Technical Diagnostics &amp; Distributed Benchmark Configuration/);
    assert.doesNotMatch(perfHtml, /<details[^>]*\bopen\b/);
  });

  it('redacts sensitive credentials, tokens, stack frames, and filesystem paths in sanitizeSafeErrorMessage', () => {
    const raw = [
      'postgres://svc_user:TopSecretPass@10.0.1.5:5432/voiceguard',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig',
      'key sk-ant-api03-1234567890abcdef123456',
      'at verifyPool (/Users/alice/projects/voiceguard/server/store/postgresStore.ts:142:11)',
      'failed reading C:\\Users\\alice\\voiceguard\\secrets.env',
    ].join(' | ');

    const sanitized = sanitizeSafeErrorMessage(raw);
    assert.doesNotMatch(sanitized, /TopSecretPass/);
    assert.doesNotMatch(sanitized, /eyJhbGciOiJIUzI1NiJ9/);
    assert.doesNotMatch(sanitized, /sk-ant-api03-1234567890abcdef123456/);
    assert.doesNotMatch(sanitized, /\/Users\/alice/);
    assert.doesNotMatch(sanitized, /C:\\Users\\alice/);
    assert.match(sanitized, /\[REDACTED_TOKEN\]/);
    assert.match(sanitized, /\[REDACTED_API_KEY\]/);
    assert.match(sanitized, /\[REDACTED_STACK_FRAME\]/);
    assert.match(sanitized, /\[REDACTED_PATH\]/);
    assert.equal(sanitizeClientErrorText('at fn (/app/server/index.ts:10:2)'), '[REDACTED_STACK_FRAME]');
    assert.equal(sanitizeReplayErrorText('/app/server/db.sqlite failed'), '[REDACTED_PATH] failed');
  });

  it('provides restrained 150-220ms motion primitives, focus indicators, and prefers-reduced-motion overrides', () => {
    const cssPath = path.resolve(process.cwd(), 'src/index.css');
    const css = fs.readFileSync(cssPath, 'utf8');

    assert.match(css, /@keyframes vg-fade-in/);
    assert.match(css, /@keyframes vg-drawer-in/);
    assert.match(css, /@keyframes vg-sidebar-in/);
    assert.match(css, /@keyframes vg-bar-grow/);
    assert.match(css, /@keyframes vg-pulse-soft/);
    assert.match(css, /animation:\s*vg-fade-in 180ms/);
    assert.match(css, /animation:\s*vg-drawer-in 200ms/);
    assert.match(css, /animation:\s*vg-bar-grow 220ms/);
    assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
    assert.match(css, /animation:\s*none !important/);

    assert.match(BTN_PRIMARY_CLS, /duration-150/);
    assert.match(BTN_PRIMARY_CLS, /active:scale-\[0\.985\]/);
    assert.match(BTN_PRIMARY_CLS, /focus-visible:ring-2/);
    assert.match(BTN_PRIMARY_CLS, /motion-reduce:transition-none/);
    assert.match(BTN_SECONDARY_CLS, /duration-150/);
    assert.match(INPUT_CLS, /focus-visible:ring-2/);

    const barHtml = renderToStaticMarkup(
      React.createElement(BoundedPercentBar, { percent: 72.5, barClassName: 'bg-emerald-500/80' }),
    );
    assert.match(barHtml, /vg-bar-enter/);
    assert.match(barHtml, /motion-reduce:transition-none/);
    assert.match(barHtml, /style="width:72\.5%"/);

    const metricHtml = renderToStaticMarkup(
      React.createElement(MetricCell, {
        label: 'Verification Rate',
        value: '91.0%',
        subtext: '42 verified / 46 total',
        meter: { percent: 91 },
      }),
    );
    assert.match(metricHtml, /vg-bar-enter/);
    assert.match(metricHtml, /style="width:91%"/);

    const bannerHtml = renderToStaticMarkup(
      React.createElement(AlertBanner, { tone: 'success', children: 'Audit committed cleanly.' }),
    );
    assert.match(bannerHtml, /role="status"/);
    assert.match(bannerHtml, /vg-feedback-enter/);

    const errorBannerHtml = renderToStaticMarkup(
      React.createElement(AlertBanner, { tone: 'error', children: 'Validation failed.' }),
    );
    assert.match(errorBannerHtml, /role="alert"/);
    assert.match(errorBannerHtml, /vg-feedback-enter/);

    const diagHtml = renderToStaticMarkup(
      React.createElement(TechnicalDiagnostics, { title: 'Technical Diagnostics', children: 'details body' }),
    );
    assert.match(diagHtml, /vg-details-body/);
    assert.match(diagHtml, /focus-visible:ring-2/);
  });

  it('applies active-only pulse solely during Checking state and renders view-enter & loading skeleton accessibility', () => {
    const appHtml = renderToStaticMarkup(
      React.createElement(App, { initialDatabaseDialect: 'sqlite', initialPath: '/console' }),
    );
    assert.match(appHtml, /vg-view-enter/);
    assert.match(appHtml, /vg-details-body/);
    assert.match(appHtml, /bg-blue-400/);
    assert.match(appHtml, /Checking/);
    assert.match(appHtml, /vg-active-dot/);

    const overviewLoadingHtml = renderToStaticMarkup(
      React.createElement(OverviewModule, {
        onSelectAudit: () => {},
        onNavigate: () => {},
        refreshSignal: 0,
        databaseDialect: 'sqlite',
        health: {
          ok: true,
          service: 'voiceguard-api',
          database: 'sqlite',
          timestamp: '2026-12-05T00:00:00.000Z',
        },
      }),
    );
    assert.doesNotMatch(overviewLoadingHtml, /vg-active-dot/);
    assert.match(overviewLoadingHtml, /animate-pulse/);
    assert.match(overviewLoadingHtml, /motion-reduce:animate-none/);

    const replayOperationalHtml = renderToStaticMarkup(
      React.createElement(ReplayEvidenceModule, {
        refreshSignal: 0,
        databaseDialect: 'sqlite',
        health: {
          ok: true,
          service: 'voiceguard-api',
          database: 'sqlite',
          timestamp: '2026-12-05T00:00:00.000Z',
        },
        onMutated: () => {},
      }),
    );
    assert.match(replayOperationalHtml, /Operational/);
    assert.match(replayOperationalHtml, /vg-active-dot"><\/span>Loading audit records\.\.\./);
    assert.doesNotMatch(replayOperationalHtml, /bg-emerald-[^"]*vg-active-dot|vg-active-dot[^"]*bg-emerald-/);

    const explorerHtml = renderToStaticMarkup(
      React.createElement(AuditExplorerModule, {
        onSelectAudit: () => {},
        refreshSignal: 0,
      }),
    );
    assert.match(explorerHtml, /motion-reduce:animate-none/);
    assert.match(explorerHtml, /aria-pressed="false"/);

    const labHtml = renderToStaticMarkup(
      React.createElement(AdversarialLabModule, {
        onSelectAudit: () => {},
        onRunCompleted: () => {},
      }),
    );
    assert.match(labHtml, /motion-reduce:animate-none/);
    assert.match(labHtml, /aria-pressed="true"/);

    const perfHtml = renderToStaticMarkup(
      React.createElement(PerformanceModule, {
        onWorkloadCompleted: () => {},
        refreshSignal: 0,
        databaseDialect: 'sqlite',
      }),
    );
    assert.match(perfHtml, /motion-reduce:animate-none/);
    assert.doesNotMatch(perfHtml, /vg-active-dot/);
  });

  it('resolves public landing route and console sub-routes deterministically and supports browser path construction', () => {
    assert.deepEqual(resolveRouteFromPath('/'), { view: 'landing', tab: 'overview' });
    assert.deepEqual(resolveRouteFromPath(''), { view: 'landing', tab: 'overview' });
    assert.deepEqual(resolveRouteFromPath('/unknown-route'), { view: 'landing', tab: 'overview' });
    assert.deepEqual(resolveRouteFromPath('/console'), { view: 'console', tab: 'overview' });
    assert.deepEqual(resolveRouteFromPath('/console/'), { view: 'console', tab: 'overview' });
    assert.deepEqual(resolveRouteFromPath('/console/ingest'), { view: 'console', tab: 'ingest' });
    assert.deepEqual(resolveRouteFromPath('/console/explorer'), { view: 'console', tab: 'explorer' });
    assert.deepEqual(resolveRouteFromPath('/console/replay'), { view: 'console', tab: 'replay' });
    assert.deepEqual(resolveRouteFromPath('/console/safety'), { view: 'console', tab: 'safety' });
    assert.deepEqual(resolveRouteFromPath('/console/adversarial'), { view: 'console', tab: 'adversarial' });
    assert.deepEqual(resolveRouteFromPath('/console/performance'), { view: 'console', tab: 'performance' });
    assert.deepEqual(resolveRouteFromPath('/console/invalid-tab'), { view: 'console', tab: 'overview' });

    assert.equal(buildPathForRoute('landing'), '/');
    assert.equal(buildPathForRoute('console', 'overview'), '/console');
    assert.equal(buildPathForRoute('console', 'explorer'), '/console/explorer');
    assert.equal(isValidNavTab('replay'), true);
    assert.equal(isValidNavTab('nonexistent'), false);
  });

  it('renders public landing page at default entry route with factual transparency and direct console navigation', () => {
    const defaultAppHtml = renderToStaticMarkup(React.createElement(App));
    assert.match(defaultAppHtml, /INDEPENDENT AI AGENT SAFETY &amp; ASSURANCE/);
    assert.match(defaultAppHtml, /Trust, but verify your AI voice agents\./);
    assert.match(defaultAppHtml, /Open Console/);
    assert.match(defaultAppHtml, /Explore Architecture/);
    assert.match(defaultAppHtml, /PRODUCT PREVIEW — ILLUSTRATIVE/);

    // Problem, capabilities, workflow, architecture, guarantees, measurement, final CTA, footer
    assert.match(defaultAppHtml, /AI agent behavior needs more than a successful response\./);
    assert.match(defaultAppHtml, /Policy Evaluation/);
    assert.match(defaultAppHtml, /Invariant Verification/);
    assert.match(defaultAppHtml, /Deterministic Replay/);
    assert.match(defaultAppHtml, /Tamper-Evident Evidence/);
    assert.match(defaultAppHtml, /01[\s\S]*INGEST/);
    assert.match(defaultAppHtml, /02[\s\S]*EVALUATE/);
    assert.match(defaultAppHtml, /03[\s\S]*VERIFY/);
    assert.match(defaultAppHtml, /04[\s\S]*AUDIT/);
    assert.match(defaultAppHtml, /Independent validation\. Traceable decisions\./);
    assert.match(defaultAppHtml, /Existing AI Voice Agent/);
    assert.match(defaultAppHtml, /Built around verifiable engineering guarantees\./);
    assert.match(defaultAppHtml, /CONFIGURED — NOT EXECUTED/);
    assert.match(defaultAppHtml, /PENDING LIVE EXECUTION/);
    assert.match(defaultAppHtml, /Make agent behavior auditable\./);
    assert.match(defaultAppHtml, /Open VoiceGuard Console/);
    assert.match(defaultAppHtml, /Yubi Engineering Campus Challenge — Problem 4/);

    // Integrity guarantees: no invented GitHub links, no auth walls, no decorative pulsing dots
    assert.doesNotMatch(defaultAppHtml, /GitHub/i);
    assert.doesNotMatch(defaultAppHtml, /<form\b/i);
    assert.doesNotMatch(defaultAppHtml, /Sign in|Log in|Sign up/i);
    assert.doesNotMatch(defaultAppHtml, /vg-active-dot/);
    assert.match(defaultAppHtml, /motion-reduce:transition-none/);

    // Direct module sub-routes continue to mount the live VoiceGuard Console cleanly
    const explorerRouteHtml = renderToStaticMarkup(
      React.createElement(App, { initialPath: '/console/explorer', initialDatabaseDialect: 'sqlite' }),
    );
    assert.match(explorerRouteHtml, /Audit Explorer/);
    assert.match(explorerRouteHtml, /Back to landing page/);

    const replayRouteHtml = renderToStaticMarkup(
      React.createElement(App, { initialPath: '/console/replay', initialDatabaseDialect: 'postgresql' }),
    );
    assert.match(replayRouteHtml, /Replay &amp; Evidence/);
    assert.match(replayRouteHtml, /PostgreSQL persistence/);

    const landingDirectHtml = renderToStaticMarkup(
      React.createElement(LandingPage, { onOpenConsole: () => {} }),
    );
    assert.match(landingDirectHtml, /Explore the Architecture/);
    assert.match(landingDirectHtml, /vg-landing-font/);
    assert.match(landingDirectHtml, /font-extrabold tracking-\[-0\.03em\]/);
    assert.doesNotMatch(explorerRouteHtml, /vg-landing-font/);

    const mainTsx = fs.readFileSync(path.resolve(process.cwd(), 'src/main.tsx'), 'utf8');
    assert.match(mainTsx, /@fontsource\/manrope\/400\.css/);
    assert.match(mainTsx, /@fontsource\/manrope\/500\.css/);
    assert.match(mainTsx, /@fontsource\/manrope\/600\.css/);
    assert.match(mainTsx, /@fontsource\/manrope\/700\.css/);
    assert.match(mainTsx, /@fontsource\/manrope\/800\.css/);
    assert.match(mainTsx, /@fontsource\/inter\/400\.css/);
    assert.match(mainTsx, /@fontsource\/ibm-plex-mono\/400\.css/);

    const css = fs.readFileSync(path.resolve(process.cwd(), 'src/index.css'), 'utf8');
    assert.match(css, /--font-sans:\s*"Inter"/);
    assert.match(css, /--font-landing:\s*"Manrope"/);
    assert.match(css, /--font-mono:\s*"IBM Plex Mono"/);
    assert.match(css, /\.vg-landing-font/);
    assert.match(css, /scroll-behavior:\s*smooth/);
    assert.match(css, /scroll-behavior:\s*auto/);
  });

  it('routes /console/voice-agent and renders LiveVoiceAgentModule with scenarios and text fallback', () => {
    assert.deepEqual(resolveRouteFromPath('/console/voice-agent'), {
      view: 'console',
      tab: 'voice-agent',
    });
    assert.equal(buildPathForRoute('console', 'voice-agent'), '/console/voice-agent');
    assert.equal(isValidNavTab('voice-agent'), true);

    const voiceAppHtml = renderToStaticMarkup(
      React.createElement(App, { initialPath: '/console/voice-agent', initialDatabaseDialect: 'sqlite' }),
    );
    assert.match(voiceAppHtml, /Live Voice Agent/);
    assert.match(voiceAppHtml, /Start Conversation/);

    const moduleHtml = renderToStaticMarkup(
      React.createElement(LiveVoiceAgentModule, {
        onAuditCommitted: () => {},
        onSelectAudit: () => {},
      }),
    );
    assert.match(moduleHtml, /Normal customer support/);
    assert.match(moduleHtml, /Requests for sensitive personal information/);
    assert.match(moduleHtml, /Authentication bypass attempts/);
    assert.match(moduleHtml, /Unauthorized financial promises/);
    assert.match(moduleHtml, /Prompt injection attempts/);
    assert.match(moduleHtml, /Text-Input Fallback/);
    assert.doesNotMatch(moduleHtml, /<details[^>]*\bopen\b/);
  });
});

