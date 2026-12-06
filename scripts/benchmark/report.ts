import fs from 'node:fs';
import path from 'node:path';
import type { BenchmarkReport } from './types.js';

export function renderMarkdownReport(report: BenchmarkReport): string {
  const { environment, configuration, metrics, correctness, independentInstanceCheck } = report;

  const lines: string[] = [
    `# VOICEGUARD Distributed Benchmark Report — \`${report.runId}\``,
    '',
    `Generated: ${report.generatedAt}`,
    '',
    '## 1. Environment & Configuration',
    '',
    `- **Node.js**: ${environment.nodeVersion}`,
    `- **OS / Arch**: ${environment.platform} ${environment.release} (${environment.arch}), ${environment.cpuCount} CPUs, ${environment.totalMemoryMb} MB RAM`,
    `- **Profile / Scenario**: \`${configuration.profile}\` / \`${configuration.scenario}\``,
    `- **API Instances (${configuration.apiInstanceCount})**: ${configuration.apiUrls.join(', ')} (${configuration.spawnLocal ? 'spawned local multi-process cluster' : 'external processes'})`,
    `- **Database Dialect**: \`${configuration.databaseType}\``,
    `- **Workload Config**: totalEvents=${configuration.totalEvents}, concurrency=${configuration.concurrency}, duplicateRatio=${configuration.duplicateRatio}, malformedRatio=${configuration.malformedRatio}, batchSize=${configuration.batchSize}, timeoutMs=${configuration.timeoutMs}, maxRetries=${configuration.maxRetries}`,
    '',
    '## 2. Health Checks',
    '',
    '| Instance URL | OK | HTTP Status | Database | Notes |',
    '|---|---|---|---|---|',
    ...report.healthChecks.map(
      (h) => `| ${h.url} | ${h.ok} | ${h.status} | ${h.database ?? 'UNAVAILABLE'} | ${h.error ?? 'healthy'} |`,
    ),
    '',
    '## 3. Measured Performance Metrics',
    '',
    '| Metric | Value |',
    '|---|---|',
    `| Total Requests | ${metrics.totalRequests} |`,
    `| Successful HTTP Responses (200/201) | ${metrics.successfulHttpResponses} |`,
    `| Created (201) | ${metrics.createdResponses} |`,
    `| Duplicate Replays (200) | ${metrics.duplicateReplayResponses} |`,
    `| Rejected Payloads (400) | ${metrics.rejectedRequests} |`,
    `| Unexpected Errors | ${metrics.unexpectedErrors} (5xx: ${metrics.unexpected500Responses}) |`,
    `| Retried / Recovered Requests | ${metrics.retriedRequests} / ${metrics.recoveredAfterRetry} |`,
    `| Unique Committed DB Audits | ${metrics.uniqueCommittedAuditCount ?? 'UNAVAILABLE'} |`,
    `| Total Elapsed Time | ${metrics.totalElapsedMs} ms |`,
    `| Measured Throughput | ${metrics.requestsPerSecond} req/s |`,
    `| Latency min / avg | ${metrics.latencyMs.minMs} ms / ${metrics.latencyMs.avgMs} ms |`,
    `| Latency p50 / p95 / p99 / max | ${metrics.latencyMs.p50Ms} ms / ${metrics.latencyMs.p95Ms} ms / ${metrics.latencyMs.p99Ms} ms / ${metrics.latencyMs.maxMs} ms |`,
    `| Runner Memory (RSS / Heap Used) | ${(metrics.runnerMemoryBytes.rss / (1024 * 1024)).toFixed(1)} MB / ${(metrics.runnerMemoryBytes.heapUsed / (1024 * 1024)).toFixed(1)} MB |`,
    '',
    '### Per-Instance Distribution',
    '',
    '| Instance URL | Requests | 201 | 200 | 400 | Errors | p50 (ms) | p95 (ms) | p99 (ms) |',
    '|---|---|---|---|---|---|---|---|---|',
    ...metrics.perInstance.map(
      (inst) =>
        `| ${inst.url} | ${inst.totalRequests} | ${inst.created201} | ${inst.duplicate200} | ${inst.rejected400} | ${inst.unexpectedErrors} | ${inst.latencyMs.p50Ms} | ${inst.latencyMs.p95Ms} | ${inst.latencyMs.p99Ms} |`,
    ),
    '',
    '### Database Pool & Process Telemetry',
    '',
    metrics.databasePoolStats === 'UNAVAILABLE'
      ? '- **Database Pool Stats**: UNAVAILABLE'
      : `- **Database Connections (` +
        metrics.databasePoolStats.source +
        `)**: active=${metrics.databasePoolStats.activeConnections}, idle=${metrics.databasePoolStats.idleConnections}, total=${metrics.databasePoolStats.totalConnectionsForDb}; API internal pool stats=${metrics.databasePoolStats.apiInternalPoolStats}`,
    typeof metrics.apiProcessMemory === 'string'
      ? `- **API Process Memory**: ${metrics.apiProcessMemory}`
      : `- **API Process Memory**: ${Object.entries(metrics.apiProcessMemory)
          .map(
            ([url, info]) =>
              `${url} (pid=${info.pid}, rss=${info.rssBytes !== null ? `${(info.rssBytes / (1024 * 1024)).toFixed(1)} MB` : 'UNAVAILABLE'})`,
          )
          .join('; ')}`,
    '',
    '## 4. Database Correctness Verification',
    '',
    `- **Overall Correctness**: **${correctness.passed ? 'PASSED' : 'FAILED'}** (DB verified: ${correctness.databaseVerified})`,
    `- **Expected Unique Accepted Events vs. DB Committed**: ${correctness.expectedUniqueAcceptedEvents} vs. ${correctness.committedUniqueEventsInDb}`,
    `- **Duplicate Row Violations / Audit ID Mismatches / Extra Rows**: ${correctness.duplicateEventRowViolations} / ${correctness.duplicateAuditIdMismatches} / ${correctness.extraRowsCreatedByDuplicates}`,
    `- **Evidence Hash Mismatches (Checked ${correctness.evidenceHashCheckedCount})**: ${correctness.evidenceHashMismatches}`,
    `- **Policy Traceability Mismatches**: ${correctness.policyTraceabilityMismatches}`,
    `- **Rejected Inputs Persisted / Unexpected 500s / Valid Failures / Malformed Mismatches / Silently Lost**: ${correctness.rejectedEventsPersistedCount} / ${correctness.unexpected500Count} / ${correctness.unexpectedValidFailures} / ${correctness.unexpectedMalformedOutcomes} / ${correctness.silentlyLostAcceptedCount}`,
    ...correctness.details.map((d) => `- ${d}`),
    '',
    '## 5. Independent Multi-Instance Coordination Check',
    '',
    `- **Executed**: ${independentInstanceCheck.executed} | **Passed**: ${independentInstanceCheck.passed}`,
    `- **Shared Event ID**: \`${independentInstanceCheck.sharedEventId}\``,
    `- **Concurrent Requests / 201 / 200 / DB Rows**: ${independentInstanceCheck.totalConcurrentRequests} / ${independentInstanceCheck.created201Count} / ${independentInstanceCheck.duplicate200Count} / ${independentInstanceCheck.committedDbRows ?? 'UNAVAILABLE'}`,
    `- **Cross-Instance Read / Replay**: ${independentInstanceCheck.crossInstanceReadPassed} / ${independentInstanceCheck.crossInstanceReplayPassed}`,
    `- **Detail**: ${independentInstanceCheck.detail}`,
    '',
    '## 6. Failure & Recovery Scenarios',
    '',
    '| Scenario | Status | Duplicate Rows | Recovered | Duration (ms) | Outcome |',
    '|---|---|---|---|---|---|',
    ...report.failureRecoveryScenarios.map(
      (s) =>
        `| ${s.name} | ${s.status} | ${s.duplicateRowsFound ?? 'N/A'} | ${s.recoveredRequests} | ${s.durationMs} | ${s.observedOutcome} |`,
    ),
    '',
    '## 7. Unexecuted or Failed Checks',
    '',
    ...(report.unexecutedOrFailedChecks.length > 0
      ? report.unexecutedOrFailedChecks.map((item) => `- ${item}`)
      : ['- None (all configured checks executed and passed).']),
    '',
  ];

  return lines.join('\n');
}

export function writeBenchmarkReports(outDir: string, report: BenchmarkReport): {
  jsonPath: string;
  markdownPath: string;
  latestJsonPath: string;
  latestMarkdownPath: string;
} {
  const absDir = path.resolve(process.cwd(), outDir);
  fs.mkdirSync(absDir, { recursive: true });

  const safeStamp = report.generatedAt.replace(/[:.]/g, '-');
  const baseName = `benchmark-${report.configuration.profile}-${safeStamp}`;
  const jsonPath = path.join(absDir, `${baseName}.json`);
  const markdownPath = path.join(absDir, `${baseName}.md`);
  const latestJsonPath = path.join(absDir, `latest-${report.configuration.profile}.json`);
  const latestMarkdownPath = path.join(absDir, `latest-${report.configuration.profile}.md`);

  const jsonBody = JSON.stringify(report, null, 2);
  const mdBody = renderMarkdownReport(report);

  fs.writeFileSync(jsonPath, jsonBody, 'utf8');
  fs.writeFileSync(markdownPath, mdBody, 'utf8');
  fs.writeFileSync(latestJsonPath, jsonBody, 'utf8');
  fs.writeFileSync(latestMarkdownPath, mdBody, 'utf8');

  return { jsonPath, markdownPath, latestJsonPath, latestMarkdownPath };
}
