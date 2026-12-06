import type { ListAuditsFilter, VoiceGuardStore } from './types.js';

type SqliteDbModule = typeof import('../db.js');

export class SqliteStore implements VoiceGuardStore {
  readonly dialect = 'sqlite' as const;
  private modPromise: Promise<SqliteDbModule> | null = null;

  private getModule(): Promise<SqliteDbModule> {
    if (!this.modPromise) {
      this.modPromise = import('../db.js');
    }
    return this.modPromise;
  }

  async init(): Promise<void> {
    const mod = await this.getModule();
    mod.ensureDefaultPolicies();
  }

  async ping(): Promise<void> {
    const mod = await this.getModule();
    mod.db.prepare('SELECT 1').get();
  }

  async close(): Promise<void> {
    if (!this.modPromise) return;
    const mod = await this.modPromise;
    try {
      mod.db.close();
    } catch {
      // Ignore if already closed (e.g., during test teardown)
    }
  }

  async ensureDefaultPolicies() {
    const mod = await this.getModule();
    mod.ensureDefaultPolicies();
  }

  async countAudits(): Promise<number> {
    const mod = await this.getModule();
    const row = mod.db.prepare('SELECT COUNT(*) as count FROM audit_records').get() as { count: number };
    return Number(row.count);
  }

  async listPolicyVersions() {
    const mod = await this.getModule();
    return mod.listPolicyVersions();
  }

  async getPolicyVersion(version: string) {
    const mod = await this.getModule();
    return mod.getPolicyVersion(version);
  }

  async createPolicyVersion(params: Parameters<VoiceGuardStore['createPolicyVersion']>[0]) {
    const mod = await this.getModule();
    return mod.createPolicyVersion(params);
  }

  async getAuditById(id: string) {
    const mod = await this.getModule();
    return mod.getAuditById(id);
  }

  async getAuditByEventId(eventId: string) {
    const mod = await this.getModule();
    return mod.getAuditByEventId(eventId);
  }

  async ingestAndAuditConversation(input: Parameters<VoiceGuardStore['ingestAndAuditConversation']>[0]) {
    const mod = await this.getModule();
    return mod.ingestAndAuditConversation(input);
  }

  async listAudits(filters?: ListAuditsFilter) {
    const mod = await this.getModule();
    return mod.listAudits(filters);
  }

  async replayAuditById(auditId: string) {
    const mod = await this.getModule();
    return mod.replayAuditById(auditId);
  }

  async listReplaysForAudit(auditId?: string) {
    const mod = await this.getModule();
    return mod.listReplaysForAudit(auditId);
  }

  async saveSemanticAdvisory(auditId: string, semanticJson: string) {
    const mod = await this.getModule();
    mod.saveSemanticAdvisory(auditId, semanticJson);
  }

  async recordAdversarialRun(run: Parameters<VoiceGuardStore['recordAdversarialRun']>[0]) {
    const mod = await this.getModule();
    return mod.recordAdversarialRun(run);
  }

  async listAdversarialRuns() {
    const mod = await this.getModule();
    return mod.listAdversarialRuns();
  }

  async recordWorkloadRun(run: Parameters<VoiceGuardStore['recordWorkloadRun']>[0]) {
    const mod = await this.getModule();
    return mod.recordWorkloadRun(run);
  }

  async listWorkloadRuns() {
    const mod = await this.getModule();
    return mod.listWorkloadRuns();
  }

  async logProcessingFailure(params: Parameters<VoiceGuardStore['logProcessingFailure']>[0]) {
    const mod = await this.getModule();
    return mod.logProcessingFailure(params);
  }

  async listProcessingFailures() {
    const mod = await this.getModule();
    return mod.listProcessingFailures();
  }

  async computeOverviewMetrics(includeSeeded = true) {
    const mod = await this.getModule();
    return mod.computeOverviewMetrics(includeSeeded);
  }
}
