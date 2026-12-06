import { PostgresStore } from './postgresStore.js';
import { SqliteStore } from './sqliteStore.js';
import type { DatabaseDialect, VoiceGuardStore } from './types.js';

let activeStore: VoiceGuardStore | null = null;
let activeDatabaseUrl: string | undefined;

export function selectDatabaseDialect(databaseUrl = process.env.DATABASE_URL): DatabaseDialect {
  return databaseUrl && databaseUrl.trim().length > 0 ? 'postgresql' : 'sqlite';
}

export function getStore(): VoiceGuardStore {
  const configuredUrl = process.env.DATABASE_URL?.trim() || undefined;
  if (!activeStore || activeDatabaseUrl !== configuredUrl) {
    activeDatabaseUrl = configuredUrl;
    activeStore = configuredUrl ? new PostgresStore(configuredUrl) : new SqliteStore();
  }
  return activeStore;
}

export async function initDatabase(): Promise<VoiceGuardStore> {
  const store = getStore();
  await store.init();
  return store;
}

export async function closeDatabase(): Promise<void> {
  if (!activeStore) return;
  const storeToClose = activeStore;
  activeStore = null;
  activeDatabaseUrl = undefined;
  await storeToClose.close();
}

export { PostgresStore } from './postgresStore.js';
export { SqliteStore } from './sqliteStore.js';
export { percentile } from './utils.js';
export type { DatabaseDialect, IngestConversationInput, ListAuditsFilter, VoiceGuardStore } from './types.js';
