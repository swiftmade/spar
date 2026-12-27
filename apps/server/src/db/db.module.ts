import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { Global, Inject, Logger, Module, OnApplicationShutdown } from '@nestjs/common';
import Database from 'better-sqlite3';
import { drizzle, type BetterSQLite3Database } from 'drizzle-orm/better-sqlite3';
import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { CONFIG, type Config } from '../config.js';
import * as schema from './schema.js';

export const DB = Symbol('DB');
export type Db = BetterSQLite3Database<typeof schema> & { $client: Database.Database };

const MIGRATIONS = resolve(import.meta.dirname, '../../drizzle');

export function openDb(path: string): Db {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const sqlite = new Database(path);
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');
  sqlite.pragma('busy_timeout = 5000');
  // Overwrite what is deleted or replaced: a secret taken out of a finding would stay readable in the file.
  sqlite.pragma('secure_delete = ON');
  const db = drizzle(sqlite, { schema });
  migrate(db, { migrationsFolder: MIGRATIONS });
  // Once: spar wrote without secure_delete before, which left old copies all over the file.
  if (sqlite.pragma('user_version', { simple: true }) === 0) {
    try {
      sqlite.exec('VACUUM');
      sqlite.pragma('user_version = 1');
      sqlite.pragma('wal_checkpoint(TRUNCATE)');
    } catch (e) {
      // It needs as much free disk space as the database takes. Not worth staying down for.
      new Logger('Database').warn(`Could not clear old copies of data from the database file; the next start tries again: ${(e as Error).message}`);
    }
  }
  return db;
}

@Global()
@Module({
  providers: [{ provide: DB, inject: [CONFIG], useFactory: (config: Config) => openDb(config.databasePath) }],
  exports: [DB],
})
export class DbModule implements OnApplicationShutdown {
  constructor(@Inject(DB) private readonly db: Db) {}

  onApplicationShutdown() {
    this.db.$client.close();
  }
}
