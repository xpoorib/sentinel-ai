import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createPool } from './db.js';
const pool = createPool(process.env.DATABASE_URL || '');
const client = await pool.connect();
try {
  await client.query('SELECT pg_advisory_lock(74216012)');
  await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())');
  const dir = resolve(process.cwd(), 'migrations');
  for (const file of (await readdir(dir)).filter(f => /^\d+.*\.sql$/.test(f)).sort()) {
    const exists = await client.query('SELECT name FROM schema_migrations WHERE name = $1', [file]);
    if (exists.rowCount) continue;
    await client.query('BEGIN');
    try {
      await client.query(await readFile(resolve(dir, file), 'utf8'));
      await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
      await client.query('COMMIT');
      console.log(`Applied ${file}`);
    } catch (error) { await client.query('ROLLBACK'); throw error; }
  }
} finally { await client.query('SELECT pg_advisory_unlock(74216012)'); client.release(); await pool.end(); }
