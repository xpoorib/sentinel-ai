import { createPool, transaction } from './db.js';
const pool = createPool(process.env.DATABASE_URL || '');
try {
  const result = await transaction(pool, async client => {
    const sessions = await client.query('DELETE FROM sessions WHERE expires_at < $1', [new Date()]);
    const buckets = await client.query('DELETE FROM rate_limit_buckets WHERE window_start < $1', [new Date(Date.now() - 2 * 60 * 1000)]);
    return { sessions: sessions.rowCount, buckets: buckets.rowCount };
  });
  console.log(`Removed ${result.sessions} expired sessions and ${result.buckets} expired rate-limit buckets`);
} finally { await pool.end(); }
