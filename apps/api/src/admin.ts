import { createPool, transaction } from './db.js';
import { hashPassword, id } from './security.js';
const username = process.env.SENTINEL_ADMIN_USERNAME;
const password = process.env.SENTINEL_ADMIN_PASSWORD;
if (!username || !/^[a-zA-Z0-9_.@-]{3,100}$/.test(username) || !password || password.length < 14 || password.length > 256) {
  throw new Error('Set SENTINEL_ADMIN_USERNAME (3-100 safe characters) and SENTINEL_ADMIN_PASSWORD (14-256 characters)');
}
const pool = createPool(process.env.DATABASE_URL || '');
try {
  const userId = id();
  const passwordHash = await hashPassword(password);
  await transaction(pool, async client => {
    await client.query('INSERT INTO users (id, username, password_hash, role) VALUES ($1,$2,$3,$4)', [userId, username, passwordHash, 'admin']);
    await client.query('INSERT INTO audit_logs (id, actor_type, actor_id, action, target_type, target_id) VALUES ($1,$2,$3,$4,$5,$6)', [id(), 'operator', 'cli', 'user.created', 'user', userId]);
  });
  console.log(`Created administrator ${username}`);
} finally { await pool.end(); }
