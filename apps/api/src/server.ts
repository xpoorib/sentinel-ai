import { createPool } from './db.js';
import { createApp } from './app.js';
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) throw new Error('DATABASE_URL is required');
const port = Number(process.env.PORT || '3000');
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be between 1 and 65535');
const pool = createPool(databaseUrl);
const server = createApp(pool).listen(port, process.env.HOST || '127.0.0.1', () => console.log(`Sentinel API listening on port ${port}`));
for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => { server.close(() => { void pool.end().then(() => process.exit(0)); }); });
