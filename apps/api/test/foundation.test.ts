import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { newDb } from 'pg-mem';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { hashPassword, digest } from '../src/security.js';

async function setup() {
  const memory = newDb();
  memory.public.none(await readFile(new URL('../migrations/001_foundation.sql', import.meta.url), 'utf8'));
  memory.public.none(await readFile(new URL('../migrations/002_rate_limits.sql', import.meta.url), 'utf8'));
  memory.public.none(await readFile(new URL('../migrations/003_approval_workflow.sql', import.meta.url), 'utf8'));
  memory.public.none(await readFile(new URL('../migrations/004_retention.sql', import.meta.url), 'utf8'));
  const adapter = memory.adapters.createPg();
  const pool = new adapter.Pool();
  const password = 'correct-horse-battery-staple';
  await pool.query('INSERT INTO users (id, username, password_hash, role) VALUES ($1,$2,$3,$4)', ['admin-id', 'admin', await hashPassword(password), 'admin']);
  await pool.query('INSERT INTO users (id, username, password_hash, role) VALUES ($1,$2,$3,$4)', ['viewer-id', 'viewer', await hashPassword(password), 'viewer']);
  const app = createApp(pool);
  async function login(username: string) {
    const response = await request(app).post('/api/v1/auth/login').send({username, password});
    assert.equal(response.status, 200);
    return response.body.token as string;
  }
  return { app, pool, login };
}
const auth = (token: string) => `Bearer ${token}`;

test('authentication, role authorization, expiration and logout', async () => {
  const { app, pool, login } = await setup();
  assert.equal((await request(app).get('/api/v1/applications')).status, 401);
  assert.equal((await request(app).post('/api/v1/auth/login').send({username:'admin',password:'wrong'})).status, 401);
  const viewer = await login('viewer');
  assert.equal((await request(app).post('/api/v1/applications').set('Authorization', auth(viewer)).send({name:'test'})).status, 403);
  assert.equal((await request(app).get('/api/v1/audit-logs').set('Authorization', auth(viewer))).status, 403);
  const admin = await login('admin');
  assert.equal((await request(app).post('/api/v1/auth/logout').set('Authorization', auth(admin))).status, 204);
  assert.equal((await request(app).get('/api/v1/applications').set('Authorization', auth(admin))).status, 401);
  await pool.query('UPDATE sessions SET expires_at = $1 WHERE token_hash = $2', [new Date('2000-01-01'), digest(viewer)]);
  assert.equal((await request(app).get('/api/v1/events').set('Authorization', auth(viewer))).status, 401);
  await pool.end();
});

test('application credentials are scoped, hashed, revocable and events reject sensitive fields', async () => {
  const { app, pool, login } = await setup();
  const admin = await login('admin');
  const create = await request(app).post('/api/v1/applications').set('Authorization', auth(admin)).send({name:'Example'});
  assert.equal(create.status, 201); assert.equal(create.body.mode, 'monitor');
  const applicationId = create.body.id as string;
  assert.equal((await request(app).patch(`/api/v1/applications/${applicationId}`).set('Authorization', auth(admin)).send({name:'Updated',mode:'automatic'})).status, 400);
  const credential = await request(app).post(`/api/v1/applications/${applicationId}/credentials`).set('Authorization', auth(admin)).send();
  assert.equal(credential.status, 201);
  const value = credential.body.token as string;
  const stored = await pool.query('SELECT token_hash FROM application_credentials WHERE id = $1', [credential.body.id]);
  assert.equal(stored.rows[0].token_hash, digest(value)); assert.notEqual(stored.rows[0].token_hash, value);
  const event = {eventType:'request.detected', severity:'low', occurredAt:'2025-01-01T00:00:00Z'};
  assert.equal((await request(app).post('/api/v1/events').set('Authorization', auth(value)).send({...event, password:'secret'})).status, 400);
  assert.equal((await request(app).post('/api/v1/events').set('Authorization', auth(admin)).send(event)).status, 401);
  assert.equal((await request(app).post('/api/v1/events').set('Authorization', auth(value)).send(event)).status, 201);
  const events = await request(app).get('/api/v1/events').set('Authorization', auth(admin));
  assert.equal(events.status, 200); assert.equal(events.body.events[0].application_id, applicationId);
  assert.equal((await request(app).delete(`/api/v1/applications/${applicationId}/credentials/${credential.body.id}`).set('Authorization', auth(admin))).status, 204);
  assert.equal((await request(app).post('/api/v1/events').set('Authorization', auth(value)).send(event)).status, 401);
  const audit = await request(app).get('/api/v1/audit-logs').set('Authorization', auth(admin));
  assert.equal(audit.status, 200); assert.ok(audit.body.auditLogs.some((entry: {action:string}) => entry.action === 'credential.revoked'));
  assert.ok(!JSON.stringify(audit.body).includes(value));
  await pool.end();
});

test('health, malformed input and database integrity', async () => {
  const {app, pool, login} = await setup();
  assert.equal((await request(app).get('/health/live')).status, 200);
  assert.equal((await request(app).get('/health/ready')).status, 200);
  assert.equal((await request(app).post('/api/v1/auth/login').set('Content-Type','application/json').send('{')).status, 400);
  const admin = await login('admin');
  assert.equal((await request(app).post('/api/v1/applications').set('Authorization', auth(admin)).send({name:''})).status, 400);
  await assert.rejects(pool.query('INSERT INTO security_events (id, application_id, event_type, severity, occurred_at) VALUES ($1,$2,$3,$4,$5)', ['x','missing','test','low',new Date()]));
  await pool.end();
});

test('database failures do not expose internals and readiness fails closed', async () => {
  const db = { query: async () => { throw new Error('secret database detail'); } } as unknown as import('../src/db.js').Database;
  const app = createApp(db);
  const response = await request(app).get('/health/ready');
  assert.equal(response.status, 500);
  assert.deepEqual(response.body, {error:'internal_error'});
  assert.ok(!response.text.includes('secret'));
  assert.equal((await request(app).get('/health/live')).status, 200);
});

test('viewer provisioning and password change enforce RBAC and revoke sessions', async () => {
  const { app, pool, login } = await setup();
  const admin = await login('admin');
  const viewer = await login('viewer');
  const newUser = { username: 'new.viewer', password: 'a-long-unique-test-password' };
  assert.equal((await request(app).get('/api/v1/users').set('Authorization', auth(viewer))).status, 403);
  assert.equal((await request(app).post('/api/v1/users').set('Authorization', auth(viewer)).send(newUser)).status, 403);
  assert.equal((await request(app).post('/api/v1/users').set('Authorization', auth(admin)).send({...newUser, role: 'admin'})).status, 400);
  const created = await request(app).post('/api/v1/users').set('Authorization', auth(admin)).send(newUser);
  assert.equal(created.status, 201); assert.equal(created.body.role, 'viewer');
  const users = await request(app).get('/api/v1/users').set('Authorization', auth(admin));
  assert.equal(users.status, 200); assert.ok(!JSON.stringify(users.body).includes('password_hash'));
  const otherSession = await login('viewer');
  assert.equal((await request(app).post('/api/v1/auth/password').set('Authorization', auth(viewer)).send({currentPassword: 'wrong', newPassword: 'another-good-test-password'})).status, 401);
  assert.equal((await request(app).get('/api/v1/events').set('Authorization', auth(viewer))).status, 200);
  assert.equal((await request(app).post('/api/v1/auth/password').set('Authorization', auth(viewer)).send({currentPassword: 'correct-horse-battery-staple', newPassword: 'another-good-test-password'})).status, 204);
  assert.equal((await request(app).get('/api/v1/events').set('Authorization', auth(viewer))).status, 401);
  assert.equal((await request(app).get('/api/v1/events').set('Authorization', auth(otherSession))).status, 401);
  assert.equal((await request(app).post('/api/v1/auth/login').send({username:'viewer', password:'correct-horse-battery-staple'})).status, 401);
  assert.equal((await request(app).post('/api/v1/auth/login').send({username:'viewer', password:'another-good-test-password'})).status, 200);
  const audits = await request(app).get('/api/v1/audit-logs').set('Authorization', auth(admin));
  assert.ok(audits.body.auditLogs.some((entry: {action: string}) => entry.action === 'password_change.succeeded'));
  assert.ok(!JSON.stringify(audits.body).includes('another-good-test-password'));
  await pool.end();
});
