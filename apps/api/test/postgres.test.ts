import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { hashPassword } from '../src/security.js';
import express from 'express';
import { createClient, sentinelMiddleware } from '../../../packages/node/src/index.js';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const url = process.env.SENTINEL_TEST_DATABASE_URL;
test('real PostgreSQL: atomic audit rollback and concurrent rate limits', { skip: !url }, async () => {
  const schema = `sentinel_test_${randomUUID().replaceAll('-', '')}`;
  const root = new pg.Pool({ connectionString: url });
  await root.query(`CREATE SCHEMA ${schema}`);
  const pool = new pg.Pool({ connectionString: url, options: `-c search_path=${schema}` });
  try {
    for (const file of ['001_foundation.sql', '002_rate_limits.sql', '003_approval_workflow.sql', '004_retention.sql']) {
      await pool.query(await readFile(new URL(`../migrations/${file}`, import.meta.url), 'utf8'));
    }
    await pool.query('INSERT INTO users (id,username,password_hash,role) VALUES ($1,$2,$3,$4)', ['admin', 'admin', await hashPassword('a-strong-test-password'), 'admin']);
    const app = createApp(pool);
    const login = await request(app).post('/api/v1/auth/login').send({username:'admin', password:'a-strong-test-password'});
    assert.equal(login.status, 200);
    const authorization = `Bearer ${login.body.token}`;
    await pool.query("ALTER TABLE audit_logs ADD CONSTRAINT test_reject_audit CHECK (action <> 'application.created')");
    const rejected = await request(app).post('/api/v1/applications').set('Authorization', authorization).send({name:'Must roll back'});
    assert.equal(rejected.status, 500);
    assert.equal(Number((await pool.query('SELECT count(*) AS count FROM applications')).rows[0].count), 0);
    await pool.query('ALTER TABLE audit_logs DROP CONSTRAINT test_reject_audit');
    const created = await request(app).post('/api/v1/applications').set('Authorization', authorization).send({name:'Test'});
    assert.equal(created.status, 201);
    const key = await request(app).post(`/api/v1/applications/${created.body.id}/credentials`).set('Authorization', authorization);
    assert.equal(key.status, 201);
    const event = {eventType:'request.detected', severity:'low', occurredAt:'2025-01-01T00:00:00Z'};
    const events = await Promise.all(Array.from({length: 121}, () => request(app).post('/api/v1/events').set('Authorization', `Bearer ${key.body.token}`).send(event)));
    assert.equal(events.filter(r => r.status === 201).length, 120);
    assert.equal(events.filter(r => r.status === 429).length, 1);
    const logins = await Promise.all(Array.from({length: 10}, () => request(app).post('/api/v1/auth/login').send({username:'admin',password:'wrong'})));
    assert.equal(logins.filter(r => r.status === 401).length, 9);
    assert.equal(logins.filter(r => r.status === 429).length, 1);
  } finally {
    await pool.end();
    await root.query(`DROP SCHEMA ${schema} CASCADE`);
    await root.end();
  }
});

test('real PostgreSQL: user creation and password-change session revocation', { skip: !url }, async () => {
  const schema = `sentinel_test_${randomUUID().replaceAll('-', '')}`;
  const root = new pg.Pool({ connectionString: url });
  await root.query(`CREATE SCHEMA ${schema}`);
  const pool = new pg.Pool({ connectionString: url, options: `-c search_path=${schema}` });
  try {
    for (const file of ['001_foundation.sql', '002_rate_limits.sql', '003_approval_workflow.sql', '004_retention.sql']) {
      await pool.query(await readFile(new URL(`../migrations/${file}`, import.meta.url), 'utf8'));
    }
    await pool.query('INSERT INTO users (id,username,password_hash,role) VALUES ($1,$2,$3,$4)', ['admin', 'admin', await hashPassword('a-strong-test-password'), 'admin']);
    const app = createApp(pool);
    const login = await request(app).post('/api/v1/auth/login').send({username: 'admin', password: 'a-strong-test-password'});
    assert.equal(login.status, 200);
    const authorization = `Bearer ${login.body.token}`;
    const second = await request(app).post('/api/v1/auth/login').send({username: 'admin', password: 'a-strong-test-password'});
    assert.equal(second.status, 200);
    const viewer = {username: 'bob', password: 'viewer-test-password'};
    assert.equal((await request(app).post('/api/v1/users').set('Authorization', authorization).send(viewer)).status, 201);
    assert.equal((await request(app).post('/api/v1/users').set('Authorization', authorization).send(viewer)).status, 409);
    const changed = await request(app).post('/api/v1/auth/password').set('Authorization', authorization).send({currentPassword: 'a-strong-test-password', newPassword: 'another-strong-test-password'});
    assert.equal(changed.status, 204);
    assert.equal((await request(app).get('/api/v1/applications').set('Authorization', `Bearer ${second.body.token}`)).status, 401);
    assert.equal((await request(app).post('/api/v1/auth/login').send({username:'admin', password:'a-strong-test-password'})).status, 401);
    assert.equal((await request(app).post('/api/v1/auth/login').send({username:'admin', password:'another-strong-test-password'})).status, 200);
  } finally {
    await pool.end();
    await root.query(`DROP SCHEMA ${schema} CASCADE`);
    await root.end();
  }
});

test('real PostgreSQL: two-person account approval and rollback', { skip: !url }, async () => {
  const schema = `sentinel_test_${randomUUID().replaceAll('-', '')}`;
  const root = new pg.Pool({ connectionString: url });
  await root.query(`CREATE SCHEMA ${schema}`);
  const pool = new pg.Pool({ connectionString: url, options: `-c search_path=${schema}` });
  try {
    for (const file of ['001_foundation.sql', '002_rate_limits.sql', '003_approval_workflow.sql', '004_retention.sql']) {
      await pool.query(await readFile(new URL(`../migrations/${file}`, import.meta.url), 'utf8'));
    }
    const password = 'strong-approval-test-password';
    const passwordHash = await hashPassword(password);
    for (const [uid, name, role] of [[randomUUID(), 'admin1', 'admin'], [randomUUID(), 'admin2', 'admin'], [randomUUID(), 'reader', 'viewer']]) {
      await pool.query('INSERT INTO users (id,username,password_hash,role) VALUES ($1,$2,$3,$4)', [uid, name, passwordHash, role]);
    }
    const app = createApp(pool);
    const signin = async (username: string) => {
      const result = await request(app).post('/api/v1/auth/login').send({username, password});
      assert.equal(result.status, 200);
      return `Bearer ${result.body.token}`;
    };
    const admin1 = await signin('admin1');
    const admin2 = await signin('admin2');
    const reader = await signin('reader');
    const viewerId = (await pool.query("SELECT id FROM users WHERE username = 'reader'")).rows[0].id;
    const targetAdmin = (await pool.query("SELECT id FROM users WHERE username = 'admin2'")).rows[0].id;
    assert.equal((await request(app).post('/api/v1/approvals').set('Authorization', reader).send({action:'user.disable', targetUserId:viewerId})).status, 403);
    assert.equal((await request(app).post('/api/v1/approvals').set('Authorization', admin1).send({action:'user.disable', targetUserId:targetAdmin})).status, 409);
    const expiring = await request(app).post('/api/v1/approvals').set('Authorization', admin1).send({action:'user.disable', targetUserId:viewerId});
    assert.equal(expiring.status, 201);
    await pool.query('UPDATE approval_requests SET expires_at = $1 WHERE id = $2', [new Date('2000-01-01T00:00:00Z'), expiring.body.id]);
    assert.equal((await request(app).post(`/api/v1/approvals/${expiring.body.id}/approve`).set('Authorization', admin2)).status, 409);
    assert.equal((await request(app).post(`/api/v1/approvals/${expiring.body.id}/cancel`).set('Authorization', admin2)).status, 403);
    assert.equal((await request(app).post(`/api/v1/approvals/${expiring.body.id}/cancel`).set('Authorization', admin1)).status, 200);
    const create = await request(app).post('/api/v1/approvals').set('Authorization', admin1).send({action:'user.disable', targetUserId:viewerId});
    assert.equal(create.status, 201);
    const path = `/api/v1/approvals/${create.body.id}/approve`;
    assert.equal((await request(app).post(path).set('Authorization', admin1)).status, 403);
    assert.equal((await request(app).get('/api/v1/events').set('Authorization', reader)).status, 200);
    assert.equal((await request(app).post(path).set('Authorization', admin2)).status, 200);
    assert.equal((await request(app).post(path).set('Authorization', admin2)).status, 409);
    assert.equal((await request(app).get('/api/v1/events').set('Authorization', reader)).status, 401);
    assert.equal((await request(app).post('/api/v1/auth/login').send({username:'reader',password})).status, 401);
    const restore = await request(app).post('/api/v1/approvals').set('Authorization', admin2).send({action:'user.enable', targetUserId:viewerId});
    assert.equal(restore.status, 201);
    assert.equal((await request(app).post(`/api/v1/approvals/${restore.body.id}/approve`).set('Authorization', admin1)).status, 200);
    assert.equal((await request(app).get('/api/v1/events').set('Authorization', reader)).status, 401);
    assert.equal((await request(app).post('/api/v1/auth/login').send({username:'reader',password})).status, 200);
    const audits = await pool.query("SELECT action FROM audit_logs WHERE action IN ('user.disable','user.enable','approval.approved')");
    assert.equal(audits.rows.length, 4);
  } finally {
    await pool.end();
    await root.query(`DROP SCHEMA ${schema} CASCADE`);
    await root.end();
  }
});

test('real PostgreSQL: retention policy requires approval and supports restoring archived events', { skip: !url }, async () => {
  const schema = `sentinel_test_${randomUUID().replaceAll('-', '')}`;
  const root = new pg.Pool({ connectionString: url });
  await root.query(`CREATE SCHEMA ${schema}`);
  const pool = new pg.Pool({ connectionString: url, options: `-c search_path=${schema}` });
  try {
    for (const file of ['001_foundation.sql', '002_rate_limits.sql', '003_approval_workflow.sql', '004_retention.sql']) {
      await pool.query(await readFile(new URL(`../migrations/${file}`, import.meta.url), 'utf8'));
    }
    const password = 'strong-retention-test-password';
    const passwordHash = await hashPassword(password);
    for (const [uid, name] of [[randomUUID(), 'admin1'], [randomUUID(), 'admin2']]) {
      await pool.query('INSERT INTO users (id,username,password_hash,role) VALUES ($1,$2,$3,$4)', [uid, name, passwordHash, 'admin']);
    }
    const app = createApp(pool);
    const signin = async (username: string) => {
      const result = await request(app).post('/api/v1/auth/login').send({username, password});
      assert.equal(result.status, 200);
      return `Bearer ${result.body.token}`;
    };
    const admin1 = await signin('admin1'); const admin2 = await signin('admin2');
    const created = await request(app).post('/api/v1/applications').set('Authorization', admin1).send({name:'App'});
    assert.equal(created.status, 201); const applicationId = created.body.id;
    assert.equal((await request(app).put(`/api/v1/applications/${applicationId}/retention`).set('Authorization', admin1).send({days:29})).status, 400);
    assert.equal((await request(app).put(`/api/v1/applications/${applicationId}/retention`).set('Authorization', admin1).send({days:30})).status, 200);
    const otherApp = randomUUID();
    await pool.query('INSERT INTO applications (id,name) VALUES ($1,$2)', [otherApp,'Other']);
    const oldId = randomUUID(); const newId = randomUUID(); const otherId = randomUUID();
    for (const [eventId, appId, createdAt] of [[oldId,applicationId,'2020-01-01'],[newId,applicationId,new Date().toISOString()],[otherId,otherApp,'2020-01-01']]) {
      await pool.query('INSERT INTO security_events (id, application_id, event_type, severity, occurred_at, created_at) VALUES ($1,$2,$3,$4,$5,$6)', [eventId, appId, 'test', 'low', new Date(), createdAt]);
    }
    const path = `/api/v1/applications/${applicationId}/retention/requests`;
    const cancelled = await request(app).post(path).set('Authorization', admin1).send({action:'archive'});
    assert.equal(cancelled.status, 201);
    assert.equal((await request(app).post(`${path}/${cancelled.body.id}/cancel`).set('Authorization', admin2)).status, 403);
    assert.equal((await request(app).post(`${path}/${cancelled.body.id}/cancel`).set('Authorization', admin1)).status, 200);
    assert.equal((await request(app).post(`${path}/${cancelled.body.id}/approve`).set('Authorization', admin2)).status, 409);
    const archive = await request(app).post(path).set('Authorization', admin1).send({action:'archive'});
    assert.equal(archive.status, 201);
    assert.equal((await request(app).post(`${path}/${archive.body.id}/approve`).set('Authorization', admin1)).status, 403);
    const approved = await request(app).post(`${path}/${archive.body.id}/approve`).set('Authorization', admin2);
    assert.equal(approved.status, 200); assert.equal(approved.body.affectedCount, 1);
    assert.equal((await request(app).post(`${path}/${archive.body.id}/approve`).set('Authorization', admin2)).status, 409);
    const events = await request(app).get('/api/v1/events').set('Authorization', admin1);
    assert.equal(events.body.events.length, 2);
    assert.ok(events.body.events.every((row: {id: string}) => row.id !== oldId));
    assert.equal(Number((await pool.query('SELECT count(*) AS count FROM security_events')).rows[0].count), 3);
    const restore = await request(app).post(path).set('Authorization', admin2).send({action:'restore',archiveBatchId:archive.body.id});
    assert.equal(restore.status, 201);
    const restored = await request(app).post(`${path}/${restore.body.id}/approve`).set('Authorization', admin1);
    assert.equal(restored.status, 200); assert.equal(restored.body.affectedCount, 1);
    assert.equal((await request(app).get('/api/v1/events').set('Authorization', admin1)).body.events.length, 3);
    const audit = await pool.query("SELECT action FROM audit_logs WHERE action IN ('retention.archive','retention.restore')");
    assert.equal(audit.rows.length, 2);
  } finally {
    await pool.end();
    await root.query(`DROP SCHEMA ${schema} CASCADE`);
    await root.end();
  }
});


test('real PostgreSQL: Node and Python middleware deliver events to the API', { skip: !url }, async () => {
  const schema = `sentinel_test_${randomUUID().replaceAll('-', '')}`;
  const root = new pg.Pool({ connectionString: url });
  await root.query(`CREATE SCHEMA ${schema}`);
  const pool = new pg.Pool({ connectionString: url, options: `-c search_path=${schema}` });
  let server: ReturnType<ReturnType<typeof createApp>['listen']> | undefined;
  try {
    for (const file of ['001_foundation.sql', '002_rate_limits.sql', '003_approval_workflow.sql', '004_retention.sql']) {
      await pool.query(await readFile(new URL(`../migrations/${file}`, import.meta.url), 'utf8'));
    }
    await pool.query('INSERT INTO users (id,username,password_hash,role) VALUES ($1,$2,$3,$4)', [randomUUID(), 'admin', await hashPassword('a-strong-test-password'), 'admin']);
    const api = createApp(pool);
    const login = await request(api).post('/api/v1/auth/login').send({username:'admin',password:'a-strong-test-password'});
    assert.equal(login.status, 200);
    const auth = `Bearer ${login.body.token}`;
    const application = await request(api).post('/api/v1/applications').set('Authorization', auth).send({name:'Integration test'});
    assert.equal(application.status, 201);
    const credential = await request(api).post(`/api/v1/applications/${application.body.id}/credentials`).set('Authorization', auth);
    assert.equal(credential.status, 201);
    server = api.listen(0, '127.0.0.1');
    await new Promise<void>(resolve => server!.once('listening', resolve));
    const address = server.address(); assert.ok(address && typeof address !== 'string');
    const endpoint = `http://127.0.0.1:${address.port}`;
    const client = createClient({ endpoint, token:credential.body.token, allowInsecureLocalhost:true });
    const pending: Promise<unknown>[] = [];
    const host = express();
    host.use(sentinelMiddleware({ send(event) { const promise = client.send(event); pending.push(promise); return promise; } }));
    host.use((_req, res) => res.sendStatus(204));
    assert.equal((await request(host).get('/%252e%252e%252fprivate?token=secret')).status, 204);
    assert.equal(pending.length, 1);
    assert.deepEqual(await pending[0], {ok:true});
    const python = [
      'from sentinel_integration import Reporter, SentinelMiddleware',
      'import os',
      'r=Reporter(os.environ["TEST_ENDPOINT"], os.environ["TEST_TOKEN"], allow_insecure_localhost=True)',
      'def app(env, start):',
      ' start("204 No Content", []); return []',
      'SentinelMiddleware(app,r)({"PATH_INFO":"/../private", "QUERY_STRING":"token=secret"}, lambda status,headers: None)',
      'assert r.close(5)',
    ].join('\n');
    await promisify(execFile)('python3', ['-c', python], { env: {...process.env, TEST_ENDPOINT:endpoint, TEST_TOKEN:credential.body.token, PYTHONPATH: new URL('../../../integrations/python', import.meta.url).pathname } });
    const events = await pool.query('SELECT application_id, event_type, rule_id FROM security_events ORDER BY created_at');
    assert.equal(events.rows.length, 2);
    assert.ok(events.rows.every(row => row.application_id === application.body.id && row.rule_id === 'path.traversal'));
    assert.ok(!JSON.stringify(events.rows).includes('private')); assert.ok(!JSON.stringify(events.rows).includes('secret'));
  } finally {
    if (server) await new Promise<void>((resolve, reject) => server!.close(err => err ? reject(err) : resolve()));
    await pool.end();
    await root.query(`DROP SCHEMA ${schema} CASCADE`);
    await root.end();
  }
});
