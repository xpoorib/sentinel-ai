import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import request from 'supertest';
import { createClient, sentinelMiddleware, type SecurityEvent } from '../src/index.js';

const token = 'A'.repeat(43);
test('monitor-only middleware sends findings and never sends path or query contents', async () => {
  const events: SecurityEvent[] = [];
  const app = express();
  app.use(sentinelMiddleware({ async send(event) { events.push(event); return {ok:true}; } }));
  app.use((_req, res) => res.sendStatus(204));
  const response = await request(app).get('/%252e%252e%252fprivate?password=secret');
  assert.equal(response.status, 204);
  assert.equal(events.length, 1); assert.equal(events[0]?.ruleId, 'path.traversal');
  assert.ok(!JSON.stringify(events).includes('secret')); assert.ok(!JSON.stringify(events).includes('private'));
});

test('client authenticates and posts only structured event to configured local test server', async () => {
  let received = ''; let auth = ''; let path = '';
  const server = http.createServer((req, res) => {
    auth = req.headers.authorization || ''; path = req.url || '';
    req.on('data', chunk => { received += chunk; }); req.on('end', () => { res.writeHead(201).end('{}'); });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address(); assert.ok(address && typeof address !== 'string');
    const client = createClient({endpoint:`http://127.0.0.1:${address.port}`, token, allowInsecureLocalhost:true});
    const outcome = await client.send({eventType:'request.detected', severity:'high', ruleId:'path.traversal', occurredAt:'2025-01-01T00:00:00Z', secret:'must-not-send'} as SecurityEvent);
    assert.ok(!received.includes('must-not-send'));
    assert.deepEqual(await client.send({eventType:'bad value',severity:'high',occurredAt:'2025-01-01T00:00:00Z'}), {ok:false,reason:'invalid_event'});
    assert.deepEqual(outcome, {ok:true}); assert.equal(auth, `Bearer ${token}`); assert.equal(path, '/api/v1/events');
    assert.equal(JSON.parse(received).ruleId, 'path.traversal');
  } finally { await new Promise<void>((resolve, reject) => server.close(err => err ? reject(err) : resolve())); }
});

test('configuration and failures never leak credentials or break host traffic', async () => {
  assert.throws(() => createClient({endpoint:'http://example.com',token}));
  assert.throws(() => createClient({endpoint:'https://user:password@example.com',token}));
  const client = createClient({endpoint:'http://127.0.0.1:1',token,allowInsecureLocalhost:true, timeoutMs:100});
  const result = await client.send({eventType:'request.detected',severity:'high',occurredAt:'2025-01-01T00:00:00Z'});
  assert.deepEqual(result, {ok:false,reason:'network_error'}); assert.ok(!JSON.stringify(result).includes(token));
  const app = express(); app.use(sentinelMiddleware({ send() { throw new Error('sensitive error'); } })); app.use((_req, res) => res.sendStatus(204));
  assert.equal((await request(app).get('/%252e%252e%252fprivate')).status, 204);
});
