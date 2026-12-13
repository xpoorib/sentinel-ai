import express, { type Request, type Response, type NextFunction } from 'express';
import { z } from 'zod';
import { transaction, type Database } from './db.js';
import { digest, hashPassword, id, token, verifyPassword } from './security.js';

type Principal = { id: string; role: 'admin' | 'viewer' };
type AuthedRequest = Request & { principal?: Principal; applicationId?: string; sessionHash?: string };
type Handler = (req: AuthedRequest, res: Response, next: NextFunction) => Promise<unknown>;
const asyncRoute = (fn: Handler) => (req: AuthedRequest, res: Response, next: NextFunction) => { void fn(req, res, next).catch(next); };
const bearer = (req: Request): string | undefined => /^Bearer ([A-Za-z0-9_-]{43})$/.exec(req.get('authorization') || '')?.[1];
const loginInput = z.object({ username: z.string().min(3).max(100), password: z.string().min(1).max(256) }).strict();
const usernameInput = z.string().regex(/^[a-zA-Z0-9_.@-]{3,100}$/);
const passwordInput = z.string().min(14).max(256);
const newViewerInput = z.object({ username: usernameInput, password: passwordInput }).strict();
const changePasswordInput = z.object({ currentPassword: z.string().min(1).max(256), newPassword: passwordInput }).strict();
const approvalInput = z.object({ action: z.enum(['user.disable', 'user.enable']), targetUserId: z.string().uuid() }).strict();
const retentionPolicyInput = z.object({ days: z.number().int().min(30).max(3650) }).strict();
const retentionRequestInput = z.discriminatedUnion('action', [z.object({ action: z.literal('archive') }).strict(), z.object({ action: z.literal('restore'), archiveBatchId: z.string().uuid() }).strict()]);
const applicationInput = z.object({ name: z.string().trim().min(1).max(100) }).strict();
const eventInput = z.object({ eventType: z.string().regex(/^[a-zA-Z0-9_.-]{1,100}$/), severity: z.enum(['info', 'low', 'medium', 'high', 'critical']), ruleId: z.string().regex(/^[a-zA-Z0-9_.-]{1,100}$/).optional(), occurredAt: z.string().datetime({ offset: true }) }).strict();

export function createApp(db: Database) {
  const app = express();
  app.disable('x-powered-by');
  app.use((_req, res, next) => { res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff'); next(); });
  app.use(express.json({ limit: '16kb', strict: true }));
  const audit = async (actorType: string, actorId: string, action: string, targetType: string, targetId: string, client: Pick<Database, 'query'> = db) => {
    await client.query('INSERT INTO audit_logs (id, actor_type, actor_id, action, target_type, target_id) VALUES ($1,$2,$3,$4,$5,$6)', [id(), actorType, actorId, action, targetType, targetId]);
  };
  // Fixed windows are shared across API instances through PostgreSQL, not proxy headers.
  const limit = (scope: string, maximum: number, identity: (req: AuthedRequest) => string) => asyncRoute(async (req, res, next) => {
    const windowStart = Math.floor(Date.now() / 60000) * 60000;
    const key = digest(`${scope}:${identity(req)}:${windowStart}`);
    const result = await db.query('INSERT INTO rate_limit_buckets (bucket_key, window_start, hits) VALUES ($1,$2,1) ON CONFLICT (bucket_key) DO UPDATE SET hits = rate_limit_buckets.hits + 1 RETURNING hits', [key, new Date(windowStart)]);
    if (result.rows[0].hits > maximum) {
      res.setHeader('Retry-After', String(Math.ceil((windowStart + 60000 - Date.now()) / 1000)));
      return res.status(429).json({ error: 'rate_limited' });
    }
    next();
  });
  const sourceIp = (req: Request) => req.socket.remoteAddress || 'unknown';
  const user = asyncRoute(async (req, res, next) => {
    const value = bearer(req);
    if (!value) return res.status(401).json({ error: 'unauthorized' });
    const hash = digest(value);
    const result = await db.query('SELECT users.id, users.role FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = $1 AND sessions.expires_at > $2 AND users.disabled_at IS NULL', [hash, new Date()]);
    if (!result.rows[0]) return res.status(401).json({ error: 'unauthorized' });
    req.principal = result.rows[0] as Principal; req.sessionHash = hash; next();
  });
  const admin = (req: AuthedRequest, res: Response, next: NextFunction) => req.principal?.role === 'admin' ? next() : res.status(403).json({ error: 'forbidden' });
  const appCredential = asyncRoute(async (req, res, next) => {
    const value = bearer(req);
    if (!value) return res.status(401).json({ error: 'unauthorized' });
    const result = await db.query('SELECT application_id FROM application_credentials WHERE token_hash = $1 AND revoked_at IS NULL', [digest(value)]);
    if (!result.rows[0]) return res.status(401).json({ error: 'unauthorized' });
    req.applicationId = result.rows[0].application_id as string; next();
  });
  app.get('/health/live', (_req, res) => res.json({ status: 'ok' }));
  app.get('/health/ready', asyncRoute(async (_req, res) => { await db.query('SELECT 1'); res.json({ status: 'ok' }); }));
  app.post('/api/v1/auth/login', limit('login', 10, sourceIp), asyncRoute(async (req, res) => {
    const parsed = loginInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const session = token();
    const expiresAt = new Date(Date.now() + 8 * 60 * 60 * 1000);
    const role = await transaction(db, async client => {
      const result = await client.query('SELECT id, role, password_hash, disabled_at FROM users WHERE username = $1 FOR UPDATE', [parsed.data.username]);
      const row = result.rows[0];
      // Perform a password derivation even when the account does not exist.
      const valid = await verifyPassword(parsed.data.password, row?.password_hash || 'scrypt:00000000000000000000000000000000:00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000');
      if (!row || !valid || row.disabled_at) {
        await audit('anonymous', 'unknown', 'login.failed', 'session', 'none', client);
        return null;
      }
      await client.query('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1,$2,$3)', [digest(session), row.id, expiresAt]);
      await audit('user', row.id, 'login.succeeded', 'session', 'current', client);
      return row.role as string;
    });
    if (!role) return res.status(401).json({ error: 'invalid_credentials' });
    return res.json({ token: session, expiresAt: expiresAt.toISOString(), role });
  }));
  app.post('/api/v1/auth/logout', user, asyncRoute(async (req, res) => {
    await transaction(db, async client => {
      await client.query('DELETE FROM sessions WHERE token_hash = $1', [req.sessionHash]);
      await audit('user', req.principal!.id, 'logout', 'session', 'current', client);
    });
    res.status(204).end();
  }));
  app.post('/api/v1/auth/password', user, limit('password-change', 5, req => req.principal!.id), asyncRoute(async (req, res) => {
    const parsed = changePasswordInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    if (parsed.data.currentPassword === parsed.data.newPassword) return res.status(400).json({ error: 'password_unchanged' });
    const newHash = await hashPassword(parsed.data.newPassword);
    const changed = await transaction(db, async client => {
      const result = await client.query('SELECT password_hash FROM users WHERE id = $1 FOR UPDATE', [req.principal!.id]);
      if (!result.rows[0] || !await verifyPassword(parsed.data.currentPassword, result.rows[0].password_hash)) {
        await audit('user', req.principal!.id, 'password_change.failed', 'user', req.principal!.id, client);
        return false;
      }
      await client.query('UPDATE users SET password_hash = $1 WHERE id = $2', [newHash, req.principal!.id]);
      await client.query('DELETE FROM sessions WHERE user_id = $1', [req.principal!.id]);
      await audit('user', req.principal!.id, 'password_change.succeeded', 'user', req.principal!.id, client);
      return true;
    });
    if (!changed) return res.status(401).json({ error: 'invalid_credentials' });
    return res.status(204).end();
  }));
  app.get('/api/v1/users', user, admin, asyncRoute(async (_req, res) => {
    const result = await db.query('SELECT id, username, role, disabled_at, created_at FROM users ORDER BY created_at DESC LIMIT 100');
    res.json({ users: result.rows });
  }));
  app.post('/api/v1/users', user, admin, limit('user-create', 10, req => req.principal!.id), asyncRoute(async (req, res) => {
    const parsed = newViewerInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const userId = id();
    const passwordHash = await hashPassword(parsed.data.password);
    try {
      await transaction(db, async client => {
        await client.query('INSERT INTO users (id, username, password_hash, role) VALUES ($1,$2,$3,$4)', [userId, parsed.data.username, passwordHash, 'viewer']);
        await audit('user', req.principal!.id, 'user.created', 'user', userId, client);
      });
    } catch (error) {
      if ((error as { code?: string }).code === '23505') return res.status(409).json({ error: 'username_unavailable' });
      throw error;
    }
    return res.status(201).json({ id: userId, username: parsed.data.username, role: 'viewer' });
  }));
  // High-impact account changes require a different administrator to approve.
  app.get('/api/v1/approvals', user, admin, asyncRoute(async (_req, res) => {
    const result = await db.query('SELECT id, action, target_user_id, requested_by, status, approved_by, created_at, expires_at, resolved_at FROM approval_requests ORDER BY created_at DESC LIMIT 100');
    res.json({ approvals: result.rows });
  }));
  app.post('/api/v1/approvals', user, admin, asyncRoute(async (req, res) => {
    const parsed = approvalInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const approvalId = id();
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
    const outcome = await transaction(db, async client => {
      const target = await client.query('SELECT id, role, disabled_at FROM users WHERE id = $1 FOR UPDATE', [parsed.data.targetUserId]);
      if (!target.rows[0]) return 'not_found';
      if (target.rows[0].role !== 'viewer') return 'invalid_target';
      const disabled = Boolean(target.rows[0].disabled_at);
      if ((parsed.data.action === 'user.disable') === disabled) return 'invalid_state';
      await client.query('INSERT INTO approval_requests (id, action, target_user_id, requested_by, status, expires_at) VALUES ($1,$2,$3,$4,$5,$6)', [approvalId, parsed.data.action, parsed.data.targetUserId, req.principal!.id, 'pending', expiresAt]);
      await audit('user', req.principal!.id, 'approval.requested', 'approval', approvalId, client);
      return 'created';
    });
    if (outcome === 'not_found') return res.status(404).json({ error: 'not_found' });
    if (outcome !== 'created') return res.status(409).json({ error: outcome });
    return res.status(201).json({ id: approvalId, status: 'pending', expiresAt: expiresAt.toISOString(), ...parsed.data });
  }));
  app.post('/api/v1/approvals/:id/approve', user, admin, asyncRoute(async (req, res) => {
    const outcome = await transaction(db, async client => {
      const found = await client.query('SELECT id, action, target_user_id, requested_by, status, expires_at FROM approval_requests WHERE id = $1 FOR UPDATE', [req.params.id]);
      const approval = found.rows[0];
      if (!approval) return 'not_found';
      if (approval.status !== 'pending') return 'invalid_state';
      if (new Date(approval.expires_at).getTime() <= Date.now()) return 'expired';
      if (approval.requested_by === req.principal!.id) return 'self_approval_forbidden';
      const target = await client.query('SELECT role, disabled_at FROM users WHERE id = $1 FOR UPDATE', [approval.target_user_id]);
      if (!target.rows[0] || target.rows[0].role !== 'viewer') return 'invalid_target';
      const disabled = Boolean(target.rows[0].disabled_at);
      if ((approval.action === 'user.disable') === disabled) return 'invalid_state';
      await client.query('UPDATE users SET disabled_at = $1 WHERE id = $2', [approval.action === 'user.disable' ? new Date() : null, approval.target_user_id]);
      if (approval.action === 'user.disable') await client.query('DELETE FROM sessions WHERE user_id = $1', [approval.target_user_id]);
      await client.query('UPDATE approval_requests SET status = $1, approved_by = $2, resolved_at = $3 WHERE id = $4', ['approved', req.principal!.id, new Date(), approval.id]);
      await audit('user', req.principal!.id, approval.action, 'user', approval.target_user_id, client);
      await audit('user', req.principal!.id, 'approval.approved', 'approval', approval.id, client);
      return 'approved';
    });
    if (outcome === 'not_found') return res.status(404).json({ error: 'not_found' });
    if (outcome === 'self_approval_forbidden') return res.status(403).json({ error: outcome });
    if (outcome !== 'approved') return res.status(409).json({ error: outcome });
    return res.json({ status: 'approved' });
  }));
  app.post('/api/v1/approvals/:id/cancel', user, admin, asyncRoute(async (req, res) => {
    const outcome = await transaction(db, async client => {
      const found = await client.query('SELECT requested_by, status FROM approval_requests WHERE id = $1 FOR UPDATE', [req.params.id]);
      if (!found.rows[0]) return 'not_found';
      if (found.rows[0].status !== 'pending') return 'invalid_state';
      if (found.rows[0].requested_by !== req.principal!.id) return 'forbidden';
      await client.query('UPDATE approval_requests SET status = $1, resolved_at = $2 WHERE id = $3', ['cancelled', new Date(), req.params.id]);
      await audit('user', req.principal!.id, 'approval.cancelled', 'approval', req.params.id!, client);
      return 'cancelled';
    });
    if (outcome === 'not_found') return res.status(404).json({ error: outcome });
    if (outcome === 'forbidden') return res.status(403).json({ error: outcome });
    if (outcome !== 'cancelled') return res.status(409).json({ error: outcome });
    return res.json({ status: 'cancelled' });
  }));
  app.get('/api/v1/applications', user, asyncRoute(async (_req, res) => {
    const result = await db.query('SELECT id, name, mode, retention_days, created_at FROM applications ORDER BY created_at DESC LIMIT 100'); res.json({ applications: result.rows });
  }));
  app.post('/api/v1/applications', user, admin, asyncRoute(async (req, res) => {
    const parsed = applicationInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const appId = id();
    await transaction(db, async client => {
      await client.query('INSERT INTO applications (id, name, mode) VALUES ($1,$2,$3)', [appId, parsed.data.name, 'monitor']);
      await audit('user', req.principal!.id, 'application.created', 'application', appId, client);
    });
    res.status(201).json({ id: appId, name: parsed.data.name, mode: 'monitor' });
  }));
  app.patch('/api/v1/applications/:id', user, admin, asyncRoute(async (req, res) => {
    const parsed = applicationInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const result = await transaction(db, async client => {
      const updated = await client.query('UPDATE applications SET name = $1 WHERE id = $2 RETURNING id, name, mode', [parsed.data.name, req.params.id]);
      if (updated.rows[0]) await audit('user', req.principal!.id, 'application.updated', 'application', req.params.id!, client);
      return updated;
    });
    if (!result.rows[0]) return res.status(404).json({ error: 'not_found' });
    res.json(result.rows[0]);
  }));
  // Retention archives are reversible and never delete event data.
  app.get('/api/v1/applications/:id/retention', user, admin, asyncRoute(async (req, res) => {
    const application = await db.query('SELECT retention_days FROM applications WHERE id = $1', [req.params.id]);
    if (!application.rows[0]) return res.status(404).json({ error: 'not_found' });
    const requests = await db.query('SELECT id, action, cutoff_at, archive_batch_id, requested_by, approved_by, status, affected_count, created_at, expires_at, resolved_at FROM retention_requests WHERE application_id = $1 ORDER BY created_at DESC LIMIT 100', [req.params.id]);
    return res.json({ days: application.rows[0].retention_days, requests: requests.rows });
  }));
  app.put('/api/v1/applications/:id/retention', user, admin, asyncRoute(async (req, res) => {
    const parsed = retentionPolicyInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const updated = await transaction(db, async client => {
      const result = await client.query('UPDATE applications SET retention_days = $1 WHERE id = $2 RETURNING id, retention_days', [parsed.data.days, req.params.id]);
      if (result.rows[0]) await audit('user', req.principal!.id, 'retention.policy_updated', 'application', req.params.id!, client);
      return result.rows[0];
    });
    if (!updated) return res.status(404).json({ error: 'not_found' });
    return res.json({ days: updated.retention_days });
  }));
  app.post('/api/v1/applications/:id/retention/requests', user, admin, asyncRoute(async (req, res) => {
    const parsed = retentionRequestInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const requestId = id();
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
    const outcome = await transaction(db, async client => {
      const appRow = await client.query('SELECT retention_days FROM applications WHERE id = $1 FOR UPDATE', [req.params.id]);
      if (!appRow.rows[0]) return null;
      let cutoff: Date | null = null;
      let batch: string | null = null;
      if (parsed.data.action === 'archive') cutoff = new Date(Date.now() - appRow.rows[0].retention_days * 86400000);
      else {
        batch = parsed.data.archiveBatchId;
        const found = await client.query('SELECT id FROM retention_requests WHERE id = $1 AND application_id = $2 AND action = $3 AND status = $4', [batch, req.params.id, 'archive', 'approved']);
        if (!found.rows[0]) return 'invalid_batch';
      }
      await client.query('INSERT INTO retention_requests (id, application_id, action, cutoff_at, archive_batch_id, requested_by, status, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)', [requestId, req.params.id, parsed.data.action, cutoff, batch, req.principal!.id, 'pending', expiresAt]);
      await audit('user', req.principal!.id, 'retention.requested', 'retention_request', requestId, client);
      return { cutoffAt: cutoff?.toISOString() ?? null, archiveBatchId: batch };
    });
    if (!outcome) return res.status(404).json({ error: 'not_found' });
    if (outcome === 'invalid_batch') return res.status(409).json({ error: 'invalid_batch' });
    return res.status(201).json({ id: requestId, action: parsed.data.action, status: 'pending', expiresAt: expiresAt.toISOString(), ...outcome });
  }));
  app.post('/api/v1/applications/:id/retention/requests/:requestId/approve', user, admin, asyncRoute(async (req, res) => {
    const result = await transaction(db, async client => {
      const found = await client.query('SELECT id, application_id, action, cutoff_at, archive_batch_id, requested_by, status, expires_at FROM retention_requests WHERE id = $1 AND application_id = $2 FOR UPDATE', [req.params.requestId, req.params.id]);
      const record = found.rows[0];
      if (!record) return { error: 'not_found' };
      if (record.status !== 'pending') return { error: 'invalid_state' };
      if (new Date(record.expires_at).getTime() <= Date.now()) return { error: 'expired' };
      if (record.requested_by === req.principal!.id) return { error: 'self_approval_forbidden' };
      let affected;
      if (record.action === 'archive') {
        affected = await client.query('UPDATE security_events SET archive_batch_id = $1 WHERE application_id = $2 AND archive_batch_id IS NULL AND created_at < $3', [record.id, record.application_id, record.cutoff_at]);
      } else {
        affected = await client.query('UPDATE security_events SET archive_batch_id = NULL WHERE application_id = $1 AND archive_batch_id = $2', [record.application_id, record.archive_batch_id]);
      }
      await client.query('UPDATE retention_requests SET status = $1, approved_by = $2, resolved_at = $3, affected_count = $4 WHERE id = $5', ['approved', req.principal!.id, new Date(), affected.rowCount, record.id]);
      await audit('user', req.principal!.id, `retention.${record.action}`, 'retention_request', record.id, client);
      return { count: affected.rowCount };
    });
    if (result.error === 'not_found') return res.status(404).json({ error: result.error });
    if (result.error === 'self_approval_forbidden') return res.status(403).json({ error: result.error });
    if (result.error) return res.status(409).json({ error: result.error });
    return res.json({ status: 'approved', affectedCount: result.count });
  }));
  app.post('/api/v1/applications/:id/retention/requests/:requestId/cancel', user, admin, asyncRoute(async (req, res) => {
    const outcome = await transaction(db, async client => {
      const found = await client.query('SELECT requested_by, status FROM retention_requests WHERE id = $1 AND application_id = $2 FOR UPDATE', [req.params.requestId, req.params.id]);
      if (!found.rows[0]) return 'not_found';
      if (found.rows[0].status !== 'pending') return 'invalid_state';
      if (found.rows[0].requested_by !== req.principal!.id) return 'forbidden';
      await client.query('UPDATE retention_requests SET status = $1, resolved_at = $2 WHERE id = $3', ['cancelled', new Date(), req.params.requestId]);
      await audit('user', req.principal!.id, 'retention.cancelled', 'retention_request', req.params.requestId!, client);
      return 'cancelled';
    });
    if (outcome === 'not_found') return res.status(404).json({ error: outcome });
    if (outcome === 'forbidden') return res.status(403).json({ error: outcome });
    if (outcome !== 'cancelled') return res.status(409).json({ error: outcome });
    return res.json({ status: 'cancelled' });
  }));
  app.get('/api/v1/applications/:id/credentials', user, admin, asyncRoute(async (req, res) => {
    const result = await db.query('SELECT id, created_at, revoked_at FROM application_credentials WHERE application_id = $1 ORDER BY created_at DESC LIMIT 100', [req.params.id]);
    res.json({ credentials: result.rows });
  }));
  app.post('/api/v1/applications/:id/credentials', user, admin, asyncRoute(async (req, res) => {
    const found = await db.query('SELECT id FROM applications WHERE id = $1', [req.params.id]);
    if (!found.rows[0]) return res.status(404).json({ error: 'not_found' });
    const value = token(); const credentialId = id();
    await transaction(db, async client => {
      await client.query('INSERT INTO application_credentials (id, application_id, token_hash) VALUES ($1,$2,$3)', [credentialId, req.params.id, digest(value)]);
      await audit('user', req.principal!.id, 'credential.created', 'credential', credentialId, client);
    });
    res.status(201).json({ id: credentialId, token: value });
  }));
  app.delete('/api/v1/applications/:id/credentials/:credentialId', user, admin, asyncRoute(async (req, res) => {
    const result = await transaction(db, async client => {
      const revoked = await client.query('UPDATE application_credentials SET revoked_at = $1 WHERE id = $2 AND application_id = $3 AND revoked_at IS NULL RETURNING id', [new Date(), req.params.credentialId, req.params.id]);
      if (revoked.rows[0]) await audit('user', req.principal!.id, 'credential.revoked', 'credential', req.params.credentialId!, client);
      return revoked;
    });
    if (!result.rows[0]) return res.status(404).json({ error: 'not_found' });
    res.status(204).end();
  }));
  app.post('/api/v1/events', limit('event-source', 240, sourceIp), appCredential, limit('event-app', 120, req => req.applicationId!), asyncRoute(async (req, res) => {
    const parsed = eventInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: 'invalid_input' });
    const data = parsed.data; const eventId = id();
    await db.query('INSERT INTO security_events (id, application_id, event_type, severity, rule_id, occurred_at) VALUES ($1,$2,$3,$4,$5,$6)', [eventId, req.applicationId, data.eventType, data.severity, data.ruleId ?? null, new Date(data.occurredAt)]);
    res.status(201).json({ id: eventId });
  }));
  app.get('/api/v1/events', user, asyncRoute(async (_req, res) => {
    const result = await db.query('SELECT id, application_id, event_type, severity, rule_id, occurred_at, created_at FROM security_events WHERE archive_batch_id IS NULL ORDER BY created_at DESC LIMIT 100'); res.json({ events: result.rows });
  }));
  app.get('/api/v1/audit-logs', user, admin, asyncRoute(async (_req, res) => {
    const result = await db.query('SELECT id, actor_type, actor_id, action, target_type, target_id, created_at FROM audit_logs ORDER BY created_at DESC LIMIT 100'); res.json({ auditLogs: result.rows });
  }));
  app.use((_req, res) => res.status(404).json({ error: 'not_found' }));
  app.use((err: { type?: string }, _req: Request, res: Response, _next: NextFunction) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid_json' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'payload_too_large' });
    return res.status(500).json({ error: 'internal_error' });
  });
  return app;
}
