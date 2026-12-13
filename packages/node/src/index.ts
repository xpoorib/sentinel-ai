import { inspectText, type Severity } from '@sentinel/engine';
import type { RequestHandler } from 'express';

export interface SecurityEvent { eventType: string; severity: 'info' | Severity | 'critical'; ruleId?: string; occurredAt: string; }
export type ReportResult = { ok: true } | { ok: false; reason: 'http_error' | 'network_error' | 'busy' | 'invalid_event' };
export interface ClientOptions { endpoint: string; token: string; timeoutMs?: number; maxPending?: number; allowInsecureLocalhost?: boolean; }
export interface SentinelClient { send(event: SecurityEvent): Promise<ReportResult>; }

/** Explicit instance: neither credentials nor queues are shared globally. */
export function createClient(options: ClientOptions): SentinelClient {
  const url = new URL(options.endpoint);
  if (url.username || url.password || url.search || url.hash || (url.protocol !== 'https:' && !(options.allowInsecureLocalhost && url.protocol === 'http:' && ['localhost','127.0.0.1','[::1]'].includes(url.hostname)))) throw new Error('Endpoint must use HTTPS without URL credentials, query or fragment');
  if (!/^[A-Za-z0-9_-]{43}$/.test(options.token)) throw new Error('Invalid application credential');
  const timeout = options.timeoutMs ?? 2000;
  const maxPending = options.maxPending ?? 32;
  if (!Number.isInteger(timeout) || timeout < 100 || timeout > 30000 || !Number.isInteger(maxPending) || maxPending < 1 || maxPending > 1000) throw new Error('Invalid client limits');
  url.pathname = `${url.pathname.replace(/\/$/, '')}/api/v1/events`;
  let pending = 0;
  return {
    async send(event) {
      if (!/^[a-zA-Z0-9_.-]{1,100}$/.test(event.eventType) || !['info','low','medium','high','critical'].includes(event.severity) || (event.ruleId !== undefined && !/^[a-zA-Z0-9_.-]{1,100}$/.test(event.ruleId)) || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(event.occurredAt) || !Number.isFinite(Date.parse(event.occurredAt))) return { ok: false, reason: 'invalid_event' };
      if (pending >= maxPending) return { ok: false, reason: 'busy' };
      pending++;
      try {
        const response = await fetch(url, { method: 'POST', redirect: 'error', headers: { authorization: `Bearer ${options.token}`, 'content-type': 'application/json' }, body: JSON.stringify({eventType:event.eventType, severity:event.severity, ...(event.ruleId === undefined ? {} : {ruleId:event.ruleId}), occurredAt:event.occurredAt}), signal: AbortSignal.timeout(timeout) });
        return response.ok ? {ok: true} : {ok: false, reason:'http_error'};
      } catch { return {ok: false, reason:'network_error'}; }
      finally { pending--; }
    },
  };
}

/** Monitor-only Express middleware; never inspects or sends query strings, headers or bodies. */
export function sentinelMiddleware(client: SentinelClient, onFailure?: (reason: 'http_error' | 'network_error' | 'busy' | 'invalid_event') => void): RequestHandler {
  return (req, _res, next) => {
    try {
      const path = (req.originalUrl || req.url || '').split('?', 1)[0] || '';
      const result = inspectText(path);
      for (const finding of result.findings) {
        void client.send({ eventType:'request.detected', severity: finding.severity, ruleId: finding.ruleId, occurredAt: new Date().toISOString() })
          .then(outcome => { if (!outcome.ok) { try { onFailure?.(outcome.reason); } catch { /* callback must not affect requests */ } } })
          .catch(() => { try { onFailure?.('network_error'); } catch { /* ignore callback failure */ } });
      }
    } catch { /* monitoring must not break the host application */ }
    next();
  };
}
