# Phase 2 foundation

## Scope and boundaries

Single-organization Node/TypeScript API with PostgreSQL persistence. The API does not perform security analysis or enforce traffic decisions. The `applications.mode` database constraint currently permits only `monitor`; application-specific settings include its name, fixed monitor mode, and an event archive age. Redis, the dashboard, response actions, AI and OIDC are not implemented. Preliminary Node.js and Python monitor-only integrations report path findings to the event API; the API does not itself inspect traffic. No claim of multi-tenant isolation is made: the schema will require tenant identifiers, isolation policies and migration before a cloud deployment.

An administrator is provisioned by `npm run admin:create`; its password is scrypt-hashed with a random salt. Usernames are case-sensitive. The schema supports `admin` and read-only `viewer` roles. An administrator can provision viewer accounts; administrators are provisioned through the local CLI. Users can change their own password after supplying their current password; this revokes all their sessions. Disabling or re-enabling a viewer requires a request by one administrator and approval by a different administrator. Disabling also revokes sessions; re-enabling does not restore them. Approval requests expire after 24 hours. A second administrator must be provisioned via the local CLI to use this workflow. Administrators cannot be disabled through the API. Sessions are randomly generated bearer tokens, stored only as SHA-256 hashes and expire after eight hours. Logout revokes the current session. Application credentials are distinct random bearer tokens, stored hashed, restricted to event submission, and can be revoked. Tokens are displayed only when created; protect them as passwords. Use TLS, never place tokens in URLs or logs, and use a secret manager for service credentials. The API uses Authorization headers rather than cookies, and has no browser session implementation.

Events accept only bounded, structured fields, not headers, URLs, bodies or arbitrary metadata. **Do not put sensitive values in `eventType` or `ruleId`**; these identifiers are not a general-purpose redaction mechanism. No request body is intentionally logged. Audit records omit credentials and request payloads. Event and audit data are never automatically deleted. An administrator can request archival of old events and a different administrator must approve it. Archived events remain in the same database, hidden from the normal events listing; a separately approved restore makes them visible again. The archive is not a backup or a storage-reduction mechanism. Audit data has no retention mechanism.

## API (JSON)

Errors use `{"error":"..."}` and do not contain internal details. Send `Authorization: Bearer TOKEN` where required. JSON payloads are limited to 16 KiB; additional object fields are rejected for validated inputs. Lists return at most 100 records and are not paginated.

| Method / path | Access | Request / result |
|---|---|---|
| GET `/health/live` | public | Process liveness |
| GET `/health/ready` | public | Database query readiness; 500 on error |
| POST `/api/v1/auth/login` | public | `{ "username": "...", "password": "..." }` → bearer token, expiry and role |
| POST `/api/v1/auth/logout` | session | Revokes current session; 204 |
| POST `/api/v1/auth/password` | session | `{ "currentPassword": "...", "newPassword": "..." }`; changes own password and revokes all own sessions; 204 |
| GET `/api/v1/users` | admin | List user IDs, usernames, roles and creation times |
| POST `/api/v1/users` | admin | `{ "username": "...", "password": "..." }`; creates a viewer, never an administrator |
| GET `/api/v1/approvals` | admin | List recent approval requests |
| POST `/api/v1/approvals` | admin | `{ "action": "user.disable", "targetUserId": "UUID" }`; action may also be `user.enable` |
| POST `/api/v1/approvals/:id/approve` | other admin | Applies a pending request transactionally; requester cannot approve |
| POST `/api/v1/approvals/:id/cancel` | requesting admin | Cancel a pending request |
| GET `/api/v1/applications` | session | List applications |
| POST `/api/v1/applications` | admin | `{ "name": "..." }` → application with monitor mode |
| PATCH `/api/v1/applications/:id` | admin | `{ "name": "..." }` |
| GET `/api/v1/applications/:id/retention` | admin | Current age in days and recent archive/restore requests |
| PUT `/api/v1/applications/:id/retention` | admin | `{ "days": 90 }`, range 30–3650; does not automatically archive |
| POST `/api/v1/applications/:id/retention/requests` | admin | `{ "action": "archive" }` or `{ "action": "restore", "archiveBatchId": "UUID" }` |
| POST `/api/v1/applications/:id/retention/requests/:requestId/approve` | other admin | Apply pending request within 24 hours |
| POST `/api/v1/applications/:id/retention/requests/:requestId/cancel` | requesting admin | Cancel a pending request |
| GET `/api/v1/applications/:id/credentials` | admin | Lists IDs, creation and revocation times; no token values |
| POST `/api/v1/applications/:id/credentials` | admin | Creates credential; returns its token once |
| DELETE `/api/v1/applications/:id/credentials/:credentialId` | admin | Revokes credential; 204 |
| POST `/api/v1/events` | application credential | `{ "eventType": "request.detected", "severity": "low", "ruleId": "optional.rule", "occurredAt": "2025-01-01T00:00:00Z" }` |
| GET `/api/v1/events` | session | Recent events across the organization |
| GET `/api/v1/audit-logs` | admin | Recent audit entries |

Severity is one of `info`, `low`, `medium`, `high`, `critical`. Event and rule IDs are identifiers of 1–100 ASCII letters, digits, dots, underscores or hyphens. The credential, not the request body, determines the event's application. Archival uses event `created_at` (server ingestion time) and a cutoff fixed at request creation, not the untrusted `occurredAt` field. Changes to the age setting do not alter pending requests. Archiving and restoration run as single database transactions; large batches may lock rows and require operational planning. No automated scheduler or permanent deletion is provided. Timestamps must be ISO 8601 with timezone. Ingested events are assertions from the client, not verified detections.

## Migration and operation

`npm run migrate` applies ordered SQL migrations once, each in a transaction, under a PostgreSQL advisory lock. `npm run maintenance` removes expired sessions and rate-limit buckets older than two minutes; schedule it regularly. It does not remove events or audit records. Back up the database before upgrades. The database connection string must be supplied as `DATABASE_URL`. No passwords or encryption keys are checked in. `npm run admin:create` inserts a new administrator and fails for duplicate usernames. Use an isolated environment for development and testing. Database migration and runtime accounts should be separated by an operator where practical. The service binds to loopback by default; terminate TLS at a trusted reverse proxy if remote access is required. Use PostgreSQL-native backups and periodically test restores in an isolated environment; automated backup/recovery tooling is not yet supplied.

## Known gaps and risks — not production-ready

- PostgreSQL-backed fixed-window limits allow 10 login attempts per source address per minute, 240 event requests per source address per minute 120 event requests per application per minute, 5 password changes per account per minute and 10 user creations per administrator per minute. They return 429 and Retry-After, fail closed on database failure, and rely on synchronized server clocks. Source means the direct TCP peer; forwarded headers are intentionally ignored. A reverse proxy therefore makes its clients share the same limit. Fixed windows permit bursts at boundaries and do not replace proxy-level DDoS controls, MFA or account lockout. Restrict access to trusted networks.
- Successful login, logout, password changes, viewer creation, application changes, credential changes and CLI administrator creation commit their audit entry and state change together. Failed login entries are separately recorded. Audit storage is not tamper-evident or append-only against database administrators; event ingestion and every rejected request are not audited.
- Migration application and reapplication, audit rollback, concurrent rate limiting two-person account approval and reversible retention have been exercised on an isolated PostgreSQL 17.12 instance. The default tests use pg-mem; set `SENTINEL_TEST_DATABASE_URL` to a dedicated test database to run the optional PostgreSQL test, which creates and drops its own randomly named schema. Concurrent migration behavior, TLS, backups, distributed operation and broader failure recovery remain unverified. These tests do not establish production performance.
- No account delete, administrator disable, password reset by an administrator, administrative session revocation, credential expiry, application deletion, security policies beyond monitor mode, automatic or permanent event retention, audit retention or pagination. Session and rate-limit cleanup require scheduling the maintenance command.
- Event identifiers can still carry sensitive data if a client misuses them. Client-side data minimization and operational retention policy remain necessary.
- Approval workflows currently cover viewer account enable/disable and reversible event archival/restoration only. No request protection or high-impact security response exists yet. Do not use this foundation as a security enforcement service.
- CSRF, comprehensive API security controls, additional integrations, AI providers and dashboard are future phases, not implemented or tested. The preliminary security engine is described in `security-engine.md`.
