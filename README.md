# Sentinel AI

Sentinel AI is an early-stage, self-hosted security platform foundation. The current API stores minimal security events but **does not inspect or block traffic**. Applications are monitor-only. AI and integrations are not yet implemented. See [foundation documentation](docs/foundation.md) for API contracts, security limitations and verification status.

## Local setup

Requires Node.js 20+, npm, and PostgreSQL. Create a database and set `DATABASE_URL` in your shell (see `.env.example`; the application does not automatically load it). Use a dedicated least-privilege database account and TLS for remote database connections.

```sh
npm ci
export DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/sentinel'
npm run migrate
# Supply these secrets using your environment's secret manager; avoid shell history.
export SENTINEL_ADMIN_USERNAME='admin'
export SENTINEL_ADMIN_PASSWORD='<a unique password of at least 14 characters>'
npm run admin:create
unset SENTINEL_ADMIN_PASSWORD SENTINEL_ADMIN_USERNAME
npm run build
npm start
```

The API defaults to `127.0.0.1:3000`; configure `HOST` and `PORT` explicitly as needed. Never expose it to an untrusted network without TLS, access controls and additional hardening described in the documentation. Environment variables can be visible to privileged processes; use an appropriate secret delivery mechanism. Do not use the example password in a real deployment.

Run `npm test`, `npm run build`, and `npm audit` for the current checks. Most tests use an in-memory PostgreSQL emulator. To include the PostgreSQL integration test, set `SENTINEL_TEST_DATABASE_URL` to a dedicated test database; the test creates and drops its own temporary schema.

## Integrations

Monitor-only Node.js and Python WSGI integrations are available in this checkout. See [integration setup and limitations](docs/integrations.md). They do not block requests and do not make the platform production-ready.
