# Preliminary deterministic inspection engine

`@sentinel/engine` is a standalone monitor-only TypeScript library. It inspects one caller-selected string and reports rule IDs and severities, without returning the input. It currently includes limited signatures for SQL injection, XSS, path traversal and shell command chaining. The Node.js integration calls it for request paths and reports findings to the API; the Python WSGI integration implements a similar independent rule set. Neither integration blocks traffic. The API does not inspect requests on its own.

```ts
import { inspectText } from '@sentinel/engine';
const result = inspectText('example text');
// Handle result.findings, result.truncated and result.malformedEncoding.
```

Each call examines at most the first 8192 UTF-16 code units and decodes URI encoding up to twice. Invalid encodings and truncation are reported explicitly. The rules are heuristic and incomplete: they can miss attacks or flag legitimate text. Do not use a finding alone to block a request. Context-aware output encoding, parameterized queries, safe filesystem and subprocess APIs, allowlists and other controls remain essential. Never pass passwords, tokens or unnecessary personal data to the engine. There are no SSRF, CSRF or IP reputation controls here yet.

The engine also exports `validateUpload` and `verifySecurityHeaders` for explicit application use. Upload validation checks file name, a size limit, a small extension/MIME allowlist and magic bytes for PNG, JPEG and PDF. A valid signature does not establish that a file is safe; files can be polyglots or malicious, and should be isolated, served safely, and scanned using appropriate tools. Apply size limits before buffering. `verifySecurityHeaders` checks for CSP presence, `nosniff`, and a nonzero HSTS max-age on HTTPS; it does not validate the strength of a CSP or cover all headers. Neither helper is wired into the middleware.
