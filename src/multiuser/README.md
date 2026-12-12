# src/multiuser

Multi-user layer of this fork. Start with [docs/MULTIUSER.md](../../docs/MULTIUSER.md).

| file | role |
|---|---|
| `context.js` | AsyncLocalStorage request/tenant scope, `tenantScoped()`, `forEachTenant()` |
| `paths.js` | where tenant / system DBs live |
| `systemDb.js` | users, sessions, audit tables |
| `users.js` | accounts, roles, passwords, TOTP enrolment, recovery codes, sessions |
| `totp.js` | RFC 6238 TOTP (Google Authenticator) |
| `secretBox.js` | AES-256-GCM sealing + key derivation |
| `resolver.js` | who is this request? (session cookie / API key / CLI token) |
| `apiKeyIndex.js` | API key → owning tenant |
| `policy.js` | route classification (public, admin-only, LLM, system-tenant) |
| `guard.js` | middleware hook called from `src/dashboardGuard.js` |
| `authFlow.js` | sign-in state machine helpers |
| `audit.js` | activity log |
| `hostResources.js` | host-bound providers reserved for the host owner |
| `legacyHooks.js` | adapters for upstream single-user behaviour |
| `http.js` | helpers for `/api/mu/*` routes |
| `ui/` | dashboard components |
