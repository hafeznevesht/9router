# Multi-user 9Router (fork)

This fork turns the single-admin 9Router dashboard into a multi-user panel while
keeping every upstream feature. Each user signs in with their own account,
connects their own providers and creates their own API keys; a key only ever
reaches its owner's providers. Everyone must use Google Authenticator (TOTP).
Users are either **user** or **admin**, and the panel keeps an activity history.

> خلاصه فارسی در انتهای همین فایل است.

## How isolation works

**One database per user.** Every user owns a separate SQLite file:

| Who | Database |
|---|---|
| bootstrap admin (host owner) | `DATA_DIR/db/data.sqlite` — the original upstream file, so existing data is kept |
| every other user | `DATA_DIR/tenants/<user-id>/data.sqlite` |
| users, sessions, activity log | `DATA_DIR/db/system.sqlite` |

Upstream code is unchanged in how it queries: all repos call `getAdapter()`, and
`getAdapter()` now returns the database of **the user the current request belongs
to**. Two users never share a table, so a missing `WHERE userId = ?` cannot leak
data, and upstream changes to repos merge without conflicts.

**Request scope.** `custom-server.js` runs every HTTP request inside an
`AsyncLocalStorage` scope. The first DB access resolves the owner
(`src/multiuser/resolver.js`):

* `/v1/*` (LLM gateway): the API key decides. An unknown key is refused; it never
  falls back to the browser cookie. A key found in two tenants (only possible by
  importing a crafted backup) is refused.
* everything else: the dashboard session cookie (JWT with user id + session id +
  `mfa: true`, checked against the `sessions` table on every request).
* no identity: only the public endpoints listed in `src/multiuser/policy.js`
  work; any DB access from another route throws (fail closed).

Code that runs outside a request (startup, background token refresh, auto-ping)
uses the primary tenant, and the background schedulers iterate every user with
`forEachTenant()`.

**In-memory state.** Module-level caches that hold per-user data (live usage
counters, the usage SSE emitter, request-detail buffers, pricing cache, combo and
proxy-pool rotation, quota caches) are wrapped with `tenantScoped()`, which gives
each user a private instance behind the same variable.

**Host resources** belong to the host owner (primary tenant): local CLIs
(`devin-cli`), local model servers (`ollama-local`, `comfyui`, `sdwebui`,
`local-device` TTS), the host's AWS profile (Bedrock profile mode), the
desktop Xiaomi token, the `~/.minimax` lease, and the process-wide outbound
proxy. Other users cannot use them unless `MULTIUSER_SHARE_HOST_PROVIDERS=true`.

## Roles

| | user | admin |
|---|---|---|
| own providers, keys, combos, usage, settings | ✓ | ✓ |
| manage users (create, disable, roles, reset password / 2FA, sign out) | | ✓ |
| everyone's activity log | | ✓ (users see their own) |
| host features: tunnel, MITM, CLI tools, console log, translator, MCP, pxpipe, headroom, update/shutdown, IDE auto-imports | | ✓ |

Host features always act on the host owner's settings, whichever admin is signed
in. The bootstrap admin cannot be demoted, disabled or deleted, and nobody can
demote or disable themselves.

## Sign-in and 2FA

1. `/mu/login` → username + password (lockout after 5 failures for 15 min,
   plus the upstream per-IP limiter).
2. First sign-in: scan the QR code with Google Authenticator and confirm a code.
   Ten one-time recovery codes are shown once.
3. Later sign-ins: 6-digit code (±30 s drift; a code can be used only once) or a
   recovery code.
4. New accounts and admin password resets must choose a new password before the
   session is created.

Between steps the browser holds a 10-minute `mu_pending` cookie signed with a
different key than sessions, so it can never act as a session. TOTP secrets are
stored AES-256-GCM encrypted (`MULTIUSER_SECRET`, or a generated
`DATA_DIR/multiuser-secret`). Logout revokes the server-side session.

The upstream `/api/auth/login`, OIDC/SAML and reset-password endpoints return
410. The Settings page "change password" form changes the signed-in user's own
password; `requireLogin` is ignored (login is always required).

**First start after upgrading:** user `admin` is created with your current
dashboard password (or `INITIAL_PASSWORD` / `123456` on a fresh install, which
must then be changed). All existing providers, keys and usage belong to it.

## Activity history

Stored in `system.sqlite` (`audit` table), so a user cannot erase it by importing
or wiping their own database. Recorded:

* sign-in steps, failures (wrong password, wrong/replayed code), lockouts,
  recovery-code use, 2FA setup, password changes, logouts, session revocation
* every admin action (with the target user)
* every change made through the dashboard API (method, path, status, duration)
* every `/v1` request (model, stream flag, last 4 chars of the key, status) —
  including rejected keys
* dashboard page views
* IP (from the TCP socket via `custom-server.js`) and user agent for all of them

Admins: **Activity log** page (filter by user / kind / text). Users: **My
account → My activity**. Retention: `MULTIUSER_AUDIT_RETENTION_DAYS` (365).

## Running

```bash
npm install
npm run dev            # dev, now via scripts/multiuser/next-with-scope.cjs
npm run build && npm run start   # production (custom-server.js)
docker compose up      # Dockerfile already starts custom-server.js
```

The server **must** start through `custom-server.js` (`npm start`, Docker, the
CLI, or the dev script above). A bare `next start` / `next dev` has no request
scope and the guard answers 503 to everything except public pages.

| Env | Default | Meaning |
|---|---|---|
| `MULTIUSER_SECRET` | generated file | key material for sealing TOTP secrets and signing the pending-login cookie |
| `MULTIUSER_ADMIN_USERNAME` | `admin` | name of the bootstrap admin |
| `MULTIUSER_TOTP_ISSUER` | `9Router` | name shown in Google Authenticator |
| `MULTIUSER_SHARE_HOST_PROVIDERS` | `false` | let every user use host-bound providers |
| `MULTIUSER_AUDIT_RETENTION_DAYS` | `365` | activity log retention |
| `JWT_SECRET` | upstream | session cookie signing (unchanged) |

## Tests

```bash
cd tests && npx vitest run multiuser/                  # unit + in-process isolation (28 tests)
DATA_DIR=/tmp/mu-e2e npm run dev                       # fresh data dir
node tests/multiuser/e2e-isolation.mjs http://localhost:20127   # 96 HTTP checks
```

The e2e script signs in as three users and tries to read, change or delete each
other's providers, keys, combos, settings, usage, exports and activity — by
list, by id, with another user's key, through DB import, with forged or stolen
cookies — and checks admin-only routes, disabled accounts and TOTP replay.

The upstream suite keeps passing: its guard tests run with
`MULTIUSER_UPSTREAM_GUARD_TESTS=1` (set in `tests/vitest.config.js`, honoured only
under vitest without a request scope) so they keep testing the single-user rules
that still run after the multi-user guard.

## Keeping up with upstream

All new code lives in new paths:

```
src/multiuser/                      core (context, users, TOTP, guard, audit, policy …)
src/multiuser/ui/                   sidebar block, activity table
src/app/api/mu/                     auth / me / admin API
src/app/mu/login/                   sign-in page
src/app/(dashboard)/dashboard/mu/   account, users, activity pages
scripts/multiuser/                  dev launcher, upstream check
tests/multiuser/                    tests
```

Upstream files carry small hooks, each marked `[multiuser]`
(`grep -rn "\[multiuser\]" --include=*.js .`). The list with expected counts is in
`scripts/multiuser/check-upstream.mjs`. Plus two lines in `package.json` (`qrcode`
dependency, `dev`/`dev:webpack` scripts).

### Sync procedure

```bash
git remote add upstream https://github.com/decolua/9router.git   # once
git fetch upstream
git checkout -b sync/upstream-$(date +%F) master
git merge upstream/master            # conflicts, if any, are in the hook lines
npm install
node scripts/multiuser/check-upstream.mjs
cd tests && npx vitest run && cd ..
# run the e2e script against a fresh DATA_DIR
```

`check-upstream.mjs` fails if a merge dropped a hook, and lists what upstream
added since the last review, so you can decide on each:

* **new API route / page** → touches the host (spawns processes, reads files
  outside the tenant DB, global logs)? Add its prefix to `ADMIN_ONLY_PREFIXES` in
  `src/multiuser/policy.js` (and `ADMIN_PAGES` in `src/multiuser/ui/useMultiUser.js`).
* **new module-level cache/state** holding per-user data → wrap with
  `tenantScoped()`.
* **new host access** (homedir, child processes, local servers, `process.env`
  writes) → restrict to admins / the primary tenant.
* **new background job** → run its tick through `forEachTenant()`.
* **new code that saves from a callback outside a request** (local OAuth
  servers) → capture the tenant when the flow starts (see `tenantBoundCreate` in
  `src/lib/oauth/utils/server.js`).

Then `node scripts/multiuser/check-upstream.mjs --update` records them as reviewed.

## Known limitations / follow-ups

* **Private-network upstreams:** like upstream, any user can point a custom
  provider, proxy or headroom URL at an address the server can reach (e.g. its
  LAN). Only give accounts to people you trust with that, or put the server in a
  network segment without sensitive services.
* OIDC/SAML sign-in is disabled; mapping SSO identities to users is a possible
  follow-up.
* Observability rows of non-primary users still in the write buffer at the moment
  of a shutdown can be lost (primary's are flushed as upstream does).
* The upstream Settings page still shows "require login" and SSO options; they
  have no effect in this fork.

---

## خلاصه فارسی

* **جداسازی کامل:** هر کاربر یک دیتابیس SQLite جدا دارد. پروایدرها، API keyها،
  comboها، تنظیمات و usage هر کاربر فقط در فایل خودش است. داده‌های فعلی متعلق به
  ادمین اول (`admin`) می‌شود.
* **API key:** هر کلید فقط به پروایدرهای صاحب خودش وصل می‌شود؛ کلید ناشناس یا
  تکراری رد می‌شود.
* **نقش‌ها:** `user` و `admin`. امکانات سطح سرور (tunnel، MITM، CLI tools، لاگ
  کنسول، آپدیت و …) و مدیریت کاربران فقط برای ادمین.
* **ورود دومرحله‌ای اجباری:** در اولین ورود باید Google Authenticator فعال شود؛ ۱۰
  کد بازیابی یک‌بار مصرف داده می‌شود. ادمین می‌تواند 2FA یا رمز کاربر را ریست کند.
* **تاریخچه فعالیت:** ورودها و خطاها، تغییرات، اقدام‌های ادمین، درخواست‌های `/v1` و
  بازدید صفحات، با IP و زمان. ادمین همه را می‌بیند، هر کاربر فقط مال خودش را.
* **همگام‌سازی با نسخه اصلی:** کد جدید در پوشه‌های جدا است و فایل‌های اصلی فقط
  hookهای کوچک با برچسب `[multiuser]` دارند. بعد از هر merge دستور
  `node scripts/multiuser/check-upstream.mjs` را اجرا کنید.
