#!/usr/bin/env node
// End-to-end isolation check against a RUNNING multi-user server.
//
//   DATA_DIR=/tmp/mu-e2e npm run dev          # fresh data dir!
//   node tests/multiuser/e2e-isolation.mjs http://localhost:20127
//
// Drives the real HTTP API: bootstrap admin login with 2FA enrolment, creates two
// users, gives each their own providers/keys/combos/settings, then tries every
// way we know for one user to see or touch the other's data. Exits non-zero on
// the first failed expectation.
import { totp, currentStep, hotp } from "../../src/multiuser/totp.js";

const BASE = process.argv[2] || process.env.MU_BASE_URL || "http://localhost:20127";
const ADMIN_INITIAL_PASSWORD = process.env.MU_ADMIN_PASSWORD || "123456";
let failures = 0;
let checks = 0;

function check(cond, msg, extra) {
  checks++;
  if (cond) { console.log(`  ✓ ${msg}`); return; }
  failures++;
  console.log(`  ✗ ${msg}`, extra !== undefined ? JSON.stringify(extra).slice(0, 400) : "");
}

class Client {
  constructor(name) { this.name = name; this.jar = new Map(); }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; "); }
  async req(method, path, { body, headers = {}, raw = false } = {}) {
    const h = { ...headers };
    if (this.jar.size) h.cookie = this.cookieHeader();
    if (body !== undefined) h["content-type"] = "application/json";
    const res = await fetch(BASE + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body), redirect: "manual" });
    for (const c of res.headers.getSetCookie?.() || []) {
      const [pair, ...attrs] = c.split(";");
      const i = pair.indexOf("=");
      const k = pair.slice(0, i).trim(); const v = pair.slice(i + 1).trim();
      const expired = attrs.some((a) => /max-age=0/i.test(a) || /expires=thu, 01 jan 1970/i.test(a));
      if (!v || expired) this.jar.delete(k); else this.jar.set(k, v);
    }
    if (raw) return res;
    let data = null;
    const text = await res.text();
    try { data = JSON.parse(text); } catch { data = text; }
    return { status: res.status, data, headers: res.headers };
  }
}

// TOTP codes must use a fresh time step per user (replay protection), so wait
// for the next 30 s window when a user needs a second code.
const usedStep = new Map();
async function codeFor(user, secret) {
  let step = currentStep();
  if (usedStep.get(user) >= step) {
    const waitMs = (step + 1) * 30000 - Date.now() + 200;
    console.log(`    (waiting ${Math.ceil(waitMs / 1000)}s for next TOTP window)`);
    await new Promise((r) => setTimeout(r, waitMs));
    step = currentStep();
  }
  usedStep.set(user, step);
  return hotp(secret, step);
}

const secrets = new Map();

async function loginFirstTime(client, username, password, newPassword) {
  let r = await client.req("POST", "/api/mu/auth/login", { body: { username, password } });
  check(r.status === 200 && r.data.next === "enroll", `${username}: password accepted, 2FA enrolment required`, r.data);
  r = await client.req("GET", "/api/keys");
  check(r.status === 401, `${username}: no access before 2FA is set up`, r.status);
  r = await client.req("POST", "/api/mu/auth/totp/setup");
  check(r.status === 200 && r.data.secret && String(r.data.qrDataUrl).startsWith("data:image/png"), `${username}: QR code for Google Authenticator issued`);
  const secret = r.data.secret;
  secrets.set(username, secret);
  r = await client.req("POST", "/api/mu/auth/totp/enable", { body: { code: "000000" } });
  check(r.status === 401, `${username}: wrong code rejected`, r.status);
  r = await client.req("POST", "/api/mu/auth/totp/enable", { body: { code: await codeFor(username, secret) } });
  check(r.status === 200 && Array.isArray(r.data.recoveryCodes) && r.data.recoveryCodes.length === 10, `${username}: 2FA enabled, recovery codes returned`, r.data);
  if (r.data.next === "password") {
    r = await client.req("GET", "/api/keys");
    check(r.status === 401, `${username}: still no access before mandatory password change`, r.status);
    r = await client.req("POST", "/api/mu/auth/password", { body: { newPassword } });
    check(r.status === 200 && r.data.next === "done", `${username}: password changed, signed in`, r.data);
  }
  check(client.jar.has("auth_token"), `${username}: session cookie set`);
  return r.data;
}

async function login(client, username, password) {
  client.jar.clear();
  let r = await client.req("POST", "/api/mu/auth/login", { body: { username, password } });
  check(r.status === 200 && r.data.next === "totp", `${username}: password ok, TOTP asked`, r.data);
  r = await client.req("POST", "/api/mu/auth/totp/verify", { body: { code: await codeFor(username, secrets.get(username)) } });
  check(r.status === 200 && r.data.next === "done", `${username}: TOTP ok, signed in`, r.data);
}

async function setupTenantData(client, tag) {
  const out = {};
  let r = await client.req("POST", "/api/keys", { body: { name: `${tag}-key` } });
  check(r.status === 200 || r.status === 201, `${tag}: API key created`, r.data);
  out.key = r.data.key; out.keyId = r.data.id;
  r = await client.req("POST", "/api/providers", { body: { provider: "openai", apiKey: `sk-${tag}-secret-upstream-key`, name: `${tag}-openai` } });
  check(r.status === 200 || r.status === 201, `${tag}: provider connection created`, r.data);
  out.connId = r.data.connection?.id || r.data.id;
  r = await client.req("POST", "/api/combos", { body: { name: `${tag}-combo`, models: ["openai/gpt-4o-mini"] } });
  check(r.status === 200 || r.status === 201, `${tag}: combo created`, r.data);
  out.comboId = r.data.combo?.id || r.data.id;
  r = await client.req("PATCH", "/api/settings", { body: { comboStrategy: tag === "alice" ? "round-robin" : "fallback", stickyRoundRobinLimit: tag === "alice" ? 7 : 3 } });
  check(r.status === 200, `${tag}: settings updated`, r.data);
  return out;
}

function flat(o) { return JSON.stringify(o ?? null); }

async function main() {
  console.log(`Multi-user isolation e2e against ${BASE}\n`);
  const admin = new Client("admin");
  const alice = new Client("alice");
  const bob = new Client("bob");
  const anon = new Client("anon");

  console.log("1. Upstream single-user auth is closed");
  let r = await anon.req("POST", "/api/auth/login", { body: { password: ADMIN_INITIAL_PASSWORD } });
  check(r.status === 410, "upstream /api/auth/login disabled", r.status);
  r = await anon.req("GET", "/api/providers");
  check(r.status === 401, "anonymous dashboard API refused", r.status);
  r = await anon.req("GET", "/v1/models");
  check(r.status === 401, "anonymous /v1 refused (even from localhost)", r.status);
  r = await anon.req("GET", "/dashboard", { raw: true });
  check(r.status === 307 && (r.headers.get("location") || "").includes("/mu/login"), "dashboard redirects to /mu/login", r.status);

  console.log("2. Bootstrap admin: first login enforces 2FA + password change");
  await loginFirstTime(admin, "admin", ADMIN_INITIAL_PASSWORD, "Admin-pass-123");

  console.log("3. Admin creates users");
  r = await admin.req("POST", "/api/mu/admin/users", { body: { username: "alice", password: "Alice-temp-123", role: "user" } });
  check(r.status === 201, "alice created", r.data);
  const aliceId = r.data.user?.id;
  r = await admin.req("POST", "/api/mu/admin/users", { body: { username: "bob", password: "Bob-temp-123", role: "user" } });
  check(r.status === 201, "bob created", r.data);
  const bobId = r.data.user?.id;
  r = await admin.req("POST", "/api/mu/admin/users", { body: { username: "alice", password: "whatever-123" } });
  check(r.status === 409, "duplicate username refused", r.status);

  console.log("4. Users sign in (2FA enrolment is mandatory)");
  await loginFirstTime(alice, "alice", "Alice-temp-123", "Alice-pass-123");
  await loginFirstTime(bob, "bob", "Bob-temp-123", "Bob-pass-123");

  console.log("5. Each user creates their own data");
  const A = await setupTenantData(alice, "alice");
  const B = await setupTenantData(bob, "bob");
  const ADM = await setupTenantData(admin, "admin");

  console.log("6. Lists never show another user's data");
  for (const [who, client, mine, others] of [["alice", alice, A, [B, ADM]], ["bob", bob, B, [A, ADM]], ["admin", admin, ADM, [A, B]]]) {
    const keys = await client.req("GET", "/api/keys");
    const provs = await client.req("GET", "/api/providers");
    const combos = await client.req("GET", "/api/combos");
    const all = flat(keys.data) + flat(provs.data) + flat(combos.data);
    check(all.includes(mine.keyId) && all.includes(mine.connId), `${who}: sees own key + provider`);
    for (const o of others) {
      check(!all.includes(o.keyId) && !all.includes(o.connId) && !all.includes(o.comboId) && !all.includes(o.key), `${who}: does not see another user's key/provider/combo`);
    }
    for (const t of ["alice", "bob", "admin"].filter((t) => t !== who)) {
      check(!all.includes(`sk-${t}-secret`) && !all.includes(`${t}-openai`) && !all.includes(`${t}-combo`), `${who}: no trace of ${t}'s upstream secret/names`);
    }
  }

  console.log("7. Direct access by id to another user's objects fails");
  r = await bob.req("GET", `/api/providers/${A.connId}`);
  check(r.status === 404 || r.status === 400, "bob GET alice provider by id → not found", r.status);
  r = await bob.req("PUT", `/api/providers/${A.connId}`, { body: { name: "hijacked" } });
  check(r.status === 404 || r.status === 400, "bob PUT alice provider → not found", r.status);
  r = await bob.req("DELETE", `/api/providers/${A.connId}`);
  r = await bob.req("DELETE", `/api/keys/${A.keyId}`);
  r = await bob.req("DELETE", `/api/combos/${A.comboId}`);
  r = await bob.req("PUT", `/api/keys/${A.keyId}`, { body: { isActive: false } });
  const aliceAfter = flat((await alice.req("GET", "/api/providers")).data) + flat((await alice.req("GET", "/api/keys")).data) + flat((await alice.req("GET", "/api/combos")).data);
  check(aliceAfter.includes(A.connId) && aliceAfter.includes(A.keyId) && aliceAfter.includes(A.comboId) && !aliceAfter.includes("hijacked"), "alice's objects survive bob's delete/update attempts");
  check((await alice.req("GET", "/api/keys")).data?.keys?.find?.((k) => k.id === A.keyId)?.isActive !== false, "alice's key still active");

  console.log("8. Settings are per user");
  r = await bob.req("PATCH", "/api/settings", { body: { currentPassword: "Bob-pass-123", newPassword: "Bob-pass-456" } });
  check(r.status === 200, "settings-page password change applies to bob's own account", r.data);
  r = await bob.req("PATCH", "/api/settings", { body: { currentPassword: "Bob-pass-456", newPassword: "Bob-pass-123" } });
  check(r.status === 200 && (await bob.req("GET", "/api/keys")).status === 200, "bob still signed in after changing password", r.status);
  const sa = (await alice.req("GET", "/api/settings")).data;
  const sb = (await bob.req("GET", "/api/settings")).data;
  check(sa.stickyRoundRobinLimit === 7 && sb.stickyRoundRobinLimit === 3, "alice and bob keep different settings", { a: sa.stickyRoundRobinLimit, b: sb.stickyRoundRobinLimit });

  console.log("9. Database export/import: admin-only, and contains only own data");
  r = await bob.req("GET", "/api/settings/database", { headers: { "x-9r-password": "Bob-pass-123" } });
  check(r.status === 403, "regular users cannot export the database", r.status);
  r = await admin.req("GET", "/api/settings/database", { headers: { "x-9r-password": "wrong-password" } });
  check(r.status === 401, "export needs the admin's own password", r.status);
  r = await admin.req("GET", "/api/settings/database", { headers: { "x-9r-password": "Admin-pass-123" } });
  check(r.status === 200 && !flat(r.data).includes(A.connId) && !flat(r.data).includes("sk-alice") && flat(r.data).includes(ADM.connId), "admin export has admin's data and nothing of alice", r.status);

  r = await admin.req("POST", "/api/settings/database", { body: { password: "Admin-pass-123", providerConnections: [], apiKeys: [{ id: "x1", key: A.key, name: "stolen-copy" }] } });
  r = await anon.req("GET", "/v1/models", { headers: { authorization: `Bearer ${A.key}` } });
  check(r.status === 401, "a key planted in two tenants via DB import is refused (never guessed)", r.status);
  r = await admin.req("POST", "/api/settings/database", { body: { password: "Admin-pass-123", ...(await admin.req("GET", "/api/settings/database", { headers: { "x-9r-password": "Admin-pass-123" } })).data, apiKeys: [] } });
  // restore the admin's own key after the experiment
  r = await admin.req("POST", "/api/keys", { body: { name: "admin-key-2" } });
  ADM.key = r.data.key; ADM.keyId = r.data.id;
  await new Promise((res) => setTimeout(res, 31000)); // let the 30 s key→owner cache expire

  console.log("10. API keys only reach their owner's providers");
  r = await anon.req("GET", "/v1/models", { headers: { authorization: `Bearer ${A.key}` } });
  check(r.status === 200, "alice key works on /v1/models", r.status);
  r = await anon.req("GET", "/v1/models", { headers: { authorization: `Bearer ${A.key.slice(0, -2)}xx` } });
  check(r.status === 401, "tampered key refused", r.status);
  r = await bob.req("GET", "/v1/models", { headers: { authorization: "Bearer sk-not-a-key" } });
  check(r.status === 401, "unknown key refused even with a valid dashboard session", r.status);
  r = await anon.req("POST", "/v1/chat/completions", { headers: { authorization: `Bearer ${B.key}` }, body: { model: "alice-combo", messages: [{ role: "user", content: "hi" }] } });
  check(r.status >= 400 && !flat(r.data).includes("sk-alice"), "bob's key cannot use alice's combo", r.status);

  console.log("11. Usage, logs and activity are per user");
  r = await bob.req("GET", "/api/usage/history");
  check(r.status === 200 && !flat(r.data).includes(A.key), "bob usage history has no alice key", r.status);
  r = await alice.req("GET", "/api/mu/me/activity?limit=500");
  check(r.status === 200 && r.data.items.length > 0 && r.data.items.every((e) => e.username === "alice"), "alice activity only has alice's events", r.data.items?.length);
  r = await bob.req("GET", "/api/mu/admin/activity");
  check(r.status === 403, "bob cannot read the global activity log", r.status);
  r = await admin.req("GET", "/api/mu/admin/activity?limit=500");
  const names = new Set((r.data.items || []).map((e) => e.username));
  check(r.status === 200 && names.has("alice") && names.has("bob") && names.has("admin"), "admin sees everyone's activity", [...names]);
  check((r.data.items || []).some((e) => e.action === "auth.login_failed" || e.action === "auth.totp_failed"), "failed 2FA/login attempts are recorded");

  console.log("12. Roles: users cannot reach admin or host-level features");
  for (const p of ["/api/mu/admin/users", "/api/tunnel/status", "/api/cli-tools/all-statuses", "/api/translator/console-logs", "/api/version/update", "/api/version", "/api/pxpipe/status", "/api/headroom/status"]) {
    r = await bob.req(p === "/api/version/update" ? "POST" : "GET", p);
    check(r.status === 403, `bob → ${p} is 403`, r.status);
  }
  r = await bob.req("GET", "/api/settings/database");
  check(r.status === 403, "bob cannot export/import the database", r.status);
  r = await bob.req("POST", "/api/proxy-pools", { body: { name: "x", proxyUrl: "http://127.0.0.1:1" } });
  check(r.status === 403, "bob cannot create proxy pools", r.status);
  r = await bob.req("GET", "/api/proxy-pools");
  check(r.status === 200, "bob can still list proxy pools (provider pages read them)", r.status);
  r = await bob.req("POST", `/api/mu/admin/users/${aliceId}/action`, { body: { action: "reset-2fa" } });
  check(r.status === 403, "bob cannot reset alice's 2FA", r.status);
  r = await bob.req("PATCH", `/api/mu/admin/users/${bobId}`, { body: { role: "admin" } });
  check(r.status === 403, "bob cannot promote himself", r.status);

  console.log("13. Forged / legacy session tokens are useless");
  const forged = new Client("forged");
  forged.jar.set("auth_token", "eyJhbGciOiJIUzI1NiJ9.eyJhdXRoZW50aWNhdGVkIjp0cnVlfQ.invalid");
  r = await forged.req("GET", "/api/providers");
  check(r.status === 401, "forged token refused", r.status);

  console.log("14. Second login needs the authenticator code; replayed codes fail");
  await login(alice, "alice", "Alice-pass-123");
  const replay = new Client("replay");
  r = await replay.req("POST", "/api/mu/auth/login", { body: { username: "alice", password: "Alice-pass-123" } });
  r = await replay.req("POST", "/api/mu/auth/totp/verify", { body: { code: hotp(secrets.get("alice"), usedStep.get("alice")) } });
  check(r.status === 401, "replayed TOTP code refused", r.status);
  r = await replay.req("POST", "/api/mu/auth/login", { body: { username: "alice", password: "wrong-password" } });
  check(r.status === 401, "wrong password refused", r.status);

  console.log("15. Disabling a user cuts off sessions and API keys at once");
  r = await admin.req("PATCH", `/api/mu/admin/users/${bobId}`, { body: { isActive: false } });
  check(r.status === 200 && r.data.user.isActive === false, "admin disabled bob", r.data);
  r = await bob.req("GET", "/api/keys");
  check(r.status === 401, "bob's session no longer works", r.status);
  r = await anon.req("GET", "/v1/models", { headers: { authorization: `Bearer ${B.key}` } });
  check(r.status === 401, "bob's API key no longer works", r.status);
  r = await bob.req("POST", "/api/mu/auth/login", { body: { username: "bob", password: "Bob-pass-123" } });
  check(r.status === 403, "bob cannot sign in", r.status);

  console.log("16. Logout revokes the server-side session");
  const stolen = alice.jar.get("auth_token");
  await alice.req("POST", "/api/auth/logout");
  const thief = new Client("thief");
  thief.jar.set("auth_token", stolen);
  r = await thief.req("GET", "/api/keys");
  check(r.status === 401, "a copied session cookie is dead after logout", r.status);

  console.log(`\n${checks - failures}/${checks} checks passed`);
  process.exit(failures ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(2); });
