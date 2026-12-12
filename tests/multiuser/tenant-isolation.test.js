// Multi-user fork: in-process proof that tenants cannot see each other's data.
// Exercises the real upstream repos (providers, API keys, combos, settings,
// usage, request details, pricing) through the per-tenant DB driver.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";

let tempDir;
const originalDataDir = process.env.DATA_DIR;

function resetGlobals() {
  try { global._dbAdapter?.instance?.close?.(); } catch {}
  delete global._dbAdapter;
  for (const e of global._dbTenantAdapters?.values?.() || []) { try { e.instance?.close?.(); } catch {} }
  delete global._dbTenantAdapters;
  const sys = globalThis[Symbol.for("9router.multiuser.systemDb")];
  try { sys?.instance?.close?.(); } catch {}
  delete globalThis[Symbol.for("9router.multiuser.systemDb")];
  delete globalThis[Symbol.for("9router.multiuser.tenantState")];
  delete globalThis[Symbol.for("9router.multiuser.apiKeyCache")];
}

async function boot() {
  resetGlobals();
  vi.resetModules();
  const ctx = await import("@/multiuser/context.js");
  const users = await import("@/multiuser/users.js");
  const db = await import("@/lib/db/index.js");
  const driver = await import("@/lib/db/driver.js");
  const apiKeyIndex = await import("@/multiuser/apiKeyIndex.js");
  return { ctx, users, db, driver, apiKeyIndex };
}

beforeEach(() => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "9router-mu-"));
  process.env.DATA_DIR = tempDir;
  process.env.MULTIUSER_SECRET = "test-secret";
});

afterEach(() => {
  resetGlobals();
  if (tempDir) fs.rmSync(tempDir, { recursive: true, force: true });
  if (originalDataDir === undefined) delete process.env.DATA_DIR; else process.env.DATA_DIR = originalDataDir;
  delete process.env.MULTIUSER_SECRET;
});

async function seed(ctx, db, tenantId, tag) {
  return ctx.runAsTenant(tenantId, async () => {
    const conn = await db.createProviderConnection({ provider: "openai", authType: "apikey", name: `${tag}-openai`, apiKey: `sk-${tag}-upstream` });
    const key = await db.createApiKey(`${tag}-key`, "machine");
    const combo = await db.createCombo({ name: `${tag}-combo`, models: ["openai/gpt-4o-mini"] });
    await db.updateSettings({ stickyRoundRobinLimit: tag.length, comboStrategy: `${tag}-strategy` });
    await db.saveRequestUsage({ provider: "openai", model: `${tag}-model`, connectionId: conn.id, apiKey: key.key, tokens: { prompt_tokens: 3, completion_tokens: 4 }, status: "ok" });
    await db.setModelAlias(`${tag}-alias`, "openai/gpt-4o-mini");
    return { conn, key, combo };
  });
}

describe("tenant isolation (per-user databases)", () => {
  it("each user's providers, keys, combos, settings, usage and aliases stay in their own DB", async () => {
    const { ctx, users, db } = await boot();
    const alice = await users.createUser({ username: "alice", password: "alice-pass-1", role: "user" });
    const bob = await users.createUser({ username: "bob", password: "bob-pass-12", role: "user" });
    const A = await seed(ctx, db, alice.id, "alice");
    const B = await seed(ctx, db, bob.id, "bob");
    const P = await seed(ctx, db, ctx.PRIMARY_TENANT, "admin");

    const snapshot = (tenantId) => ctx.runAsTenant(tenantId, async () => JSON.stringify({
      conns: await db.getProviderConnections(),
      keys: await db.getApiKeys(),
      combos: await db.getCombos(),
      settings: await db.getSettings(),
      usage: await db.getUsageHistory(),
      aliases: await db.getModelAliases(),
      export: await db.exportDb(),
    }));

    const sa = await snapshot(alice.id);
    const sb = await snapshot(bob.id);
    const sp = await snapshot(ctx.PRIMARY_TENANT);
    for (const [mine, theirs, me, others] of [[sa, [sb, sp], A, [B, P]], [sb, [sa, sp], B, [A, P]], [sp, [sa, sb], P, [A, B]]]) {
      expect(mine).toContain(me.conn.id);
      expect(mine).toContain(me.key.key);
      for (const o of others) {
        expect(mine).not.toContain(o.conn.id);
        expect(mine).not.toContain(o.key.key);
        expect(mine).not.toContain(o.combo.id);
      }
      expect(theirs.length).toBe(2);
    }
    expect(sa).not.toMatch(/sk-(bob|admin)-upstream|bob-|admin-alias/);
    expect(sb).not.toMatch(/sk-(alice|admin)-upstream|alice-|admin-alias/);

    // Lookup by another tenant's id finds nothing; update/delete by id is a no-op.
    await ctx.runAsTenant(bob.id, async () => {
      expect(await db.getProviderConnectionById(A.conn.id)).toBeFalsy();
      expect(await db.getApiKeyById(A.key.id)).toBeFalsy();
      expect(await db.getComboById(A.combo.id)).toBeFalsy();
      expect(await db.getApiKeyByKey(A.key.key)).toBeFalsy();
      expect(await db.validateApiKey(A.key.key)).toBe(false);
      await db.deleteProviderConnection(A.conn.id);
      expect(await db.deleteApiKey(A.key.id)).toBe(false);
      await db.updateApiKey(A.key.id, { isActive: false });
    });
    await ctx.runAsTenant(alice.id, async () => {
      expect(await db.getProviderConnectionById(A.conn.id)).toBeTruthy();
      expect((await db.getApiKeyById(A.key.id)).isActive).toBe(true);
    });

    // Physically separate files.
    const files = fs.readdirSync(path.join(tempDir, "tenants"));
    expect(files.sort()).toEqual([alice.id, bob.id].sort());
  });

  it("importing a database only replaces the importing user's data", async () => {
    const { ctx, users, db } = await boot();
    const alice = await users.createUser({ username: "alice", password: "alice-pass-1" });
    const bob = await users.createUser({ username: "bob", password: "bob-pass-12" });
    const A = await seed(ctx, db, alice.id, "alice");
    await seed(ctx, db, bob.id, "bob");
    await ctx.runAsTenant(bob.id, () => db.importDb({ providerConnections: [], apiKeys: [], combos: [] }));
    await ctx.runAsTenant(alice.id, async () => {
      expect((await db.getProviderConnections()).map((c) => c.id)).toContain(A.conn.id);
      expect((await db.getApiKeys()).map((k) => k.id)).toContain(A.key.id);
    });
  });

  it("API keys resolve to exactly one owner; disabled users and duplicated keys are refused", async () => {
    const { ctx, users, db, apiKeyIndex } = await boot();
    const alice = await users.createUser({ username: "alice", password: "alice-pass-1" });
    const bob = await users.createUser({ username: "bob", password: "bob-pass-12" });
    const A = await seed(ctx, db, alice.id, "alice");
    const B = await seed(ctx, db, bob.id, "bob");
    expect((await apiKeyIndex.lookupApiKeyOwner(A.key.key)).tenantId).toBe(alice.id);
    expect((await apiKeyIndex.lookupApiKeyOwner(B.key.key)).tenantId).toBe(bob.id);
    expect(await apiKeyIndex.lookupApiKeyOwner("sk-nope")).toBeNull();

    // Bob plants Alice's key in his own DB through a backup import → ambiguous → refused.
    await ctx.runAsTenant(bob.id, () => db.importDb({ apiKeys: [{ id: "planted", key: A.key.key, name: "copy" }] }));
    apiKeyIndex.invalidateApiKeyCache();
    expect(await apiKeyIndex.lookupApiKeyOwner(A.key.key)).toBeNull();

    // Disabled user → their keys stop resolving.
    await ctx.runAsTenant(bob.id, () => db.importDb({ apiKeys: [] }));
    await users.updateUser(alice.id, { isActive: false });
    expect(await apiKeyIndex.lookupApiKeyOwner(A.key.key)).toBeNull();
  });

  it("in-memory state (recent usage, live stats emitter) is per tenant", async () => {
    const { ctx, users, db } = await boot();
    const alice = await users.createUser({ username: "alice", password: "alice-pass-1" });
    const bob = await users.createUser({ username: "bob", password: "bob-pass-12" });
    let bobEvents = 0;
    await ctx.runAsTenant(bob.id, () => db.statsEmitter.on("update", () => { bobEvents++; }));
    await seed(ctx, db, alice.id, "alice");
    await new Promise((r) => setTimeout(r, 400));
    expect(bobEvents).toBe(0);
    const bobStats = await ctx.runAsTenant(bob.id, () => db.getUsageStats());
    expect(JSON.stringify(bobStats)).not.toContain("alice");
    await ctx.runAsTenant(alice.id, () => db.trackPendingRequest("alice-model", "openai", "c1", true));
    const bobActive = await ctx.runAsTenant(bob.id, () => db.getActiveRequests());
    expect(JSON.stringify(bobActive)).not.toContain("alice-model");
  });

  it("an unauthenticated request scope never falls back to someone's data", async () => {
    const { ctx, db } = await boot();
    const store = { kind: "request", headers: {}, url: "/api/providers", method: "GET", resolved: false };
    await expect(ctx.als.run(store, () => db.getProviderConnections())).rejects.toThrow(/no authenticated user/);
    const pub = { kind: "request", headers: {}, url: "/api/settings/require-login", method: "GET", resolved: false };
    await expect(ctx.als.run(pub, () => db.getSettings())).resolves.toBeTruthy();
  });

  it("users: bootstrap admin owns the primary tenant and cannot be demoted, disabled or deleted", async () => {
    const { users } = await boot();
    const list = await users.listUsers();
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ username: "admin", role: "admin", isPrimary: true, mustChangePassword: true });
    await expect(users.updateUser(list[0].id, { role: "user" })).rejects.toThrow(/primary admin/);
    await expect(users.updateUser(list[0].id, { isActive: false })).rejects.toThrow(/primary admin/);
    await expect(users.deleteUser(list[0].id)).rejects.toThrow(/primary admin/);
    await expect(users.createUser({ username: "x", password: "longenough" })).rejects.toThrow(/Username/);
    await expect(users.createUser({ username: "shorty", password: "short" })).rejects.toThrow(/8 characters/);
  });

  it("password lockout, TOTP enrolment, replay protection and recovery codes", async () => {
    const { users } = await boot();
    const { hotp, currentStep } = await import("@/multiuser/totp.js");
    const u = await users.createUser({ username: "carol", password: "carol-pass-1" });
    for (let i = 0; i < 5; i++) expect((await users.checkPassword("carol", "wrong")).ok).toBe(false);
    expect((await users.checkPassword("carol", "carol-pass-1")).reason).toBe("locked");
    await users.unlockUser(u.id);
    expect((await users.checkPassword("CAROL", "carol-pass-1")).ok).toBe(true);
    expect((await users.checkPassword("nobody", "x")).ok).toBe(false);

    const { secret } = await users.beginTotpEnrollment(u.id);
    const raw = (await users.getUserById(u.id)).totpSecretEnc;
    expect(raw).not.toContain(secret); // sealed at rest
    const step = currentStep();
    const enrolled = await users.confirmTotpEnrollment(u.id, hotp(secret, step));
    expect(enrolled.ok).toBe(true);
    expect(enrolled.recoveryCodes).toHaveLength(10);
    expect((await users.verifySecondFactor(u.id, { code: hotp(secret, step) })).ok).toBe(false); // replay
    expect((await users.verifySecondFactor(u.id, { code: hotp(secret, step + 1) })).ok).toBe(true);
    const rc = enrolled.recoveryCodes[0];
    expect((await users.verifySecondFactor(u.id, { recoveryCode: rc })).ok).toBe(true);
    expect((await users.verifySecondFactor(u.id, { recoveryCode: rc })).ok).toBe(false); // one-time
    await users.resetTotp(u.id);
    expect((await users.getUserById(u.id)).totpEnabled).toBe(0);
  });

  it("deleting a user archives their tenant and forgets their in-memory state", async () => {
    const { ctx, users, db } = await boot();
    const alice = await users.createUser({ username: "alice", password: "alice-pass-1" });
    await seed(ctx, db, alice.id, "alice");
    await users.deleteUser(alice.id);
    const entries = fs.readdirSync(path.join(tempDir, "tenants"));
    expect(entries.some((e) => e.startsWith(`${alice.id}.deleted-`))).toBe(true);
    expect(await users.getUserById(alice.id)).toBeNull();
  });
});

describe("request identity resolution", () => {
  it("API key decides the tenant on /v1; an unknown key never falls back to the cookie", async () => {
    const { resolveIdentity } = await import("@/multiuser/resolver.js");
    const lookups = {
      session: async (tok) => (tok === "good" ? { user: { id: "u1", username: "alice", role: "user", tenantId: "aaaaaaaa-1111" }, session: { id: "s1" } } : null),
      apiKey: async (k) => (k === "sk-bob" ? { userId: "u2", username: "bob", role: "user", tenantId: "bbbbbbbb-2222" } : null),
      cliToken: async () => false,
    };
    const r1 = await resolveIdentity({ url: "/v1/chat/completions", headers: { authorization: "Bearer sk-bob", cookie: "auth_token=good" } }, lookups);
    expect(r1).toMatchObject({ type: "apikey", tenantId: "bbbbbbbb-2222" });
    const r2 = await resolveIdentity({ url: "/v1/chat/completions", headers: { authorization: "Bearer sk-unknown", cookie: "auth_token=good" } }, lookups);
    expect(r2.type).toBe("anonymous");
    const r3 = await resolveIdentity({ url: "/v1/models", headers: { cookie: "auth_token=good" } }, lookups);
    expect(r3).toMatchObject({ type: "session", tenantId: "aaaaaaaa-1111" });
    // API keys are not dashboard credentials.
    const r4 = await resolveIdentity({ url: "/api/providers", headers: { authorization: "Bearer sk-bob" } }, lookups);
    expect(r4.type).toBe("anonymous");
  });

  it("admins act on the primary tenant only for host-level routes", async () => {
    const { resolveIdentity } = await import("@/multiuser/resolver.js");
    const admin = { session: async () => ({ user: { id: "a", username: "root2", role: "admin", tenantId: "cccccccc-3333" }, session: { id: "s" } }), apiKey: async () => null, cliToken: async () => false };
    expect((await resolveIdentity({ url: "/api/tunnel/enable", headers: { cookie: "auth_token=x" } }, admin)).tenantId).toBe("primary");
    expect((await resolveIdentity({ url: "/api/providers", headers: { cookie: "auth_token=x" } }, admin)).tenantId).toBe("cccccccc-3333");
    const user = { ...admin, session: async () => ({ user: { id: "u", username: "u", role: "user", tenantId: "dddddddd-4444" }, session: { id: "s" } }) };
    expect((await resolveIdentity({ url: "/api/tunnel/enable", headers: { cookie: "auth_token=x" } }, user)).tenantId).toBe("dddddddd-4444");
  });

  it("legacy single-user tokens (no uid/mfa) are not sessions", async () => {
    const { authenticateSessionToken } = await import("@/multiuser/resolver.js");
    const { createDashboardAuthToken } = await import("@/lib/auth/dashboardSession.js");
    expect(await authenticateSessionToken(await createDashboardAuthToken())).toBeNull();
    expect(await authenticateSessionToken(await createDashboardAuthToken({ uid: "x", sid: "y" }))).toBeNull();
  });
});
