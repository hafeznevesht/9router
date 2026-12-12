// Multi-user request/tenant context.
//
// Every HTTP request handled by custom-server.js runs inside an AsyncLocalStorage
// "request scope" (see installRequestScope in custom-server.js). The scope starts
// unresolved; the first DB access (or the middleware guard) resolves which user
// — and therefore which tenant database — the request belongs to.
//
// Code that runs outside any request (background token refresh, startup work,
// unit tests) has no scope and keeps the upstream single-tenant behaviour: it
// uses the PRIMARY tenant (the original data.sqlite, owned by the bootstrap
// admin). Background jobs that must touch every tenant use forEachTenant().
//
// This module must stay dependency-free (it is imported by the DB driver).
import { AsyncLocalStorage } from "node:async_hooks";

export const PRIMARY_TENANT = "primary";
// In-memory bucket for request scopes that are not resolved yet / anonymous.
// Never maps to a database: getAdapter() resolves before touching SQLite.
const UNRESOLVED_BUCKET = "__unresolved__";

const ALS_KEY = Symbol.for("9router.multiuser.als");
// Shared across the custom server (CJS), the Next server bundle and the
// middleware bundle: one AsyncLocalStorage instance per process.
export const als = (globalThis[ALS_KEY] ||= new AsyncLocalStorage());

const TENANT_ID_RE = /^[a-f0-9-]{8,64}$/i; // tenant ids are user UUIDs

export function isValidTenantId(id) {
  return id === PRIMARY_TENANT || (typeof id === "string" && TENANT_ID_RE.test(id));
}

export function getStore() {
  return als.getStore() || null;
}

/** True when this code runs inside an HTTP request scope from custom-server.js. */
export function inRequestScope() {
  return getStore()?.kind === "request";
}

/**
 * Tenant id for synchronous callers (in-memory state scoping). Never triggers
 * resolution: an unresolved request gets an isolated throwaway bucket rather
 * than the primary tenant.
 */
export function currentTenantKeySync() {
  const store = getStore();
  if (!store) return PRIMARY_TENANT;
  if (store.kind === "tenant") return store.tenantId;
  if (store.resolved && store.tenantId) return store.tenantId;
  return UNRESOLVED_BUCKET;
}

/**
 * Resolve the tenant for the current async context. Returns a tenant id.
 * Anonymous request scopes (public routes such as /api/health or the login page)
 * resolve to the primary tenant for READ access to non-sensitive settings —
 * the multi-user guard blocks anonymous access to every other route.
 */
export async function resolveCurrentTenant() {
  const store = getStore();
  if (!store) return PRIMARY_TENANT;
  if (store.kind === "tenant") return store.tenantId;
  await getRequestIdentity();
  if (!store.tenantId) {
    // Fail closed: an unauthenticated request outside the public allow-list
    // must never fall back to someone's data.
    const err = new Error("[multiuser] no authenticated user for this request");
    err.status = 401;
    throw err;
  }
  return store.tenantId;
}

/** Identity of the current request ({type, userId, username, role, tenantId}) or null. */
export async function getRequestIdentity() {
  const store = getStore();
  if (!store || store.kind !== "request") return null;
  if (!store.resolved) {
    if (!store.resolving) store.resolving = import("./resolver.js").then((m) => m.resolveRequestScope(store));
    await store.resolving;
  }
  return store.auth || null;
}

/** Run fn with an explicit tenant (background jobs, OAuth callback servers). */
export function runAsTenant(tenantId, fn) {
  if (!isValidTenantId(tenantId)) throw new Error(`[multiuser] invalid tenant id: ${tenantId}`);
  return als.run({ kind: "tenant", tenantId }, fn);
}

/**
 * Capture the current tenant so a callback that fires later from an unrelated
 * async context (e.g. a local OAuth callback server) runs in the right tenant.
 */
export function bindToCurrentTenant(fn) {
  const tenantId = currentTenantKeySync();
  if (tenantId === UNRESOLVED_BUCKET) return fn;
  return (...args) => runAsTenant(tenantId, () => fn(...args));
}

// ─── Per-tenant in-memory state ─────────────────────────────────────────
// Each tenantScoped() owner keeps its own tenant → value map, so state lives
// exactly as long as the module that created it (like the upstream singleton).
const registries = new Set(); // every per-owner Map, for clearTenantState()

function scopedStore(init) {
  const perTenant = new Map();
  registries.add(perTenant);
  return () => {
    const key = currentTenantKeySync();
    if (!perTenant.has(key)) perTenant.set(key, init());
    return perTenant.get(key);
  };
}

/**
 * A stand-in object whose every property access is forwarded to the CURRENT
 * tenant's own instance. Lets upstream code keep `const cache = ...` module
 * singletons while each tenant gets a private one:
 *
 *   const recentRing = tenantScoped("usage.recentRing", () => ({ items: [] }));
 *
 * Works for plain objects, Maps, Sets and EventEmitters (methods are bound to
 * the real per-tenant instance). `name` is for debugging only.
 */
export function tenantScoped(name, init) {
  const target = scopedStore(init);
  return new Proxy(Object.create(null), {
    get(_t, prop) {
      const obj = target();
      const value = Reflect.get(obj, prop, obj);
      return typeof value === "function" ? value.bind(obj) : value;
    },
    set(_t, prop, value) { return Reflect.set(target(), prop, value); },
    has(_t, prop) { return Reflect.has(target(), prop); },
    deleteProperty(_t, prop) { return Reflect.deleteProperty(target(), prop); },
    ownKeys() { return Reflect.ownKeys(target()); },
    getOwnPropertyDescriptor(_t, prop) {
      const d = Reflect.getOwnPropertyDescriptor(target(), prop);
      if (d) d.configurable = true;
      return d;
    },
  });
}

/** Drop all in-memory state of a tenant (user deleted). */
export function clearTenantState(tenantId) {
  for (const m of registries) m.delete(tenantId);
}

/**
 * Run fn once per tenant (primary first), each inside its own tenant scope.
 * Errors in one tenant never stop the others.
 */
export async function forEachTenant(fn) {
  let ids = [PRIMARY_TENANT];
  try {
    const { listTenantIds } = await import("./users.js");
    ids = await listTenantIds();
  } catch (e) {
    console.warn(`[multiuser] forEachTenant: cannot list tenants (${e?.message || e}) — primary only`);
  }
  for (const id of ids) {
    try { await runAsTenant(id, () => fn(id)); }
    catch (e) { console.warn(`[multiuser] tenant ${id} job failed:`, e?.message || e); }
  }
}

/** True if fn returns truthy for at least one tenant (each run in its own scope). */
export async function someTenant(fn) {
  let found = false;
  await forEachTenant(async (id) => { if (!found && (await fn(id))) found = true; });
  return found;
}
