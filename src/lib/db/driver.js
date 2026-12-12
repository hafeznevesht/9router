import { ensureDirs, DATA_FILE } from "./paths.js";
import { stripNullBytes } from "./helpers/nullBytes.js";
// [multiuser] per-tenant database selection — see src/multiuser/README.md
import { resolveCurrentTenant, PRIMARY_TENANT } from "@/multiuser/context.js";
import { tenantDbFile, ensureTenantDir } from "@/multiuser/paths.js";

// Use global to survive Next.js dev hot-reload (module state resets on reload)
if (!global._dbAdapter) global._dbAdapter = { instance: null, initPromise: null, logged: false };
const state = global._dbAdapter;

async function tryBunSqlite(DATA_FILE) {
  // Bun runtime only — built-in, no install needed
  if (!process.versions.bun) return null;
  try {
    const { createBunSqliteAdapter } = await import("./adapters/bunSqliteAdapter.js");
    return await createBunSqliteAdapter(DATA_FILE);
  } catch (e) {
    console.warn(`[DB] bun:sqlite unavailable: ${e.message}`);
    return null;
  }
}

async function tryBetterSqlite(DATA_FILE) {
  // Skip on Bun — better-sqlite3 native bindings unsupported
  if (process.versions.bun) return null;
  // Skip on Node >= 24: the native addon SIGSEGVs on load there, which is a
  // process-level crash the try/catch below cannot recover from. node:sqlite covers it.
  const [nodeMajor] = process.versions.node.split(".").map(Number);
  if (nodeMajor >= 24) return null;
  try {
    const { createBetterSqliteAdapter } = await import("./adapters/betterSqliteAdapter.js");
    return createBetterSqliteAdapter(DATA_FILE);
  } catch (e) {
    console.warn(`[DB] better-sqlite3 unavailable: ${e.message}`);
    return null;
  }
}

async function tryNodeSqlite(DATA_FILE) {
  // Built-in since Node 22.5.0 — no install needed. Skip under Bun (no node:sqlite).
  if (process.versions.bun) return null;
  const [maj, min] = process.versions.node.split(".").map(Number);
  if (maj < 22 || (maj === 22 && min < 5)) return null;
  try {
    const { createNodeSqliteAdapter } = await import("./adapters/nodeSqliteAdapter.js");
    return await createNodeSqliteAdapter(DATA_FILE);
  } catch (e) {
    console.warn(`[DB] node:sqlite unavailable: ${e.message}`);
    return null;
  }
}

async function trySqlJs(DATA_FILE) {
  try {
    const { createSqlJsAdapter } = await import("./adapters/sqljsAdapter.js");
    return await createSqlJsAdapter(DATA_FILE);
  } catch (e) {
    console.warn(`[DB] sql.js unavailable: ${e.message}`);
    return null;
  }
}

/**
 * Make every bound string NUL-safe, once, for all drivers.
 *
 * SQLite stores TEXT as a NUL-terminated C string, so a bound string with an
 * embedded NUL is rejected by better-sqlite3 ("String contains null byte") and
 * silently truncated by node:sqlite. Values that carry raw bytes — a model id
 * or endpoint from the request, tool output, a diff — can contain one, and the
 * write then either aborts the flush worker or loses the tail without a
 * trace. Sanitising at the binding boundary covers every driver and every
 * column type with a single rule, instead of one call site at a time.
 *
 * @param {object} adapter
 * @returns {object} adapter with NUL-safe run/get/all
 */
function withNullByteSafeParams(adapter) {
  const clean = (params) => (Array.isArray(params) ? params.map(stripNullBytes) : params);
  return {
    ...adapter,
    run: (sql, params = []) => adapter.run(sql, clean(params)),
    get: (sql, params = []) => adapter.get(sql, clean(params)),
    all: (sql, params = []) => adapter.all(sql, clean(params)),
  };
}

// [multiuser] `file` / `opts` added: the same driver chain opens tenant DBs and the system DB.
export async function openRawAdapter(DATA_FILE) {
  ensureDirs();
  // Order per runtime:
  //   Bun:  bun:sqlite → sql.js
  //   Node: better-sqlite3 → node:sqlite (≥22.5) → sql.js
  let adapter = await tryBunSqlite(DATA_FILE);
  if (!adapter) adapter = await tryBetterSqlite(DATA_FILE);
  if (!adapter) adapter = await tryNodeSqlite(DATA_FILE);
  if (!adapter) adapter = await trySqlJs(DATA_FILE);
  if (!adapter) throw new Error("[DB] No SQLite driver available (bun/better/node/sql.js all failed)");

  return withNullByteSafeParams(adapter);
}

async function initAdapter(DATA_FILE = tenantDbFile(PRIMARY_TENANT), opts = {}) {
  let adapter = await openRawAdapter(DATA_FILE);

  if (!state.logged) {
    console.log(`[DB] Driver: ${adapter.driver} | file: ${DATA_FILE}`);
    state.logged = true;
  }

  const { runMigrationOnce } = await import("./migrate.js");
  await runMigrationOnce(adapter, opts);
  return adapter;
}

// [multiuser] Non-primary tenants: one adapter per tenant id.
if (!global._dbTenantAdapters) global._dbTenantAdapters = new Map();
const tenantAdapters = global._dbTenantAdapters;

export async function getAdapterForTenant(tenantId) {
  if (tenantId === PRIMARY_TENANT) return getPrimaryAdapter();
  // Legacy JSON import must only ever land in the primary DB.
  await getPrimaryAdapter();
  let entry = tenantAdapters.get(tenantId);
  if (!entry) {
    entry = { instance: null, initPromise: null };
    tenantAdapters.set(tenantId, entry);
    // Each adapter registers its own shutdown listeners.
    process.setMaxListeners(Math.max(process.getMaxListeners(), 20 + tenantAdapters.size * 4));
    ensureTenantDir(tenantId);
    entry.initPromise = initAdapter(tenantDbFile(tenantId), { allowLegacyImport: false })
      .then((a) => { entry.instance = a; return a; })
      .catch((e) => { tenantAdapters.delete(tenantId); throw e; });
  }
  return entry.instance || entry.initPromise;
}

export function closeTenantAdapter(tenantId) {
  const entry = tenantAdapters.get(tenantId);
  tenantAdapters.delete(tenantId);
  try { entry?.instance?.close?.(); } catch {}
}

export async function getAdapter() {
  return getAdapterForTenant(await resolveCurrentTenant());
}

async function getPrimaryAdapter() {
  if (state.instance) return state.instance;
  if (!state.initPromise) state.initPromise = initAdapter().then((a) => { state.instance = a; return a; });
  return state.initPromise;
}

export function getAdapterSync() {
  // [multiuser] sync access is only meaningful for the primary tenant.
  if (!state.instance) throw new Error("[DB] adapter not initialized — await getAdapter() first");
  return state.instance;
}
