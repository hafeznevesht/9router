// Decide who a request belongs to and therefore which tenant DB it may use.
// Called lazily (once per request) by context.resolveCurrentTenant() and by the
// middleware guard. Sources, in order:
//   LLM routes (/v1 …):  API key → dashboard session cookie
//   everything else:     dashboard session cookie → local CLI token
import { PRIMARY_TENANT } from "./context.js";
import { isLlmPath, isPublicApiPath, isProtectedPage, isSystemTenantPath, normalizePath } from "./policy.js";

export function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i === -1) continue;
    const k = part.slice(0, i).trim();
    if (!k || k in out) continue;
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch { out[k] = part.slice(i + 1).trim(); }
  }
  return out;
}

function headerValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === "function") return headers.get(name);
  const v = headers[name];
  return Array.isArray(v) ? v[0] : v ?? null;
}

export function extractApiKeyFrom(headers, url) {
  const auth = headerValue(headers, "authorization");
  if (auth && auth.startsWith("Bearer ")) return auth.slice(7).trim();
  const x = headerValue(headers, "x-api-key");
  if (x) return x;
  const g = headerValue(headers, "x-goog-api-key");
  if (g) return g;
  try { return new URL(url || "/", "http://local").searchParams.get("key") || null; } catch { return null; }
}

/** Verify the dashboard session cookie. Returns { user, session } or null. */
export async function authenticateSessionToken(token) {
  if (!token) return null;
  const { getDashboardAuthSession } = await import("@/lib/auth/dashboardSession.js");
  const payload = await getDashboardAuthSession(token);
  // Upstream single-user tokens (no uid / no mfa) are never accepted.
  if (!payload || !payload.uid || !payload.sid || payload.mfa !== true) return null;
  const { getActiveSession, getUserById } = await import("./users.js");
  const session = await getActiveSession(payload.sid);
  if (!session || session.userId !== payload.uid) return null;
  const user = await getUserById(payload.uid);
  if (!user || user.isActive !== 1 || user.totpEnabled !== 1) return null;
  return { user, session };
}

async function isValidCliToken(token) {
  if (!token) return false;
  try {
    const { getConsistentMachineId } = await import("@/shared/utils/machineId.js");
    return token === (await getConsistentMachineId("9r-cli-auth"));
  } catch {
    return false;
  }
}

/**
 * Pure decision: given request facts, which identity applies?
 * Exported for tests. `lookups` injects the I/O.
 */
export async function resolveIdentity({ headers, url }, lookups = {}) {
  const {
    session = authenticateSessionToken,
    apiKey = async (k) => (await import("./apiKeyIndex.js")).lookupApiKeyOwner(k),
    cliToken = isValidCliToken,
  } = lookups;
  const pathname = normalizePath(new URL(url || "/", "http://local").pathname);
  const cookies = parseCookies(headerValue(headers, "cookie"));

  const fromSession = async () => {
    const s = await session(cookies.auth_token);
    if (!s) return null;
    return { type: "session", userId: s.user.id, username: s.user.username, role: s.user.role, tenantId: s.user.tenantId, sessionId: s.session.id };
  };

  if (isLlmPath(pathname)) {
    const key = extractApiKeyFrom(headers, url);
    if (key) {
      const owner = await apiKey(key);
      // A key that is presented but unknown never falls back to the cookie.
      return owner ? { type: "apikey", ...owner, keyHint: `…${key.slice(-4)}` } : { type: "anonymous", rejectedKey: `…${key.slice(-4)}` };
    }
    return (await fromSession()) || { type: "anonymous" };
  }

  const s = await fromSession();
  if (s) {
    // Host-level admin routes act on the host's own (primary) tenant.
    if (s.role === "admin" && isSystemTenantPath(pathname)) return { ...s, tenantId: PRIMARY_TENANT, systemScope: true };
    return s;
  }
  if (await cliToken(headerValue(headers, "x-9r-cli-token"))) {
    return { type: "cli", role: "admin", tenantId: PRIMARY_TENANT, username: "cli" };
  }
  return { type: "anonymous" };
}

/** Anonymous requests may read the primary tenant only on public endpoints/pages. */
export function anonymousTenantFor(pathname) {
  const p = normalizePath(pathname);
  if (p.startsWith("/api/")) return isPublicApiPath(p) ? PRIMARY_TENANT : null;
  if (isLlmPath(p) || isProtectedPage(p)) return null;
  return PRIMARY_TENANT; // public pages: landing, login, OAuth callback page
}

export async function resolveRequestScope(store) {
  try {
    const identity = await resolveIdentity({ headers: store.headers, url: store.url });
    store.auth = identity;
    if (identity.type === "anonymous") {
      const pathname = new URL(store.url || "/", "http://local").pathname;
      store.tenantId = anonymousTenantFor(pathname);
    } else {
      store.tenantId = identity.tenantId;
    }
  } catch (e) {
    console.error("[multiuser] request identity resolution failed:", e?.message || e);
    store.auth = { type: "anonymous", error: true };
    store.tenantId = null;
  } finally {
    store.resolved = true;
  }
  return store;
}
