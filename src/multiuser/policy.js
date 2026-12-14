// Route policy for multi-user mode. Pure functions — no I/O — so the
// middleware guard, the tenant resolver and the tests share one source of truth.
//
// When upstream adds a route that touches the HOST (spawns processes, writes
// files outside the tenant DB, reads global logs), add its prefix to
// ADMIN_ONLY_PREFIXES. See docs/MULTIUSER.md → "Upstream sync checklist".

export function normalizePath(pathname) {
  let p = String(pathname || "/");
  try { p = decodeURIComponent(p); } catch { /* keep raw */ }
  p = p.replace(/\\/g, "/").replace(/\/{2,}/g, "/").toLowerCase();
  if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  return p;
}

const matches = (pathname, prefixes) => {
  const n = normalizePath(pathname);
  return prefixes.some((p) => n === p || n.startsWith(`${p}/`));
};

// LLM gateway endpoints: authenticated by API key (or a dashboard session).
export const LLM_PREFIXES = ["/v1", "/v1beta", "/api/v1", "/api/v1beta", "/codex", "/responses"];

// Host-level features. Users get 403; admins run them against the PRIMARY
// tenant (the host's own settings), whichever admin is signed in.
export const ADMIN_ONLY_PREFIXES = [
  "/api/cli-tools",
  "/api/headroom",
  "/api/mcp",
  "/api/pxpipe",
  "/api/shutdown",
  "/api/version", // update check + /update + /shutdown: only admins see/act on new versions
  "/api/tunnel",
  "/api/translator",
  "/api/models/catalog-sync",
  "/api/settings/proxy-test",
  "/api/oauth/cursor/auto-import",
  "/api/oauth/kiro/auto-import",
  "/api/oauth/zed/auto-import",
  "/api/oauth/minimax-code",
  "/api/oauth/minimax-code-global",
  "/api/oauth/commandcode/auto-import",
  "/api/oauth/xiaomi-mimo/auto-import",
  "/api/mu/admin",
  "/dashboard/cli-tools",
  "/dashboard/console-log",
  "/dashboard/mitm",
  "/dashboard/pxpipe",
  "/dashboard/translator",
  "/dashboard/mu/users",
  "/dashboard/mu/activity-all",
];

// Admin-only routes that must operate on the host's (primary) tenant rather
// than the signed-in admin's own tenant.
export const SYSTEM_TENANT_PREFIXES = ADMIN_ONLY_PREFIXES.filter(
  (p) => !p.startsWith("/api/mu/") && !p.startsWith("/dashboard/mu/")
);

// Upstream single-user auth endpoints, replaced by /api/mu/auth/*.
export const DISABLED_UPSTREAM_AUTH = [
  "/api/auth/login",
  "/api/auth/oidc",
  "/api/auth/saml",
  "/api/auth/reset-password",
];

// Reachable without a session.
export const PUBLIC_API = [
  "/api/health",
  "/api/init",
  "/api/locale",
  "/api/auth/logout",
  "/api/auth/status",
  "/api/settings/require-login",
  "/api/mu/auth",
];

export const LOGIN_PAGE = "/mu/login";

// Dashboard pages a regular user may open; every other /dashboard page is admin-only.
// Allow-list, so pages upstream adds later stay hidden from users by default.
export const USER_PAGES = [
  "/dashboard/endpoint",
  "/dashboard/providers",
  "/dashboard/combos",
  "/dashboard/usage",
  "/dashboard/quota",
  "/dashboard/mu/account",
];
export function isUserPage(pathname) {
  return normalizePath(pathname) === "/dashboard" || matches(pathname, USER_PAGES);
}

// APIs that only back admin-only pages (DB export/import, media providers,
// proxy-pool management). Listing proxy pools stays open: provider pages read it.
const ADMIN_FEATURE_API = ["/api/settings/database", "/api/media-providers"];
export function isAdminFeatureApi(pathname, method = "GET") {
  if (matches(pathname, ADMIN_FEATURE_API)) return true;
  const m = String(method).toUpperCase();
  return matches(pathname, ["/api/proxy-pools"]) && m !== "GET" && m !== "HEAD";
}

export function isLlmPath(pathname) { return matches(pathname, LLM_PREFIXES); }
// Any ".../auto-import" route reads tokens of apps installed on the host.
const HOST_IMPORT_RE = /^\/api\/oauth\/[^/]+\/auto-import(\/|$)/;
export function isAdminOnlyPath(pathname) {
  return matches(pathname, ADMIN_ONLY_PREFIXES) || HOST_IMPORT_RE.test(normalizePath(pathname));
}
export function isSystemTenantPath(pathname) { return matches(pathname, SYSTEM_TENANT_PREFIXES); }
export function isDisabledUpstreamAuth(pathname) { return matches(pathname, DISABLED_UPSTREAM_AUTH); }
export function isPublicApiPath(pathname) {
  // /api/version/* sub-routes (update, shutdown) are admin-only, not public.
  if (normalizePath(pathname).startsWith("/api/version/")) return false;
  return matches(pathname, PUBLIC_API);
}

/** Pages that need a signed-in user. Everything else outside /api is public (landing, login, OAuth callback). */
export function isProtectedPage(pathname) {
  const n = normalizePath(pathname);
  return n === "/dashboard" || n.startsWith("/dashboard/");
}

/** Mutating requests and page views are recorded in the activity log; reads/polling are not. */
export function shouldAudit(method, pathname) {
  if (pathname.startsWith("/_next") || pathname.startsWith("/api/mu/auth")) return false; // auth routes log themselves
  if (isLlmPath(pathname)) return true;
  if (pathname.startsWith("/api/")) return method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
  return method === "GET" && isProtectedPage(pathname);
}
