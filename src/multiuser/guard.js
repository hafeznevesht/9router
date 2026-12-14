// Middleware hook (called first thing from src/dashboardGuard.js → proxy()).
// Returns a Response to stop the request, or null to let the upstream guard
// continue. Enforces: login + 2FA for everything non-public, admin-only host
// features, API key (or session) for the LLM gateway, and disables the
// upstream single-password / SSO login endpoints.
import { NextResponse } from "next/server";
import { getStore, getRequestIdentity } from "./context.js";
import { onRequestFinished } from "./audit.js";
import {
  LOGIN_PAGE, isLlmPath, isAdminOnlyPath, isDisabledUpstreamAuth,
  isPublicApiPath, isProtectedPage, normalizePath, isUserPage, isAdminFeatureApi,
} from "./policy.js";

// Let custom-server.js report finished responses to the activity log.
globalThis[Symbol.for("9router.multiuser.onRequestFinished")] = onRequestFinished;

const TOUCH_INTERVAL_MS = 60 * 1000;
const lastTouch = (globalThis[Symbol.for("9router.multiuser.sessionTouch")] ||= new Map());

async function touch(identity) {
  if (identity?.type !== "session") return;
  const prev = lastTouch.get(identity.sessionId) || 0;
  if (Date.now() - prev < TOUCH_INTERVAL_MS) return;
  lastTouch.set(identity.sessionId, Date.now());
  try { (await import("./users.js")).touchSession(identity.sessionId); } catch {}
}

const json = (status, error) => NextResponse.json({ error }, { status, headers: { "Cache-Control": "no-store" } });

/**
 * Upstream's own guard tests (tests/unit/dashboard-guard*.test.js …) exercise
 * the single-user rules that still run after this guard. The test config sets
 * this flag so they keep testing those rules; it only works under the vitest runner.
 */
export function upstreamGuardTestBypass() {
  return process.env.MULTIUSER_UPSTREAM_GUARD_TESTS === "1" && !!process.env.VITEST && getStore() === null;
}

export async function multiUserGuard(request) {
  if (upstreamGuardTestBypass()) return null;
  const { pathname } = request.nextUrl;
  const path = normalizePath(pathname);
  if (path.startsWith("/_next/")) return null;

  // Fail closed when the request scope is missing (server not started through
  // custom-server.js): without it every request would read the primary tenant.
  if (getStore()?.kind !== "request") {
    if (path.startsWith("/api/") || isLlmPath(path) || isProtectedPage(path)) {
      return json(503, "Multi-user mode requires starting the server through custom-server.js (npm start / npm run dev)");
    }
    return null;
  }

  if (path === "/login") {
    const url = new URL(LOGIN_PAGE, request.url);
    url.search = request.nextUrl.search;
    return NextResponse.redirect(url);
  }
  if (isDisabledUpstreamAuth(path)) return json(410, "Replaced by multi-user login (/mu/login)");

  const identity = (await getRequestIdentity()) || { type: "anonymous" };
  const anonymous = identity.type === "anonymous";
  if (!anonymous) await touch(identity);

  // Upstream logout only clears the cookie; also kill the server-side session.
  if (path === "/api/auth/logout" && identity.type === "session") {
    const { revokeSession } = await import("./users.js");
    await revokeSession(identity.sessionId);
    const { logAudit } = await import("./audit.js");
    await logAudit({ action: "auth.logout" });
  }

  if (isLlmPath(path)) {
    return anonymous ? json(401, "A valid API key is required") : null;
  }

  if (path.startsWith("/api/")) {
    // Our own login endpoints are unknown to the upstream allow-list.
    if (path === "/api/mu/auth" || path.startsWith("/api/mu/auth/")) return NextResponse.next();
    if (isPublicApiPath(path)) return null;
    if (anonymous) return json(401, "Unauthorized");
    if (identity.role !== "admin" && (isAdminOnlyPath(path) || isAdminFeatureApi(path, request.method))) {
      return json(403, "Admin only");
    }
    return null;
  }

  if (isProtectedPage(path)) {
    if (anonymous) {
      const url = new URL(LOGIN_PAGE, request.url);
      url.searchParams.set("next", pathname);
      return NextResponse.redirect(url);
    }
    if (identity.role !== "admin" && (isAdminOnlyPath(path) || !isUserPage(path))) {
      return NextResponse.redirect(new URL("/dashboard", request.url));
    }
  }
  return null;
}

/** Replacement for the upstream isAuthenticated(): a signed-in, 2FA-verified user (or the local CLI). */
export async function multiUserIsAuthenticated() {
  if (upstreamGuardTestBypass()) return undefined;
  const identity = await getRequestIdentity();
  return !!identity && identity.type !== "anonymous";
}
