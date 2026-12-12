// Multi-user fork: middleware guard decisions (with the upstream-test bypass OFF).
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, vi, beforeAll, afterAll } from "vitest";

// Session "touch" writes to the system DB — keep it in a temp dir.
process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "9router-mu-guard-"));

vi.mock("next/server", () => ({
  NextResponse: {
    next: vi.fn(() => ({ status: 200, next: true })),
    json: vi.fn((body, init) => ({ status: init?.status || 200, body })),
    redirect: vi.fn((url) => ({ status: 307, url: String(url) })),
  },
}));

const { multiUserGuard } = await import("@/multiuser/guard.js");
const { als } = await import("@/multiuser/context.js");

let saved;
beforeAll(() => { saved = process.env.MULTIUSER_UPSTREAM_GUARD_TESTS; process.env.MULTIUSER_UPSTREAM_GUARD_TESTS = "0"; });
afterAll(() => { process.env.MULTIUSER_UPSTREAM_GUARD_TESTS = saved; });

const req = (pathname) => ({ nextUrl: { pathname, search: "" }, url: `http://localhost${pathname}`, headers: new Headers() });
// A request scope whose identity is already resolved (as the resolver would leave it).
const as = (auth, pathname) => als.run(
  { kind: "request", headers: {}, url: pathname, method: "GET", resolved: true, auth, tenantId: auth.tenantId || null },
  () => multiUserGuard(req(pathname)),
);
const USER = { type: "session", userId: "u", username: "bob", role: "user", tenantId: "bbbbbbbb-1", sessionId: "s1" };
const ADMIN = { ...USER, role: "admin", username: "root" };
const ANON = { type: "anonymous" };

describe("multi-user guard", () => {
  it("fails closed without a request scope (server not started via custom-server.js)", async () => {
    expect((await multiUserGuard(req("/api/providers"))).status).toBe(503);
    expect((await multiUserGuard(req("/v1/models"))).status).toBe(503);
    expect((await multiUserGuard(req("/dashboard"))).status).toBe(503);
  });

  it("anonymous: login page and public API only", async () => {
    expect((await as(ANON, "/api/providers")).status).toBe(401);
    expect((await as(ANON, "/v1/chat/completions")).status).toBe(401);
    expect((await as(ANON, "/dashboard/usage")).url).toContain("/mu/login");
    expect(await as(ANON, "/api/health")).toBeNull();
    expect((await as(ANON, "/api/mu/auth/login")).next).toBe(true);
    expect((await as(ANON, "/login")).url).toContain("/mu/login");
  });

  it("upstream password/SSO login endpoints are gone", async () => {
    for (const p of ["/api/auth/login", "/api/auth/oidc/start", "/api/auth/saml/acs", "/api/auth/reset-password"]) {
      expect((await as(ANON, p)).status).toBe(410);
      expect((await as(ADMIN, p)).status).toBe(410);
    }
  });

  it("users cannot reach admin-only routes or pages; admins can", async () => {
    expect((await as(USER, "/api/tunnel/enable")).status).toBe(403);
    expect((await as(USER, "/api/mu/admin/users")).status).toBe(403);
    expect((await as(USER, "/dashboard/console-log")).url).toMatch(/\/dashboard$/);
    expect(await as(USER, "/api/providers")).toBeNull();
    expect(await as(ADMIN, "/api/tunnel/enable")).toBeNull();
    expect(await as(ADMIN, "/api/mu/admin/users")).toBeNull();
  });

  it("API-key identities pass on /v1", async () => {
    expect(await as({ type: "apikey", userId: "u", role: "user", tenantId: "bbbbbbbb-1" }, "/v1/chat/completions")).toBeNull();
  });
});
