// Multi-user fork: TOTP (RFC 6238) and route policy.
import { describe, it, expect } from "vitest";
import { base32Encode, base32Decode, hotp, totp, verifyTotp, otpauthUrl, currentStep } from "@/multiuser/totp.js";
import {
  isAdminOnlyPath, isPublicApiPath, isLlmPath, isSystemTenantPath, isDisabledUpstreamAuth, normalizePath, shouldAudit,
  isUserPage, isAdminFeatureApi,
} from "@/multiuser/policy.js";

// RFC 6238 Appendix B secret (ASCII "12345678901234567890"), SHA-1.
const RFC_SECRET = base32Encode(Buffer.from("12345678901234567890"));

describe("TOTP", () => {
  it("base32 round-trips", () => {
    const buf = Buffer.from([0, 1, 2, 250, 255, 7, 9]);
    expect(base32Decode(base32Encode(buf))).toEqual(buf);
  });

  it("matches the RFC 6238 SHA-1 vectors (last 6 digits)", () => {
    // 8-digit vectors: 94287082, 07081804, 14050471, 89005924, 69279037, 65353130
    const vectors = [[59, "287082"], [1111111109, "081804"], [1111111111, "050471"], [1234567890, "005924"], [2000000000, "279037"], [20000000000, "353130"]];
    for (const [t, code] of vectors) expect(totp(RFC_SECRET, t * 1000)).toBe(code);
  });

  it("accepts ±1 step for clock drift, rejects older", () => {
    const now = 1_700_000_000_000;
    const step = currentStep(now);
    expect(verifyTotp(RFC_SECRET, hotp(RFC_SECRET, step - 1), { nowMs: now })).toBe(step - 1);
    expect(verifyTotp(RFC_SECRET, hotp(RFC_SECRET, step + 1), { nowMs: now })).toBe(step + 1);
    expect(verifyTotp(RFC_SECRET, hotp(RFC_SECRET, step - 2), { nowMs: now })).toBeNull();
  });

  it("refuses a replayed code (step <= last accepted)", () => {
    const now = 1_700_000_000_000;
    const step = currentStep(now);
    const code = hotp(RFC_SECRET, step);
    expect(verifyTotp(RFC_SECRET, code, { nowMs: now, lastStep: step })).toBeNull();
    expect(verifyTotp(RFC_SECRET, code, { nowMs: now, lastStep: step - 1 })).toBe(step);
  });

  it("rejects malformed codes", () => {
    for (const bad of ["", "12345", "1234567", "abcdef", null, undefined, "12 34 5x"]) {
      expect(verifyTotp(RFC_SECRET, bad)).toBeNull();
    }
  });

  it("builds a Google Authenticator URL", () => {
    const url = otpauthUrl({ secret: "ABC", account: "alice", issuer: "9Router" });
    expect(url).toMatch(/^otpauth:\/\/totp\/9Router%3Aalice\?/);
    expect(url).toContain("secret=ABC");
    expect(url).toContain("digits=6");
    expect(url).toContain("period=30");
  });
});

describe("route policy", () => {
  it("normalises tricky paths before matching", () => {
    expect(normalizePath("/API//Tunnel/")).toBe("/api/tunnel");
    expect(normalizePath("/api/%74unnel/enable")).toBe("/api/tunnel/enable");
    expect(normalizePath("/api\\tunnel")).toBe("/api/tunnel");
  });

  it("host-level features are admin-only, including encoded/cased variants", () => {
    for (const p of ["/api/tunnel/enable", "/API/TUNNEL/enable", "/api/%74unnel/enable", "/api/cli-tools/claude-settings",
      "/api/shutdown", "/api/version/update", "/api/translator/save", "/api/mcp/x/sse", "/api/pxpipe/start",
      "/api/oauth/cursor/auto-import", "/api/oauth/some-new-app/auto-import", "/api/mu/admin/users", "/dashboard/console-log",
      "/api/headroom/proxy/x", "/api/settings/proxy-test"]) {
      expect(isAdminOnlyPath(p), p).toBe(true);
    }
    for (const p of ["/api/providers", "/api/keys", "/api/combos", "/api/usage/stats", "/api/settings", "/api/mu/me", "/dashboard/providers",
      "/api/tunnelx", "/api/oauth/codex/start"]) {
      expect(isAdminOnlyPath(p), p).toBe(false);
    }
  });

  it("host-level admin routes act on the primary tenant, account admin pages do not", () => {
    expect(isSystemTenantPath("/api/tunnel/enable")).toBe(true);
    expect(isSystemTenantPath("/api/mu/admin/users")).toBe(false);
  });

  it("regular users only get the allow-listed dashboard pages and APIs", () => {
    for (const p of ["/dashboard", "/dashboard/endpoint", "/dashboard/providers/openai", "/dashboard/combos", "/dashboard/usage",
      "/dashboard/quota", "/dashboard/mu/account", "/DASHBOARD/Usage/"]) {
      expect(isUserPage(p), p).toBe(true);
    }
    for (const p of ["/dashboard/token-saver", "/dashboard/profile", "/dashboard/media-providers/tts", "/dashboard/proxy-pools",
      "/dashboard/skills", "/dashboard/settings/pricing", "/dashboard/mu/users", "/dashboard/some-new-page", "/dashboard/usagex"]) {
      expect(isUserPage(p), p).toBe(false);
    }
    expect(isAdminFeatureApi("/api/settings/database", "GET")).toBe(true);
    expect(isAdminFeatureApi("/api/media-providers/tts/elevenlabs/voices", "GET")).toBe(true);
    expect(isAdminFeatureApi("/api/proxy-pools", "POST")).toBe(true);
    expect(isAdminFeatureApi("/api/proxy-pools/x/vercel-deploy", "post")).toBe(true);
    expect(isAdminFeatureApi("/api/proxy-pools", "GET")).toBe(false);
    expect(isAdminFeatureApi("/api/settings", "PATCH")).toBe(false);
    expect(isAdminFeatureApi("/api/providers", "POST")).toBe(false);
  });

  it("public API allow-list is narrow", () => {
    expect(isPublicApiPath("/api/health")).toBe(true);
    expect(isPublicApiPath("/api/mu/auth/login")).toBe(true);
    expect(isPublicApiPath("/api/version")).toBe(false);
    expect(isAdminOnlyPath("/api/version")).toBe(true);
    expect(isPublicApiPath("/api/version/update")).toBe(false);
    expect(isPublicApiPath("/api/providers")).toBe(false);
    expect(isPublicApiPath("/api/mu/me")).toBe(false);
  });

  it("detects LLM endpoints and disabled upstream auth", () => {
    expect(isLlmPath("/v1/chat/completions")).toBe(true);
    expect(isLlmPath("/api/v1beta/models")).toBe(true);
    expect(isLlmPath("/v1x")).toBe(false);
    expect(isDisabledUpstreamAuth("/api/auth/login")).toBe(true);
    expect(isDisabledUpstreamAuth("/api/auth/oidc/callback")).toBe(true);
    expect(isDisabledUpstreamAuth("/api/auth/logout")).toBe(false);
  });

  it("audits changes, page views and LLM calls but not polling", () => {
    expect(shouldAudit("POST", "/api/providers")).toBe(true);
    expect(shouldAudit("GET", "/api/providers")).toBe(false);
    expect(shouldAudit("GET", "/dashboard/usage")).toBe(true);
    expect(shouldAudit("POST", "/v1/chat/completions")).toBe(true);
    expect(shouldAudit("GET", "/_next/static/x.js")).toBe(false);
  });
});
