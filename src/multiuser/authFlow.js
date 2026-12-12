// Login state machine shared by the /api/mu/auth/* routes.
//
//   password ──► enroll (first login: scan QR, confirm a code)  ─┐
//            └─► totp   (enrolled: 6-digit code or recovery code) ┤
//                                                                ▼
//                       password-change (if mustChangePassword) ─► session
//
// Between steps the browser holds a short-lived "mu_pending" cookie signed
// with a key that is NOT the session key, so it can never pass as a session.
import crypto from "node:crypto";
import { SignJWT, jwtVerify } from "jose";
import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { setDashboardAuthCookie, shouldUseSecureCookie } from "@/lib/auth/dashboardSession";
import { checkLock, recordFail, recordSuccess, getClientIp } from "@/lib/auth/loginLimiter";
import { getUserById, createSession, recordLoginSuccess } from "./users.js";
import { logAudit } from "./audit.js";
import { sha256, deriveKey } from "./secretBox.js";

export const PENDING_COOKIE = "mu_pending";
const PENDING_TTL_SEC = 10 * 60;
export const NO_STORE = { "Cache-Control": "no-store" };

async function getPendingKey() {
  return new Uint8Array(deriveKey("mu-pending-login"));
}

export async function setPending(user, stage, request) {
  const token = await new SignJWT({ uid: user.id, stage, pv: sha256(user.passwordHash).slice(0, 16) })
    .setProtectedHeader({ alg: "HS256" })
    .setIssuedAt()
    .setExpirationTime(`${PENDING_TTL_SEC}s`)
    .sign(await getPendingKey());
  const store = await cookies();
  store.set(PENDING_COOKIE, token, {
    httpOnly: true, sameSite: "strict", path: "/", maxAge: PENDING_TTL_SEC,
    secure: shouldUseSecureCookie(request),
  });
}

/** Read the pending login; `stages` = which steps this endpoint accepts. */
export async function readPending(stages) {
  const store = await cookies();
  const token = store.get(PENDING_COOKIE)?.value;
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, await getPendingKey());
    if (!stages.includes(payload.stage)) return null;
    const user = await getUserById(payload.uid);
    // Password changed / account disabled since the first step → start over.
    if (!user || user.isActive !== 1 || sha256(user.passwordHash).slice(0, 16) !== payload.pv) return null;
    return { user, stage: payload.stage };
  } catch {
    return null;
  }
}

export async function clearPending() {
  const store = await cookies();
  store.delete(PENDING_COOKIE);
}

export function nextStageAfterPassword(user) {
  return user.totpEnabled === 1 ? "totp" : "enroll";
}

/** After the second factor: either a forced password change or the real session. */
export async function afterSecondFactor(user, request, extra = {}) {
  if (user.mustChangePassword === 1) {
    await setPending(user, "password", request);
    return NextResponse.json({ ok: true, next: "password", ...extra }, { headers: NO_STORE });
  }
  return completeLogin(user, request, extra);
}

export async function completeLogin(user, request, extra = {}) {
  const ip = getClientIp(request);
  const sid = await createSession(user.id, { ip, userAgent: request.headers.get("user-agent") });
  const store = await cookies();
  await setDashboardAuthCookie(store, request, { uid: user.id, sid, mfa: true, username: user.username });
  store.delete(PENDING_COOKIE);
  await recordLoginSuccess(user.id, ip);
  recordSuccess(ip);
  await logAudit({ action: "auth.login", userId: user.id, username: user.username, tenantId: user.tenantId, status: 200, details: { sessionId: sid.slice(0, 8) } });
  return NextResponse.json({ ok: true, next: "done", ...extra }, { headers: NO_STORE });
}

export function ipLocked(request) {
  const lock = checkLock(getClientIp(request));
  if (!lock.locked) return null;
  return NextResponse.json(
    { error: `Too many failed attempts. Try again in ${lock.retryAfter}s.`, retryAfter: lock.retryAfter },
    { status: 429, headers: { "Retry-After": String(lock.retryAfter), ...NO_STORE } }
  );
}

export function recordIpFailure(request) {
  recordFail(getClientIp(request));
}

export async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}

export function randomTempPassword() {
  return crypto.randomBytes(9).toString("base64url");
}
