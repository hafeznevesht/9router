// First login: confirm the authenticator with one code → 2FA active, recovery codes shown once.
import { NextResponse } from "next/server";
import { confirmTotpEnrollment, getUserById, recordSecondFactorFailure } from "@/multiuser/users";
import { readPending, afterSecondFactor, ipLocked, recordIpFailure, readJson, NO_STORE } from "@/multiuser/authFlow";
import { logAudit } from "@/multiuser/audit";

export async function POST(request) {
  const locked = ipLocked(request);
  if (locked) return locked;
  const pending = await readPending(["enroll"]);
  if (!pending) return NextResponse.json({ error: "Login expired. Sign in again." }, { status: 401, headers: NO_STORE });
  const { code } = await readJson(request);
  let result;
  try {
    result = await confirmTotpEnrollment(pending.user.id, code);
  } catch (e) {
    return NextResponse.json({ error: e.message }, { status: e.status || 400, headers: NO_STORE });
  }
  if (!result.ok) {
    recordIpFailure(request);
    await recordSecondFactorFailure(pending.user.id);
    await logAudit({ action: "auth.totp_failed", userId: pending.user.id, username: pending.user.username, tenantId: pending.user.tenantId, status: 401, details: { stage: "enroll" } });
    return NextResponse.json({ error: "Invalid code. Check the time on your phone and try again." }, { status: 401, headers: NO_STORE });
  }
  await logAudit({ action: "auth.totp_enabled", userId: pending.user.id, username: pending.user.username, tenantId: pending.user.tenantId, status: 200 });
  return afterSecondFactor(await getUserById(pending.user.id), request, { recoveryCodes: result.recoveryCodes });
}
