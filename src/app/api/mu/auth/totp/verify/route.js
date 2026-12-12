// Every login after enrolment: 6-digit code (or a one-time recovery code).
import { NextResponse } from "next/server";
import { verifySecondFactor, recordSecondFactorFailure, getUserById } from "@/multiuser/users";
import { readPending, afterSecondFactor, ipLocked, recordIpFailure, readJson, NO_STORE } from "@/multiuser/authFlow";
import { logAudit } from "@/multiuser/audit";

export async function POST(request) {
  const locked = ipLocked(request);
  if (locked) return locked;
  const pending = await readPending(["totp"]);
  if (!pending) return NextResponse.json({ error: "Login expired. Sign in again." }, { status: 401, headers: NO_STORE });
  const fresh = await getUserById(pending.user.id);
  if (fresh.lockedUntil && new Date(fresh.lockedUntil) > new Date()) {
    return NextResponse.json({ error: "Account temporarily locked after too many failed attempts" }, { status: 429, headers: NO_STORE });
  }
  const { code, recoveryCode } = await readJson(request);
  const result = await verifySecondFactor(pending.user.id, { code, recoveryCode });
  if (!result.ok) {
    recordIpFailure(request);
    const nowLocked = await recordSecondFactorFailure(pending.user.id);
    await logAudit({ action: "auth.totp_failed", userId: pending.user.id, username: pending.user.username, tenantId: pending.user.tenantId, status: 401, details: { method: recoveryCode ? "recovery" : "totp", locked: nowLocked } });
    return NextResponse.json({ error: "Invalid code" }, { status: 401, headers: NO_STORE });
  }
  if (result.method === "recovery") {
    await logAudit({ action: "auth.recovery_code_used", userId: pending.user.id, username: pending.user.username, tenantId: pending.user.tenantId, details: { left: result.recoveryCodesLeft } });
  }
  return afterSecondFactor(await getUserById(pending.user.id), request, result.method === "recovery" ? { recoveryCodesLeft: result.recoveryCodesLeft } : {});
}
