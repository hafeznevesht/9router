// Step 1 of the multi-user login: username + password.
import { NextResponse } from "next/server";
import { checkPassword } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";
import { setPending, nextStageAfterPassword, ipLocked, recordIpFailure, readJson, NO_STORE } from "@/multiuser/authFlow";

export async function POST(request) {
  const locked = ipLocked(request);
  if (locked) return locked;
  const { username, password } = await readJson(request);
  if (typeof username !== "string" || typeof password !== "string" || !username || !password) {
    return NextResponse.json({ error: "Username and password are required" }, { status: 400, headers: NO_STORE });
  }
  const result = await checkPassword(username.trim(), password);
  if (!result.ok) {
    recordIpFailure(request);
    await logAudit({
      action: "auth.login_failed",
      userId: result.user?.id || null,
      username: result.user?.username || username.trim().slice(0, 64),
      tenantId: result.user?.tenantId || null,
      status: result.status,
      details: { reason: result.reason || "unknown-user" },
    });
    return NextResponse.json({ error: result.error }, { status: result.status, headers: NO_STORE });
  }
  const stage = nextStageAfterPassword(result.user);
  await setPending(result.user, stage, request);
  await logAudit({ action: "auth.password_ok", userId: result.user.id, username: result.user.username, tenantId: result.user.tenantId, status: 200, details: { next: stage } });
  return NextResponse.json({ ok: true, next: stage }, { headers: NO_STORE });
}
