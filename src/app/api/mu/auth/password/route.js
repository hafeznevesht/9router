// Forced password change (first login of a new account, or after an admin reset).
import { NextResponse } from "next/server";
import { setPassword, getUserById, validatePassword } from "@/multiuser/users";
import { readPending, completeLogin, readJson, NO_STORE } from "@/multiuser/authFlow";
import { logAudit } from "@/multiuser/audit";
import bcrypt from "bcryptjs";

export async function POST(request) {
  const pending = await readPending(["password"]);
  if (!pending) return NextResponse.json({ error: "Login expired. Sign in again." }, { status: 401, headers: NO_STORE });
  const { newPassword } = await readJson(request);
  const err = validatePassword(newPassword);
  if (err) return NextResponse.json({ error: err }, { status: 400, headers: NO_STORE });
  if (await bcrypt.compare(newPassword, pending.user.passwordHash)) {
    return NextResponse.json({ error: "Choose a password different from the current one" }, { status: 400, headers: NO_STORE });
  }
  await setPassword(pending.user.id, newPassword);
  await logAudit({ action: "auth.password_changed", userId: pending.user.id, username: pending.user.username, tenantId: pending.user.tenantId, details: { forced: true } });
  return completeLogin(await getUserById(pending.user.id), request);
}
