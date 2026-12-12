// Change own password (current password + authenticator code). Other sessions are signed out.
import bcrypt from "bcryptjs";
import { ok, fail, requireUser, handleError, readJson } from "@/multiuser/http";
import { setPassword, verifySecondFactor, createSession } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";
import { cookies } from "next/headers";
import { setDashboardAuthCookie } from "@/lib/auth/dashboardSession";
import { getClientIp } from "@/lib/auth/loginLimiter";

export async function POST(request) {
  try {
    const { user } = await requireUser();
    const { currentPassword, newPassword, code } = await readJson(request);
    if (!(await bcrypt.compare(String(currentPassword || ""), user.passwordHash))) return fail(401, "Current password is wrong");
    if (!(await verifySecondFactor(user.id, { code })).ok) return fail(401, "Invalid authenticator code");
    await setPassword(user.id, newPassword); // revokes every session
    const sid = await createSession(user.id, { ip: getClientIp(request), userAgent: request.headers.get("user-agent") });
    await setDashboardAuthCookie(await cookies(), request, { uid: user.id, sid, mfa: true, username: user.username });
    await logAudit({ action: "auth.password_changed", details: { forced: false } });
    return ok({ ok: true });
  } catch (e) { return handleError(e); }
}
