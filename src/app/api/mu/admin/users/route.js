// Admin: list / create users.
import { ok, requireAdmin, handleError, readJson } from "@/multiuser/http";
import { listUsers, createUser } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";
import { randomTempPassword } from "@/multiuser/authFlow";

export async function GET() {
  try {
    await requireAdmin();
    return ok({ users: await listUsers() });
  } catch (e) { return handleError(e); }
}

export async function POST(request) {
  try {
    await requireAdmin();
    const body = await readJson(request);
    const password = body.password || randomTempPassword();
    const user = await createUser({ username: String(body.username || "").trim(), password, role: body.role || "user", displayName: body.displayName || null });
    await logAudit({ action: "admin.user_created", details: { targetUserId: user.id, targetUsername: user.username, role: user.role } });
    return ok({ user, temporaryPassword: body.password ? undefined : password }, 201);
  } catch (e) { return handleError(e); }
}
