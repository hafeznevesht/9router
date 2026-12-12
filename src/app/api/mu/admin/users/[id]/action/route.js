// Admin actions on a user: reset-password | reset-2fa | unlock | revoke-sessions.
import { ok, fail, requireAdmin, handleError, readJson } from "@/multiuser/http";
import { getUserById, adminResetPassword, resetTotp, unlockUser, revokeUserSessions } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";
import { randomTempPassword } from "@/multiuser/authFlow";

export async function POST(request, { params }) {
  try {
    await requireAdmin();
    const { id } = await params;
    const target = await getUserById(id);
    if (!target) return fail(404, "User not found");
    const { action, password } = await readJson(request);
    let result = { ok: true };
    switch (action) {
      case "reset-password": {
        const temp = password || randomTempPassword();
        await adminResetPassword(id, temp);
        result.temporaryPassword = password ? undefined : temp;
        break;
      }
      case "reset-2fa": await resetTotp(id); break;
      case "unlock": await unlockUser(id); break;
      case "revoke-sessions": await revokeUserSessions(id); break;
      default: return fail(400, "Unknown action");
    }
    await logAudit({ action: `admin.${action}`, details: { targetUserId: id, targetUsername: target.username } });
    return ok(result);
  } catch (e) { return handleError(e); }
}
