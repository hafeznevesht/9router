// Own sessions; DELETE signs out every other session.
import { ok, requireUser, handleError } from "@/multiuser/http";
import { listUserSessions, revokeUserSessions } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";

export async function GET() {
  try {
    const { user, identity } = await requireUser();
    const sessions = (await listUserSessions(user.id)).map((s) => ({ ...s, current: identity.sessionId.startsWith(s.id) }));
    return ok({ sessions });
  } catch (e) { return handleError(e); }
}

export async function DELETE() {
  try {
    const { user, identity } = await requireUser();
    await revokeUserSessions(user.id, { exceptSessionId: identity.sessionId });
    await logAudit({ action: "auth.sessions_revoked", details: { scope: "others" } });
    return ok({ ok: true });
  } catch (e) { return handleError(e); }
}
