// Admin: change role / enable-disable / delete one user.
import { ok, requireAdmin, handleError, readJson } from "@/multiuser/http";
import { updateUser, deleteUser, getUserById, publicUser } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";

export async function GET(_request, { params }) {
  try {
    await requireAdmin();
    const { id } = await params;
    const u = await getUserById(id);
    return u ? ok({ user: publicUser(u) }) : ok({ error: "User not found" }, 404);
  } catch (e) { return handleError(e); }
}

export async function PATCH(request, { params }) {
  try {
    const { user: actor } = await requireAdmin();
    const { id } = await params;
    const body = await readJson(request);
    const before = await getUserById(id);
    const user = await updateUser(id, { role: body.role, isActive: body.isActive, displayName: body.displayName }, { actorId: actor.id });
    await logAudit({ action: "admin.user_updated", details: { targetUserId: id, targetUsername: user.username, from: { role: before?.role, isActive: before?.isActive === 1 }, to: { role: user.role, isActive: user.isActive } } });
    return ok({ user });
  } catch (e) { return handleError(e); }
}

export async function DELETE(_request, { params }) {
  try {
    const { user: actor } = await requireAdmin();
    const { id } = await params;
    const target = await getUserById(id);
    await deleteUser(id, { actorId: actor.id });
    await logAudit({ action: "admin.user_deleted", details: { targetUserId: id, targetUsername: target?.username } });
    return ok({ ok: true });
  } catch (e) { return handleError(e); }
}
