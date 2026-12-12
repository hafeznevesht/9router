// Small adapters that redirect upstream single-user behaviour to the
// multi-user model. Each is called from a one-line hook in an upstream file.
import bcrypt from "bcryptjs";
import { getRequestIdentity, currentTenantKeySync, PRIMARY_TENANT } from "./context.js";

/** verifyDashboardPassword(): check the signed-in user's own password. */
export async function verifyCurrentUserPassword(password) {
  if (typeof password !== "string" || !password) return false;
  const identity = await getRequestIdentity();
  if (!identity || identity.type !== "session") return false;
  const { getUserById } = await import("./users.js");
  const user = await getUserById(identity.userId);
  return !!user && user.isActive === 1 && bcrypt.compare(password, user.passwordHash);
}

/**
 * The upstream Settings page changes "the" dashboard password through
 * PATCH /api/settings { currentPassword, newPassword }. Apply it to the
 * signed-in user instead. Returns { status, body }.
 */
export async function changePasswordFromSettings({ currentPassword, newPassword }) {
  const identity = await getRequestIdentity();
  if (!identity || identity.type !== "session") return { status: 401, body: { error: "Unauthorized" } };
  if (!(await verifyCurrentUserPassword(currentPassword))) return { status: 401, body: { error: "Invalid current password" } };
  const { setPassword, createSession, getUserById } = await import("./users.js");
  const { validatePassword } = await import("./users.js");
  const err = validatePassword(newPassword);
  if (err) return { status: 400, body: { error: err } };
  await setPassword(identity.userId, newPassword); // signs out every session…
  const user = await getUserById(identity.userId);
  // …except this one: issue a fresh session cookie.
  const { cookies } = await import("next/headers");
  const { setDashboardAuthCookie } = await import("@/lib/auth/dashboardSession");
  const sid = await createSession(user.id, {});
  await setDashboardAuthCookie(await cookies(), null, { uid: user.id, sid, mfa: true, username: user.username });
  const { logAudit } = await import("./audit.js");
  await logAudit({ action: "auth.password_changed", details: { via: "settings" } });
  return { status: 200, body: { success: true } };
}

/** Process-wide side effects (outbound proxy env, …) only follow the host owner's settings. */
export function mayApplyProcessWideSettings() {
  return currentTenantKeySync() === PRIMARY_TENANT;
}
