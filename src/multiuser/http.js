// Small helpers for the /api/mu/* route handlers.
import { NextResponse } from "next/server";
import { getRequestIdentity } from "./context.js";
import { getUserById, UserError } from "./users.js";

export const NO_STORE = { "Cache-Control": "no-store" };

export function ok(body, status = 200) {
  return NextResponse.json(body, { status, headers: NO_STORE });
}

export function fail(status, error) {
  return NextResponse.json({ error }, { status, headers: NO_STORE });
}

/** Signed-in dashboard user (session only — API keys cannot manage accounts). */
export async function requireUser() {
  const identity = await getRequestIdentity();
  if (!identity || identity.type !== "session") throw new UserError("Unauthorized", 401);
  const user = await getUserById(identity.userId);
  if (!user || user.isActive !== 1) throw new UserError("Unauthorized", 401);
  return { identity, user };
}

export async function requireAdmin() {
  const ctx = await requireUser();
  if (ctx.user.role !== "admin") throw new UserError("Admin only", 403);
  return ctx;
}

export function handleError(e) {
  if (e instanceof UserError || e?.status) return fail(e.status || 400, e.message);
  console.error("[multiuser] route error:", e);
  return fail(500, "Internal error");
}

export async function readJson(request) {
  try { return await request.json(); } catch { return {}; }
}
