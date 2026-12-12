// Admin: everyone's activity history, filterable.
import { ok, requireAdmin, handleError } from "@/multiuser/http";
import { queryAudit } from "@/multiuser/audit";

export async function GET(request) {
  try {
    await requireAdmin();
    const sp = request.nextUrl.searchParams;
    const rows = await queryAudit({ userId: sp.get("userId"), action: sp.get("action"), q: sp.get("q"), before: sp.get("before"), limit: sp.get("limit") });
    return ok({ items: rows });
  } catch (e) { return handleError(e); }
}
