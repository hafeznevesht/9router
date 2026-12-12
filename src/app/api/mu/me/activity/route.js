// Own activity history only.
import { ok, requireUser, handleError } from "@/multiuser/http";
import { queryAudit } from "@/multiuser/audit";

export async function GET(request) {
  try {
    const { user } = await requireUser();
    const sp = request.nextUrl.searchParams;
    const rows = await queryAudit({ userId: user.id, action: sp.get("action"), q: sp.get("q"), before: sp.get("before"), limit: sp.get("limit") });
    return ok({ items: rows });
  } catch (e) { return handleError(e); }
}
