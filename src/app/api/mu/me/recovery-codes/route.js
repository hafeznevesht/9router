// Replace own recovery codes (needs a current authenticator code).
import { ok, fail, requireUser, handleError, readJson } from "@/multiuser/http";
import { verifySecondFactor, regenerateRecoveryCodes } from "@/multiuser/users";
import { logAudit } from "@/multiuser/audit";

export async function POST(request) {
  try {
    const { user } = await requireUser();
    const { code } = await readJson(request);
    if (!(await verifySecondFactor(user.id, { code })).ok) return fail(401, "Invalid authenticator code");
    const recoveryCodes = await regenerateRecoveryCodes(user.id);
    await logAudit({ action: "auth.recovery_codes_regenerated" });
    return ok({ recoveryCodes });
  } catch (e) { return handleError(e); }
}
