// Who am I? Used by the dashboard (sidebar, account page).
import { ok, requireUser, handleError } from "@/multiuser/http";
import { publicUser } from "@/multiuser/users";

export async function GET() {
  try {
    const { user } = await requireUser();
    return ok({ user: publicUser(user) });
  } catch (e) { return handleError(e); }
}
