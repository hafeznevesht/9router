// Abandon a half-finished login (clears the pending-login cookie).
import { NextResponse } from "next/server";
import { clearPending, NO_STORE } from "@/multiuser/authFlow";

export async function POST() {
  await clearPending();
  return NextResponse.json({ ok: true }, { headers: NO_STORE });
}
