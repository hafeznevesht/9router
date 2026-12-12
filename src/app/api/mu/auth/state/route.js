// Where is the browser in the login flow? Lets the login page resume after a reload.
import { NextResponse } from "next/server";
import { readPending, NO_STORE } from "@/multiuser/authFlow";
import { getRequestIdentity } from "@/multiuser/context";

export async function GET() {
  const identity = await getRequestIdentity();
  if (identity?.type === "session") return NextResponse.json({ stage: "done", username: identity.username }, { headers: NO_STORE });
  const pending = await readPending(["enroll", "totp", "password"]);
  const stage = !pending ? "password" : pending.stage === "password" ? "password-change" : pending.stage;
  return NextResponse.json({ stage, username: pending?.user?.username || null }, { headers: NO_STORE });
}
