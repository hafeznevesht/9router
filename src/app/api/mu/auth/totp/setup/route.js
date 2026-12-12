// First login: create a Google Authenticator secret and return it as a QR code.
import { NextResponse } from "next/server";
import QRCode from "qrcode";
import { beginTotpEnrollment } from "@/multiuser/users";
import { readPending, NO_STORE } from "@/multiuser/authFlow";
import { logAudit } from "@/multiuser/audit";

export async function POST() {
  const pending = await readPending(["enroll"]);
  if (!pending) return NextResponse.json({ error: "Login expired. Sign in again." }, { status: 401, headers: NO_STORE });
  const { secret, otpauthUrl } = await beginTotpEnrollment(pending.user.id);
  const qrDataUrl = await QRCode.toDataURL(otpauthUrl, { margin: 1, width: 240 });
  await logAudit({ action: "auth.totp_setup_started", userId: pending.user.id, username: pending.user.username, tenantId: pending.user.tenantId });
  return NextResponse.json({ secret, otpauthUrl, qrDataUrl }, { headers: NO_STORE });
}
