"use client";
// My account: 2FA status, password, recovery codes, sessions, my activity.
import { useEffect, useState } from "react";
import { Card, Button, Input } from "@/shared/components";
import ActivityTable from "@/multiuser/ui/ActivityTable";
import { api, fetchMe } from "@/multiuser/ui/useMultiUser";

function Status({ s }) {
  if (!s?.message) return null;
  return <p className={`text-sm ${s.type === "error" ? "text-red-600" : "text-green-700 dark:text-green-400"}`}>{s.message}</p>;
}

export default function MyAccountPage() {
  const [me, setMe] = useState(null);
  const [pw, setPw] = useState({ current: "", next: "", confirm: "", code: "" });
  const [pwStatus, setPwStatus] = useState(null);
  const [rcCode, setRcCode] = useState("");
  const [codes, setCodes] = useState(null);
  const [rcStatus, setRcStatus] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [busy, setBusy] = useState("");

  const loadSessions = () => api("GET", "/api/mu/me/sessions").then((d) => setSessions(d.sessions)).catch(() => {});
  useEffect(() => { fetchMe(true).then(setMe); loadSessions(); }, []);

  const changePassword = async (e) => {
    e.preventDefault();
    if (pw.next !== pw.confirm) return setPwStatus({ type: "error", message: "Passwords do not match" });
    setBusy("pw"); setPwStatus(null);
    try {
      await api("POST", "/api/mu/me/password", { currentPassword: pw.current, newPassword: pw.next, code: pw.code });
      setPw({ current: "", next: "", confirm: "", code: "" });
      setPwStatus({ type: "ok", message: "Password changed. Your other sessions were signed out." });
      loadSessions();
    } catch (err) { setPwStatus({ type: "error", message: err.message }); } finally { setBusy(""); }
  };

  const regenerate = async (e) => {
    e.preventDefault();
    setBusy("rc"); setRcStatus(null);
    try {
      const d = await api("POST", "/api/mu/me/recovery-codes", { code: rcCode });
      setCodes(d.recoveryCodes); setRcCode("");
      fetchMe(true).then(setMe);
    } catch (err) { setRcStatus({ type: "error", message: err.message }); } finally { setBusy(""); }
  };

  const signOutOthers = async () => {
    setBusy("sess");
    try { await api("DELETE", "/api/mu/me/sessions"); await loadSessions(); } finally { setBusy(""); }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card title="My account" subtitle={me ? `${me.username} · ${me.role}` : ""}>
        {me && (
          <div className="grid gap-2 text-sm sm:grid-cols-3">
            <div><span className="text-text-muted">Two-factor:</span> <b className="text-green-700 dark:text-green-400">Google Authenticator active</b></div>
            <div><span className="text-text-muted">Recovery codes left:</span> <b>{me.recoveryCodesLeft}</b></div>
            <div><span className="text-text-muted">Last sign-in:</span> {me.lastLoginAt ? new Date(me.lastLoginAt).toLocaleString() : "—"} {me.lastLoginIp ? `(${me.lastLoginIp})` : ""}</div>
          </div>
        )}
        <p className="text-xs text-text-muted mt-3">Lost access to your authenticator? Sign in with a recovery code, or ask an admin to reset your two-factor setup.</p>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Change password">
          <form onSubmit={changePassword} className="flex flex-col gap-3">
            <Input label="Current password" type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} required />
            <Input label="New password (8+ characters)" type="password" autoComplete="new-password" value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} required />
            <Input label="Repeat new password" type="password" autoComplete="new-password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} required />
            <Input label="Authenticator code" inputMode="numeric" maxLength={6} value={pw.code} onChange={(e) => setPw({ ...pw, code: e.target.value.replace(/\D/g, "") })} required />
            <Status s={pwStatus} />
            <Button type="submit" loading={busy === "pw"} disabled={pw.code.length !== 6}>Change password</Button>
          </form>
        </Card>

        <Card title="Recovery codes" subtitle="New codes replace all old ones.">
          {codes ? (
            <div className="flex flex-col gap-3">
              <pre className="grid grid-cols-2 gap-1 text-sm font-mono bg-sidebar rounded-lg p-3 select-all">{codes.join("\n")}</pre>
              <p className="text-xs text-text-muted">Shown only once. Store them somewhere safe.</p>
              <Button variant="secondary" onClick={() => setCodes(null)}>Done</Button>
            </div>
          ) : (
            <form onSubmit={regenerate} className="flex flex-col gap-3">
              <Input label="Authenticator code" inputMode="numeric" maxLength={6} value={rcCode} onChange={(e) => setRcCode(e.target.value.replace(/\D/g, ""))} required />
              <Status s={rcStatus} />
              <Button type="submit" variant="secondary" loading={busy === "rc"} disabled={rcCode.length !== 6}>Generate new recovery codes</Button>
            </form>
          )}
        </Card>
      </div>

      <Card title="Sessions" action={<Button size="sm" variant="secondary" onClick={signOutOthers} loading={busy === "sess"}>Sign out other sessions</Button>}>
        <table className="w-full text-xs">
          <thead className="text-text-muted text-left"><tr><th className="py-1">Started</th><th>Last seen</th><th>IP</th><th>Device</th><th>State</th></tr></thead>
          <tbody>
            {sessions.map((s) => (
              <tr key={s.id + s.createdAt} className="border-t border-border/40">
                <td className="py-1 pe-2 whitespace-nowrap">{new Date(s.createdAt).toLocaleString()}</td>
                <td className="pe-2 whitespace-nowrap">{s.lastSeenAt ? new Date(s.lastSeenAt).toLocaleString() : "—"}</td>
                <td className="pe-2 font-mono">{s.ip || ""}</td>
                <td className="pe-2 truncate max-w-[260px]" title={s.userAgent || ""}>{s.userAgent || ""}</td>
                <td>{s.current ? "this device" : s.active ? "active" : "ended"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>

      <div id="activity">
        <Card title="My activity" subtitle="Your sign-ins, security events, changes and API requests.">
          <ActivityTable endpoint="/api/mu/me/activity" />
        </Card>
      </div>
    </div>
  );
}
