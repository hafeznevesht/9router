"use client";

// Multi-user sign-in: username + password → Google Authenticator (enrol on
// first login, code afterwards) → forced password change when required.
import { useEffect, useState } from "react";
import { Card, Button, Input } from "@/shared/components";

async function post(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  return { ok: res.ok, status: res.status, data };
}

function safeNext() {
  if (typeof window === "undefined") return "/dashboard";
  const next = new URLSearchParams(window.location.search).get("next") || "/dashboard";
  // Only same-site relative paths (no //host, no scheme).
  return /^\/(?!\/)[^\s]*$/.test(next) ? next : "/dashboard";
}

export default function MultiUserLoginPage() {
  const [stage, setStage] = useState(null); // password | enroll | totp | password-change | recovery-codes
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [newPassword2, setNewPassword2] = useState("");
  const [enrollment, setEnrollment] = useState(null);
  const [recoveryCodes, setRecoveryCodes] = useState(null);
  const [afterCodes, setAfterCodes] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetch("/api/mu/auth/state").then((r) => r.json()).then((d) => {
      if (d.stage === "done") { window.location.assign(safeNext()); return; }
      setStage(d.stage);
      if (d.username) setUsername(d.username);
    }).catch(() => setStage("password"));
  }, []);

  useEffect(() => {
    if (stage !== "enroll" || enrollment) return;
    post("/api/mu/auth/totp/setup").then((r) => {
      if (r.ok) setEnrollment(r.data);
      else { setError(r.data.error || "Could not start setup"); setStage("password"); }
    });
  }, [stage, enrollment]);

  const go = (next, extra = {}) => {
    setCode(""); setError("");
    if (extra.recoveryCodes) {
      setRecoveryCodes(extra.recoveryCodes);
      setAfterCodes(next);
      setStage("recovery-codes");
      return;
    }
    if (next === "done") window.location.assign(safeNext());
    else setStage(next === "password" ? "password-change" : next);
  };

  const run = async (fn) => {
    setLoading(true); setError("");
    try { await fn(); } catch { setError("Network error. Please try again."); } finally { setLoading(false); }
  };

  const submitPassword = (e) => { e.preventDefault(); run(async () => {
    const r = await post("/api/mu/auth/login", { username, password });
    if (!r.ok) return setError(r.data.error || "Sign-in failed");
    setPassword("");
    go(r.data.next);
  }); };

  const submitEnroll = (e) => { e.preventDefault(); run(async () => {
    const r = await post("/api/mu/auth/totp/enable", { code });
    if (!r.ok) return setError(r.data.error || "Invalid code");
    go(r.data.next, r.data);
  }); };

  const submitTotp = (e) => { e.preventDefault(); run(async () => {
    const r = await post("/api/mu/auth/totp/verify", useRecovery ? { recoveryCode: code } : { code });
    if (!r.ok) {
      if (r.status === 401 && /expired/i.test(r.data.error || "")) setStage("password");
      return setError(r.data.error || "Invalid code");
    }
    go(r.data.next);
  }); };

  const submitNewPassword = (e) => { e.preventDefault(); run(async () => {
    if (newPassword !== newPassword2) return setError("Passwords do not match");
    const r = await post("/api/mu/auth/password", { newPassword });
    if (!r.ok) return setError(r.data.error || "Could not change password");
    go(r.data.next);
  }); };

  if (!stage) {
    return (
      <div className="min-h-dvh flex items-center justify-center bg-bg lg-app-shell p-4">
        <div className="inline-block animate-spin rounded-full h-8 w-8 border-b-2 border-primary" />
      </div>
    );
  }

  const subtitle = {
    password: "Sign in to your account",
    enroll: "Set up Google Authenticator (required)",
    totp: "Two-factor authentication",
    "password-change": "Choose a new password",
    "recovery-codes": "Save your recovery codes",
  }[stage];

  return (
    <div className="min-h-dvh flex items-center justify-center bg-bg lg-stage lg-app-shell p-4 relative overflow-hidden">
      <div className="lg-ambient" aria-hidden="true">
        <span className="lg-blob lg-blob-1" /><span className="lg-blob lg-blob-2" /><span className="lg-blob lg-blob-3" />
      </div>
      <div className="relative z-10 w-full max-w-md">
        <div className="text-center mb-8">
          <h1 className="text-3xl font-bold text-primary mb-2">9Router</h1>
          <p className="text-text-muted">{subtitle}</p>
        </div>
        <Card>
          {stage === "password" && (
            <form onSubmit={submitPassword} className="flex flex-col gap-4">
              <Input label="Username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
              <Input label="Password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required error={error} />
              <Button type="submit" variant="primary" className="w-full" loading={loading} disabled={!username || !password}>Continue</Button>
            </form>
          )}

          {stage === "enroll" && (
            <form onSubmit={submitEnroll} className="flex flex-col gap-4">
              <ol className="text-sm text-text-muted list-decimal ps-5 space-y-1">
                <li>Install <b>Google Authenticator</b> (or any TOTP app) on your phone.</li>
                <li>Scan this QR code, or enter the key manually.</li>
                <li>Type the 6-digit code the app shows.</li>
              </ol>
              {enrollment ? (
                <div className="flex flex-col items-center gap-2">
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img src={enrollment.qrDataUrl} alt="Authenticator QR code" width={200} height={200} className="rounded-lg bg-white p-2" />
                  <code className="text-xs break-all select-all bg-sidebar px-2 py-1 rounded">{enrollment.secret}</code>
                </div>
              ) : (
                <div className="flex justify-center py-8"><div className="animate-spin rounded-full h-6 w-6 border-b-2 border-primary" /></div>
              )}
              <Input label="6-digit code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} required error={error} />
              <Button type="submit" variant="primary" className="w-full" loading={loading} disabled={code.length !== 6 || !enrollment}>Activate</Button>
            </form>
          )}

          {stage === "totp" && (
            <form onSubmit={submitTotp} className="flex flex-col gap-4">
              {username && <p className="text-sm text-text-muted text-center">Signing in as <b>{username}</b></p>}
              {useRecovery ? (
                <Input label="Recovery code" autoComplete="off" value={code} onChange={(e) => setCode(e.target.value.trim())} required autoFocus error={error} />
              ) : (
                <Input label="Code from Google Authenticator" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} required autoFocus error={error} />
              )}
              <Button type="submit" variant="primary" className="w-full" loading={loading} disabled={useRecovery ? !code : code.length !== 6}>Verify</Button>
              <button type="button" className="text-xs text-text-muted hover:text-primary" onClick={() => { setUseRecovery(!useRecovery); setCode(""); setError(""); }}>
                {useRecovery ? "Use authenticator code" : "Lost your phone? Use a recovery code"}
              </button>
            </form>
          )}

          {stage === "password-change" && (
            <form onSubmit={submitNewPassword} className="flex flex-col gap-4">
              <p className="text-sm text-amber-700 dark:text-amber-400 text-center">Your password must be changed before you continue.</p>
              <Input label="New password (8+ characters)" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required autoFocus />
              <Input label="Repeat new password" type="password" autoComplete="new-password" value={newPassword2} onChange={(e) => setNewPassword2(e.target.value)} required error={error} />
              <Button type="submit" variant="primary" className="w-full" loading={loading} disabled={newPassword.length < 8}>Save password</Button>
            </form>
          )}

          {stage === "recovery-codes" && (
            <div className="flex flex-col gap-4">
              <p className="text-sm text-text-muted">
                Two-factor authentication is active. Keep these one-time codes somewhere safe: each one lets you sign in once if you lose your phone. They are shown only now.
              </p>
              <pre className="grid grid-cols-2 gap-1 text-sm font-mono bg-sidebar rounded-lg p-3 select-all">{(recoveryCodes || []).join("\n")}</pre>
              <Button type="button" variant="secondary" onClick={() => navigator.clipboard?.writeText((recoveryCodes || []).join("\n"))}>Copy codes</Button>
              <Button type="button" variant="primary" onClick={() => { setRecoveryCodes(null); go(afterCodes); }}>I saved them, continue</Button>
            </div>
          )}

          {stage !== "password" && stage !== "recovery-codes" && (
            <button type="button" className="mt-4 w-full text-xs text-text-muted hover:text-primary" onClick={async () => { await post("/api/mu/auth/reset").catch(() => {}); setStage("password"); setEnrollment(null); setError(""); }}>
              Start over
            </button>
          )}
        </Card>
      </div>
    </div>
  );
}
