"use client";
// Admin: manage users and roles.
import { useEffect, useState } from "react";
import { Card, Button, Input } from "@/shared/components";
import { api, useMe } from "@/multiuser/ui/useMultiUser";

export default function UsersPage() {
  const me = useMe();
  const [users, setUsers] = useState([]);
  const [form, setForm] = useState({ username: "", role: "user", password: "" });
  const [notice, setNotice] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");

  const load = () => api("GET", "/api/mu/admin/users").then((d) => setUsers(d.users)).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  const act = async (key, fn) => {
    setBusy(key); setError(""); setNotice(null);
    try { await fn(); await load(); } catch (e) { setError(e.message); } finally { setBusy(""); }
  };

  const create = (e) => {
    e.preventDefault();
    act("create", async () => {
      const d = await api("POST", "/api/mu/admin/users", { username: form.username.trim(), role: form.role, password: form.password || undefined });
      setNotice({ title: `User "${d.user.username}" created`, password: d.temporaryPassword || null });
      setForm({ username: "", role: "user", password: "" });
    });
  };

  const action = (u, a, confirmText) => {
    if (confirmText && !window.confirm(confirmText)) return;
    act(`${u.id}:${a}`, async () => {
      const d = await api("POST", `/api/mu/admin/users/${u.id}/action`, { action: a });
      if (d.temporaryPassword) setNotice({ title: `Temporary password for ${u.username}`, password: d.temporaryPassword });
      else setNotice({ title: `Done: ${a} for ${u.username}` });
    });
  };

  return (
    <div className="flex flex-col gap-4">
      <Card title="Add user" subtitle="New users must change their password and set up Google Authenticator at first sign-in.">
        <form onSubmit={create} className="flex flex-wrap gap-3 items-end">
          <div className="w-48"><Input label="Username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required /></div>
          <label className="flex flex-col gap-1 text-sm">
            <span className="text-text-main font-medium">Role</span>
            <select className="h-9 rounded-full border border-border bg-transparent px-3 text-sm" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              <option value="user">user</option>
              <option value="admin">admin</option>
            </select>
          </label>
          <div className="w-56"><Input label="Initial password (optional)" type="password" placeholder="leave empty to generate" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></div>
          <Button type="submit" icon="person_add" loading={busy === "create"}>Create</Button>
        </form>
      </Card>

      {notice && (
        <Card>
          <p className="text-sm font-medium">{notice.title}</p>
          {notice.password && (
            <p className="text-sm mt-1">Temporary password (shown once): <code className="select-all bg-sidebar px-2 py-0.5 rounded">{notice.password}</code></p>
          )}
        </Card>
      )}
      {error && <p className="text-sm text-red-600">{error}</p>}

      <Card title="Users">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-text-muted text-left text-xs">
              <tr><th className="py-1 pe-3">User</th><th className="pe-3">Role</th><th className="pe-3">Status</th><th className="pe-3">2FA</th><th className="pe-3">Last sign-in</th><th>Actions</th></tr>
            </thead>
            <tbody>
              {users.map((u) => {
                const self = me?.id === u.id;
                const locked = u.lockedUntil && new Date(u.lockedUntil) > new Date();
                return (
                  <tr key={u.id} className="border-t border-border/40 align-top">
                    <td className="py-2 pe-3">
                      <b>{u.username}</b>{u.isPrimary && <span className="ms-2 text-[10px] text-text-muted">(host owner)</span>}{self && <span className="ms-2 text-[10px] text-text-muted">(you)</span>}
                    </td>
                    <td className="pe-3">
                      <select disabled={u.isPrimary || self} className="h-7 rounded-full border border-border bg-transparent px-2 text-xs" value={u.role}
                        onChange={(e) => act(`${u.id}:role`, () => api("PATCH", `/api/mu/admin/users/${u.id}`, { role: e.target.value }))}>
                        <option value="user">user</option><option value="admin">admin</option>
                      </select>
                    </td>
                    <td className="pe-3">{u.isActive ? (locked ? <span className="text-amber-600">locked</span> : "active") : <span className="text-red-600">disabled</span>}</td>
                    <td className="pe-3">{u.totpEnabled ? "on" : <span className="text-amber-600">not set up</span>}</td>
                    <td className="pe-3 text-xs">{u.lastLoginAt ? new Date(u.lastLoginAt).toLocaleString() : "never"}{u.lastLoginIp ? ` · ${u.lastLoginIp}` : ""}</td>
                    <td className="py-1">
                      <div className="flex flex-wrap gap-1">
                        {!u.isPrimary && !self && (
                          <Button size="xs" variant="secondary" loading={busy === `${u.id}:active`}
                            onClick={() => act(`${u.id}:active`, () => api("PATCH", `/api/mu/admin/users/${u.id}`, { isActive: !u.isActive }))}>
                            {u.isActive ? "Disable" : "Enable"}
                          </Button>
                        )}
                        <Button size="xs" variant="secondary" loading={busy === `${u.id}:reset-password`} onClick={() => action(u, "reset-password", `Set a new temporary password for ${u.username}? They will be signed out.`)}>Reset password</Button>
                        <Button size="xs" variant="secondary" loading={busy === `${u.id}:reset-2fa`} onClick={() => action(u, "reset-2fa", `Reset two-factor for ${u.username}? They must set up Google Authenticator again at next sign-in.`)}>Reset 2FA</Button>
                        {locked && <Button size="xs" variant="secondary" onClick={() => action(u, "unlock")}>Unlock</Button>}
                        <Button size="xs" variant="ghost" onClick={() => action(u, "revoke-sessions")}>Sign out</Button>
                        {!u.isPrimary && !self && (
                          <Button size="xs" variant="danger" loading={busy === `${u.id}:delete`}
                            onClick={() => { if (window.confirm(`Delete ${u.username}? Their providers, keys and usage are archived on disk, not erased.`)) act(`${u.id}:delete`, () => api("DELETE", `/api/mu/admin/users/${u.id}`)); }}>
                            Delete
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
