"use client";
// Activity history table with filters + "load older".
import { useCallback, useEffect, useState } from "react";
import { Button, Input } from "@/shared/components";
import { api } from "./useMultiUser";

const ACTION_FILTERS = [
  ["", "All"],
  ["auth.", "Sign-in & security"],
  ["admin.", "Admin actions"],
  ["http.", "Changes (API)"],
  ["llm.", "API requests (/v1)"],
  ["page.", "Page views"],
];

function statusClass(s) {
  if (!s) return "text-text-muted";
  if (s >= 500) return "text-red-600";
  if (s >= 400) return "text-amber-600";
  return "text-green-700 dark:text-green-400";
}

function describe(e) {
  let d = null;
  try { d = e.details ? JSON.parse(e.details) : null; } catch { d = e.details; }
  if (!d) return "";
  if (typeof d === "string") return d;
  const parts = [];
  if (d.targetUsername) parts.push(`user: ${d.targetUsername}`);
  if (d.model) parts.push(`model: ${d.model}${d.stream ? " (stream)" : ""}`);
  if (d.key) parts.push(`key ${d.key}`);
  if (d.rejectedKey) parts.push(`rejected key ${d.rejectedKey}`);
  if (d.reason) parts.push(d.reason);
  if (d.method && d.method !== e.method) parts.push(d.method);
  if (d.via && d.via !== "session") parts.push(`via ${d.via}`);
  if (d.next) parts.push(`next: ${d.next}`);
  if (d.to) parts.push(`→ ${JSON.stringify(d.to)}`);
  return parts.join(" · ");
}

export default function ActivityTable({ endpoint, users = null, showUser = false }) {
  const [items, setItems] = useState([]);
  const [action, setAction] = useState("");
  const [q, setQ] = useState("");
  const [userId, setUserId] = useState("");
  const [loading, setLoading] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback(async (before = null) => {
    setLoading(true); setError("");
    try {
      const params = new URLSearchParams({ limit: "100" });
      if (action) params.set("action", action);
      if (q) params.set("q", q);
      if (userId) params.set("userId", userId);
      if (before) params.set("before", before);
      const data = await api("GET", `${endpoint}?${params}`);
      setItems((prev) => (before ? [...prev, ...data.items] : data.items));
      setDone(data.items.length < 100);
    } catch (e) { setError(e.message); } finally { setLoading(false); }
  }, [endpoint, action, q, userId]);

  // Debounced so typing in the search box does not fire a request per key.
  useEffect(() => { const t = setTimeout(() => load(), 250); return () => clearTimeout(t); }, [load]);

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap gap-2 items-end">
        <select className="h-9 rounded-full border border-border bg-transparent px-3 text-sm" value={action} onChange={(e) => setAction(e.target.value)}>
          {ACTION_FILTERS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
        {users && (
          <select className="h-9 rounded-full border border-border bg-transparent px-3 text-sm" value={userId} onChange={(e) => setUserId(e.target.value)}>
            <option value="">All users</option>
            {users.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}
          </select>
        )}
        <div className="w-56"><Input placeholder="Search path, IP, details…" value={q} onChange={(e) => setQ(e.target.value)} /></div>
        <Button size="sm" variant="secondary" icon="refresh" onClick={() => load()} loading={loading}>Refresh</Button>
      </div>
      {error && <p className="text-sm text-red-600">{error}</p>}
      <div className="overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="text-text-muted text-left">
            <tr>
              <th className="py-1 pe-3">Time</th>
              {showUser && <th className="py-1 pe-3">User</th>}
              <th className="py-1 pe-3">Action</th>
              <th className="py-1 pe-3">Request</th>
              <th className="py-1 pe-3">Status</th>
              <th className="py-1 pe-3">IP</th>
              <th className="py-1">Details</th>
            </tr>
          </thead>
          <tbody>
            {items.map((e) => (
              <tr key={e.id} className="border-t border-border/40 align-top">
                <td className="py-1 pe-3 whitespace-nowrap">{new Date(e.ts).toLocaleString()}</td>
                {showUser && <td className="py-1 pe-3">{e.username || "—"}</td>}
                <td className="py-1 pe-3 font-mono">{e.action}</td>
                <td className="py-1 pe-3 font-mono break-all">{e.method ? `${e.method} ` : ""}{e.path || ""}</td>
                <td className={`py-1 pe-3 ${statusClass(e.status)}`}>{e.status ?? ""}{e.durationMs != null ? ` · ${e.durationMs}ms` : ""}</td>
                <td className="py-1 pe-3 font-mono">{e.ip || ""}</td>
                <td className="py-1 text-text-muted break-all" title={e.userAgent || ""}>{describe(e)}</td>
              </tr>
            ))}
            {!items.length && !loading && <tr><td colSpan={7} className="py-6 text-center text-text-muted">No activity yet</td></tr>}
          </tbody>
        </table>
      </div>
      {!done && items.length > 0 && (
        <Button size="sm" variant="ghost" onClick={() => load(items[items.length - 1].id)} loading={loading}>Load older</Button>
      )}
    </div>
  );
}
