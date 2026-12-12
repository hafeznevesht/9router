"use client";
// Current signed-in user for dashboard UI (cached for the page lifetime).
import { useEffect, useState } from "react";

let cache = null;
let inflight = null;

export function fetchMe(force = false) {
  if (cache && !force) return Promise.resolve(cache);
  if (!inflight || force) {
    inflight = fetch("/api/mu/me", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => { cache = d?.user || null; inflight = null; return cache; })
      .catch(() => { inflight = null; return null; });
  }
  return inflight;
}

export function useMe() {
  const [me, setMe] = useState(cache);
  useEffect(() => { let on = true; fetchMe().then((u) => on && setMe(u)); return () => { on = false; }; }, []);
  return me;
}

// Sidebar entries that only admins can open (mirrors ADMIN_ONLY_PREFIXES in policy.js).
const ADMIN_PAGES = ["/dashboard/cli-tools", "/dashboard/console-log", "/dashboard/mitm", "/dashboard/pxpipe", "/dashboard/translator"];

/** Returns a filter for sidebar items: hides admin-only pages from regular users. */
export function useMultiUserNavFilter() {
  const me = useMe();
  return (item) => {
    if (!item?.href) return true;
    if (me?.role === "admin") return true;
    return !ADMIN_PAGES.some((p) => item.href === p || item.href.startsWith(`${p}/`));
  };
}

export async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}
