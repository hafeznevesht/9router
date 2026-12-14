"use client";
// Current signed-in user for dashboard UI (cached for the page lifetime).
import { useEffect, useState } from "react";
import { isUserPage } from "../policy.js";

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

/** Returns a filter for sidebar items: regular users only see the pages in USER_PAGES. */
export function useMultiUserNavFilter() {
  const me = useMe();
  return (item) => {
    if (!item?.href) return true;
    if (me?.role === "admin") return true;
    return isUserPage(item.href);
  };
}

/** true once the signed-in user is known to be an admin. */
export function useIsAdmin() {
  return useMe()?.role === "admin";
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
