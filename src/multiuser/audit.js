// Activity history. Written to the system DB, never to a tenant DB, so a user
// cannot erase their own trail by importing/wiping their database.
import { getSystemDb } from "./systemDb.js";
import { getStore } from "./context.js";
import { shouldAudit, isLlmPath } from "./policy.js";

const MAX_DETAILS = 4000;
const RETENTION_DAYS = Number(process.env.MULTIUSER_AUDIT_RETENTION_DAYS || 365);

function clientIp(headers) {
  const v = headers?.["x-9r-real-ip"] ?? headers?.get?.("x-9r-real-ip");
  return v || null;
}

function userAgent(headers) {
  const v = headers?.["user-agent"] ?? headers?.get?.("user-agent");
  return v ? String(v).slice(0, 300) : null;
}

/**
 * Record one event. Fields default from the current request scope.
 * action: e.g. "auth.login", "auth.login_failed", "user.create", "http.request", "llm.request".
 */
export async function logAudit(event) {
  try {
    const store = getStore();
    const auth = store?.auth || {};
    const db = await getSystemDb();
    let details = event.details ?? null;
    if (details && typeof details !== "string") details = JSON.stringify(details);
    if (details && details.length > MAX_DETAILS) details = details.slice(0, MAX_DETAILS) + "…";
    db.run(
      `INSERT INTO audit(ts, userId, username, tenantId, action, method, path, status, ip, userAgent, durationMs, details)
       VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        new Date().toISOString(),
        event.userId ?? auth.userId ?? null,
        event.username ?? auth.username ?? null,
        event.tenantId ?? auth.tenantId ?? null,
        event.action,
        event.method ?? store?.method ?? null,
        event.path ?? (store?.url ? String(store.url).split("?")[0] : null),
        event.status ?? null,
        event.ip ?? clientIp(store?.headers),
        event.userAgent ?? userAgent(store?.headers),
        event.durationMs ?? null,
        details,
      ]
    );
  } catch (e) {
    console.warn("[multiuser] audit write failed:", e?.message || e);
  }
}

/** Called by custom-server.js when a response finishes. */
export async function onRequestFinished(store, statusCode, durationMs) {
  if (!store || store.kind !== "request") return;
  const method = store.method || "GET";
  const pathname = String(store.url || "/").split("?")[0];
  if (!shouldAudit(method, pathname)) return;
  const auth = store.auth || { type: "anonymous" };
  const details = { via: auth.type };
  if (auth.keyHint) details.key = auth.keyHint;
  if (auth.rejectedKey) details.rejectedKey = auth.rejectedKey;
  if (store.auditDetails) Object.assign(details, store.auditDetails);
  await logAudit({
    action: isLlmPath(pathname) ? "llm.request" : (method === "GET" ? "page.view" : "http.request"),
    method,
    path: pathname,
    status: statusCode,
    durationMs,
    details,
  });
}

/** Attach extra facts (e.g. model, provider) to the current request's audit row. */
export function addAuditDetails(details) {
  const store = getStore();
  if (store?.kind === "request") store.auditDetails = { ...(store.auditDetails || {}), ...details };
}

export async function queryAudit({ userId = null, action = null, q = null, before = null, limit = 100 } = {}) {
  const db = await getSystemDb();
  const where = [];
  const params = [];
  if (userId) { where.push("userId = ?"); params.push(userId); }
  if (action) { where.push("action LIKE ?"); params.push(`${action}%`); }
  if (q) { where.push("(path LIKE ? OR details LIKE ? OR username LIKE ? OR ip LIKE ?)"); params.push(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`); }
  if (before) { where.push("id < ?"); params.push(Number(before)); }
  const lim = Math.min(Math.max(Number(limit) || 100, 1), 500);
  return db.all(
    `SELECT id, ts, userId, username, action, method, path, status, ip, userAgent, durationMs, details FROM audit
     ${where.length ? `WHERE ${where.join(" AND ")}` : ""} ORDER BY id DESC LIMIT ${lim}`,
    params
  );
}

let lastPrune = 0;
export async function pruneAudit() {
  if (Date.now() - lastPrune < 6 * 3600 * 1000) return;
  lastPrune = Date.now();
  const db = await getSystemDb();
  db.run(`DELETE FROM audit WHERE ts < ?`, [new Date(Date.now() - RETENTION_DAYS * 86400000).toISOString()]);
}
