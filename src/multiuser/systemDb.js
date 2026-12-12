// System database: users, sessions and the activity (audit) log.
// Lives next to the primary data.sqlite as db/system.sqlite. Never stores
// tenant data (providers, keys, usage) — those stay in each tenant's own DB.
import { openRawAdapter } from "@/lib/db/driver.js";
import { SYSTEM_DB_FILE } from "./paths.js";

const SYSTEM_SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  displayName TEXT,
  passwordHash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','user')),
  tenantId TEXT NOT NULL UNIQUE,
  isActive INTEGER NOT NULL DEFAULT 1,
  mustChangePassword INTEGER NOT NULL DEFAULT 0,
  totpSecretEnc TEXT,
  totpEnabled INTEGER NOT NULL DEFAULT 0,
  totpLastStep INTEGER NOT NULL DEFAULT 0,
  recoveryCodes TEXT,
  failedLogins INTEGER NOT NULL DEFAULT 0,
  lockedUntil TEXT,
  lastLoginAt TEXT,
  lastLoginIp TEXT,
  createdAt TEXT NOT NULL,
  updatedAt TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  userId TEXT NOT NULL,
  createdAt TEXT NOT NULL,
  expiresAt TEXT NOT NULL,
  revokedAt TEXT,
  ip TEXT,
  userAgent TEXT,
  lastSeenAt TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(userId);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  userId TEXT,
  username TEXT,
  tenantId TEXT,
  action TEXT NOT NULL,
  method TEXT,
  path TEXT,
  status INTEGER,
  ip TEXT,
  userAgent TEXT,
  durationMs INTEGER,
  details TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_user_ts ON audit(userId, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit(action);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`;

const STATE_KEY = Symbol.for("9router.multiuser.systemDb");
const state = (globalThis[STATE_KEY] ||= { instance: null, initPromise: null, file: null });

async function init(file) {
  const db = await openRawAdapter(file);
  db.exec(SYSTEM_SCHEMA);
  return db;
}

export async function getSystemDb() {
  const file = process.env.MULTIUSER_SYSTEM_DB || SYSTEM_DB_FILE;
  if (state.instance && state.file === file) return state.instance;
  if (!state.initPromise || state.file !== file) {
    state.file = file;
    state.initPromise = init(file).then((db) => { state.instance = db; return db; });
  }
  return state.initPromise;
}

/** Tests only: forget the cached connection. */
export function __resetSystemDbForTests() {
  try { state.instance?.close?.(); } catch {}
  state.instance = null;
  state.initPromise = null;
  state.file = null;
}
