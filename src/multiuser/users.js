// Users, roles, passwords, TOTP enrolment and recovery codes.
import crypto from "node:crypto";
import bcrypt from "bcryptjs";
import { getSystemDb } from "./systemDb.js";
import { seal, open, sha256 } from "./secretBox.js";
import { generateTotpSecret, verifyTotp, otpauthUrl } from "./totp.js";
import { PRIMARY_TENANT, runAsTenant, clearTenantState } from "./context.js";

export const ROLES = ["admin", "user"];
const USERNAME_RE = /^[a-zA-Z0-9._-]{3,32}$/;
export const MIN_PASSWORD_LENGTH = 8;
const MAX_FAILED_LOGINS = 5;
const LOCK_MINUTES = 15;
const RECOVERY_CODE_COUNT = 10;

const now = () => new Date().toISOString();

export function publicUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    username: row.username,
    displayName: row.displayName || null,
    role: row.role,
    isActive: row.isActive === 1,
    totpEnabled: row.totpEnabled === 1,
    mustChangePassword: row.mustChangePassword === 1,
    isPrimary: row.tenantId === PRIMARY_TENANT,
    lockedUntil: row.lockedUntil || null,
    lastLoginAt: row.lastLoginAt || null,
    lastLoginIp: row.lastLoginIp || null,
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
    recoveryCodesLeft: row.recoveryCodes ? JSON.parse(row.recoveryCodes).length : 0,
  };
}

export function validatePassword(pw) {
  if (typeof pw !== "string" || pw.length < MIN_PASSWORD_LENGTH) {
    return `Password must be at least ${MIN_PASSWORD_LENGTH} characters`;
  }
  if (pw.length > 256) return "Password is too long";
  return null;
}

// ─── Bootstrap ──────────────────────────────────────────────────────────
let bootstrapPromise = null;

/**
 * First start of the fork: turn the upstream single admin into user "admin"
 * who owns the PRIMARY tenant (all existing data). Their current dashboard
 * password keeps working; with no password set yet the upstream default
 * (INITIAL_PASSWORD or 123456) is accepted once and must be changed.
 */
export function ensureBootstrap() {
  if (!bootstrapPromise) {
    bootstrapPromise = doBootstrap().catch((e) => { bootstrapPromise = null; throw e; });
  }
  return bootstrapPromise;
}

async function doBootstrap() {
  const db = await getSystemDb();
  const count = db.get(`SELECT COUNT(*) AS c FROM users`)?.c || 0;
  if (count > 0) return;
  let passwordHash = null;
  try {
    const { getSettings } = await import("@/lib/db/repos/settingsRepo.js");
    const settings = await runAsTenant(PRIMARY_TENANT, () => getSettings());
    passwordHash = settings?.password || null;
  } catch { /* fresh install */ }
  const mustChange = !passwordHash;
  if (!passwordHash) passwordHash = await bcrypt.hash(process.env.INITIAL_PASSWORD || "123456", 10);
  const username = process.env.MULTIUSER_ADMIN_USERNAME || "admin";
  const ts = now();
  db.run(
    `INSERT OR IGNORE INTO users(id, username, passwordHash, role, tenantId, isActive, mustChangePassword, createdAt, updatedAt)
     VALUES(?, ?, ?, 'admin', ?, 1, ?, ?, ?)`,
    [crypto.randomUUID(), username, passwordHash, PRIMARY_TENANT, mustChange ? 1 : 0, ts, ts]
  );
  console.log(`[multiuser] bootstrap admin "${username}" created (owns the existing data)`);
}

// ─── Queries ────────────────────────────────────────────────────────────
export async function getUserById(id) {
  await ensureBootstrap();
  const db = await getSystemDb();
  return db.get(`SELECT * FROM users WHERE id = ?`, [id]) || null;
}

export async function getUserByUsername(username) {
  await ensureBootstrap();
  const db = await getSystemDb();
  return db.get(`SELECT * FROM users WHERE username = ?`, [String(username || "")]) || null;
}

export async function listUsers() {
  await ensureBootstrap();
  const db = await getSystemDb();
  return db.all(`SELECT * FROM users ORDER BY createdAt ASC`).map(publicUser);
}

/** Tenants of ACTIVE users, primary first. Used by background jobs and API-key lookup. */
export async function listTenantIds({ includeInactive = false } = {}) {
  await ensureBootstrap();
  const db = await getSystemDb();
  const rows = db.all(`SELECT tenantId FROM users ${includeInactive ? "" : "WHERE isActive = 1"} ORDER BY createdAt ASC`);
  return [PRIMARY_TENANT, ...rows.map((r) => r.tenantId).filter((id) => id !== PRIMARY_TENANT)];
}

export async function listActiveUsersWithTenants() {
  await ensureBootstrap();
  const db = await getSystemDb();
  return db.all(`SELECT id, username, role, tenantId FROM users WHERE isActive = 1 ORDER BY createdAt ASC`);
}

// ─── Mutations (admin) ──────────────────────────────────────────────────
export async function createUser({ username, password, role = "user", displayName = null }) {
  await ensureBootstrap();
  if (!USERNAME_RE.test(String(username || ""))) {
    throw new UserError("Username must be 3-32 characters: letters, digits, dot, dash, underscore");
  }
  if (!ROLES.includes(role)) throw new UserError("Invalid role");
  const pwErr = validatePassword(password);
  if (pwErr) throw new UserError(pwErr);
  const db = await getSystemDb();
  if (db.get(`SELECT id FROM users WHERE username = ?`, [username])) throw new UserError("Username already exists", 409);
  const id = crypto.randomUUID();
  const ts = now();
  db.run(
    `INSERT INTO users(id, username, displayName, passwordHash, role, tenantId, isActive, mustChangePassword, createdAt, updatedAt)
     VALUES(?, ?, ?, ?, ?, ?, 1, 1, ?, ?)`,
    [id, username, displayName, await bcrypt.hash(password, 10), role, id, ts, ts]
  );
  return publicUser(db.get(`SELECT * FROM users WHERE id = ?`, [id]));
}

export async function updateUser(id, { role, isActive, displayName } = {}, { actorId } = {}) {
  const db = await getSystemDb();
  const user = db.get(`SELECT * FROM users WHERE id = ?`, [id]);
  if (!user) throw new UserError("User not found", 404);
  const next = { ...user };
  if (role !== undefined) {
    if (!ROLES.includes(role)) throw new UserError("Invalid role");
    next.role = role;
  }
  if (isActive !== undefined) next.isActive = isActive ? 1 : 0;
  if (displayName !== undefined) next.displayName = displayName ? String(displayName).slice(0, 64) : null;
  // The host owner (primary tenant) can never be demoted or disabled, and an
  // admin cannot lock themselves out.
  if (user.tenantId === PRIMARY_TENANT && (next.role !== "admin" || next.isActive !== 1)) {
    throw new UserError("The primary admin cannot be demoted or disabled");
  }
  if (actorId === id && (next.role !== "admin" || next.isActive !== 1)) {
    throw new UserError("You cannot demote or disable your own account");
  }
  db.run(`UPDATE users SET role = ?, isActive = ?, displayName = ?, updatedAt = ? WHERE id = ?`,
    [next.role, next.isActive, next.displayName, now(), id]);
  if (next.isActive !== 1 || next.role !== user.role) await revokeUserSessions(id);
  if (next.isActive !== 1) (await import("./apiKeyIndex.js")).invalidateApiKeyCache();
  return publicUser(db.get(`SELECT * FROM users WHERE id = ?`, [id]));
}

export async function deleteUser(id, { actorId } = {}) {
  const db = await getSystemDb();
  const user = db.get(`SELECT * FROM users WHERE id = ?`, [id]);
  if (!user) throw new UserError("User not found", 404);
  if (user.tenantId === PRIMARY_TENANT) throw new UserError("The primary admin cannot be deleted");
  if (actorId === id) throw new UserError("You cannot delete your own account");
  db.run(`DELETE FROM users WHERE id = ?`, [id]);
  db.run(`DELETE FROM sessions WHERE userId = ?`, [id]);
  (await import("./apiKeyIndex.js")).invalidateApiKeyCache();
  try {
    const { closeTenantAdapter } = await import("@/lib/db/driver.js");
    closeTenantAdapter(user.tenantId);
  } catch {}
  clearTenantState(user.tenantId);
  // The tenant DB file is kept (renamed) so an accidental delete is recoverable.
  try {
    const fs = await import("node:fs");
    const { tenantDir } = await import("./paths.js");
    const dir = tenantDir(user.tenantId);
    if (fs.existsSync(dir)) fs.renameSync(dir, `${dir}.deleted-${Date.now()}`);
  } catch (e) {
    console.warn(`[multiuser] could not archive tenant dir of ${user.username}: ${e.message}`);
  }
  return true;
}

export async function setPassword(id, newPassword, { clearMustChange = true } = {}) {
  const pwErr = validatePassword(newPassword);
  if (pwErr) throw new UserError(pwErr);
  const db = await getSystemDb();
  db.run(`UPDATE users SET passwordHash = ?, mustChangePassword = ?, failedLogins = 0, lockedUntil = NULL, updatedAt = ? WHERE id = ?`,
    [await bcrypt.hash(newPassword, 10), clearMustChange ? 0 : 1, now(), id]);
  await revokeUserSessions(id);
}

/** Admin reset: new temporary password, must be changed at next login. */
export async function adminResetPassword(id, tempPassword) {
  await setPassword(id, tempPassword, { clearMustChange: false });
}

/** Admin reset of 2FA: the user must enrol a new authenticator at next login. */
export async function resetTotp(id) {
  const db = await getSystemDb();
  db.run(`UPDATE users SET totpSecretEnc = NULL, totpEnabled = 0, totpLastStep = 0, recoveryCodes = NULL, updatedAt = ? WHERE id = ?`, [now(), id]);
  await revokeUserSessions(id);
}

export async function unlockUser(id) {
  const db = await getSystemDb();
  db.run(`UPDATE users SET failedLogins = 0, lockedUntil = NULL, updatedAt = ? WHERE id = ?`, [now(), id]);
}

// ─── Login steps ────────────────────────────────────────────────────────
/**
 * Check username + password. Returns { ok, user, error, status }.
 * A fixed bcrypt comparison runs for unknown users too, so timing does not
 * reveal which usernames exist.
 */
let dummyHash = null;

export async function checkPassword(username, password) {
  const user = await getUserByUsername(username);
  dummyHash ||= bcrypt.hashSync("not-a-real-password", 10);
  const hash = user?.passwordHash || dummyHash;
  const valid = await bcrypt.compare(String(password || ""), hash);
  if (!user) return { ok: false, error: "Invalid username or password", status: 401 };
  if (user.isActive !== 1) return { ok: false, user, error: "Account disabled", status: 403, reason: "disabled" };
  if (user.lockedUntil && new Date(user.lockedUntil) > new Date()) {
    return { ok: false, user, error: "Account temporarily locked after too many failed attempts", status: 429, reason: "locked" };
  }
  const db = await getSystemDb();
  if (!valid) {
    const fails = (user.failedLogins || 0) + 1;
    const lockedUntil = fails >= MAX_FAILED_LOGINS ? new Date(Date.now() + LOCK_MINUTES * 60000).toISOString() : null;
    db.run(`UPDATE users SET failedLogins = ?, lockedUntil = ? WHERE id = ?`, [lockedUntil ? 0 : fails, lockedUntil, user.id]);
    return { ok: false, user, error: "Invalid username or password", status: 401, reason: lockedUntil ? "locked-now" : "bad-password" };
  }
  return { ok: true, user };
}

export async function recordLoginSuccess(id, ip) {
  const db = await getSystemDb();
  db.run(`UPDATE users SET failedLogins = 0, lockedUntil = NULL, lastLoginAt = ?, lastLoginIp = ? WHERE id = ?`, [now(), ip || null, id]);
}

/** Second-factor failure counts towards the same lockout as passwords. */
export async function recordSecondFactorFailure(id) {
  const db = await getSystemDb();
  const user = db.get(`SELECT failedLogins FROM users WHERE id = ?`, [id]);
  const fails = (user?.failedLogins || 0) + 1;
  const lockedUntil = fails >= MAX_FAILED_LOGINS ? new Date(Date.now() + LOCK_MINUTES * 60000).toISOString() : null;
  db.run(`UPDATE users SET failedLogins = ?, lockedUntil = ? WHERE id = ?`, [lockedUntil ? 0 : fails, lockedUntil, id]);
  return !!lockedUntil;
}

/** Start (or restart) enrolment: new secret stored sealed, not active until confirmed. */
export async function beginTotpEnrollment(id) {
  const db = await getSystemDb();
  const user = db.get(`SELECT * FROM users WHERE id = ?`, [id]);
  if (!user) throw new UserError("User not found", 404);
  if (user.totpEnabled === 1) throw new UserError("Two-factor authentication is already active", 409);
  const secret = generateTotpSecret();
  db.run(`UPDATE users SET totpSecretEnc = ?, updatedAt = ? WHERE id = ?`, [seal(secret), now(), id]);
  return { secret, otpauthUrl: otpauthUrl({ secret, account: user.username, issuer: process.env.MULTIUSER_TOTP_ISSUER || "9Router" }) };
}

function newRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < RECOVERY_CODE_COUNT; i++) {
    const raw = crypto.randomBytes(5).toString("hex"); // 10 hex chars
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
  }
  return codes;
}

/** Confirm enrolment with a first code. Returns the one-time recovery codes. */
export async function confirmTotpEnrollment(id, code) {
  const db = await getSystemDb();
  const user = db.get(`SELECT * FROM users WHERE id = ?`, [id]);
  if (!user?.totpSecretEnc) throw new UserError("Start the authenticator setup first", 400);
  if (user.totpEnabled === 1) throw new UserError("Two-factor authentication is already active", 409);
  const step = verifyTotp(open(user.totpSecretEnc), code, { lastStep: user.totpLastStep || 0 });
  if (step === null) return { ok: false };
  const codes = newRecoveryCodes();
  db.run(`UPDATE users SET totpEnabled = 1, totpLastStep = ?, recoveryCodes = ?, updatedAt = ? WHERE id = ?`,
    [step, JSON.stringify(codes.map(sha256)), now(), id]);
  return { ok: true, recoveryCodes: codes };
}

/** Verify a TOTP code (replay-protected) or a one-time recovery code. */
export async function verifySecondFactor(id, { code, recoveryCode } = {}) {
  const db = await getSystemDb();
  const user = db.get(`SELECT * FROM users WHERE id = ?`, [id]);
  if (!user || user.totpEnabled !== 1 || !user.totpSecretEnc) return { ok: false };
  if (recoveryCode) {
    const hashes = JSON.parse(user.recoveryCodes || "[]");
    const h = sha256(String(recoveryCode).trim().toLowerCase());
    const idx = hashes.indexOf(h);
    if (idx === -1) return { ok: false };
    hashes.splice(idx, 1);
    db.run(`UPDATE users SET recoveryCodes = ? WHERE id = ?`, [JSON.stringify(hashes), id]);
    return { ok: true, method: "recovery", recoveryCodesLeft: hashes.length };
  }
  const step = verifyTotp(open(user.totpSecretEnc), code, { lastStep: user.totpLastStep || 0 });
  if (step === null) return { ok: false };
  db.run(`UPDATE users SET totpLastStep = ? WHERE id = ?`, [step, id]);
  return { ok: true, method: "totp" };
}

export async function regenerateRecoveryCodes(id) {
  const db = await getSystemDb();
  const codes = newRecoveryCodes();
  db.run(`UPDATE users SET recoveryCodes = ?, updatedAt = ? WHERE id = ?`, [JSON.stringify(codes.map(sha256)), now(), id]);
  return codes;
}

// ─── Sessions ───────────────────────────────────────────────────────────
export const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

export async function createSession(userId, { ip, userAgent } = {}) {
  const db = await getSystemDb();
  const id = crypto.randomBytes(24).toString("hex");
  const ts = now();
  db.run(`INSERT INTO sessions(id, userId, createdAt, expiresAt, ip, userAgent, lastSeenAt) VALUES(?, ?, ?, ?, ?, ?, ?)`,
    [id, userId, ts, new Date(Date.now() + SESSION_TTL_MS).toISOString(), ip || null, (userAgent || "").slice(0, 300) || null, ts]);
  return id;
}

export async function getActiveSession(sessionId) {
  if (!sessionId) return null;
  const db = await getSystemDb();
  const s = db.get(`SELECT * FROM sessions WHERE id = ?`, [sessionId]);
  if (!s || s.revokedAt || new Date(s.expiresAt) <= new Date()) return null;
  return s;
}

export async function touchSession(sessionId) {
  const db = await getSystemDb();
  db.run(`UPDATE sessions SET lastSeenAt = ? WHERE id = ?`, [now(), sessionId]);
}

export async function revokeSession(sessionId) {
  const db = await getSystemDb();
  db.run(`UPDATE sessions SET revokedAt = ? WHERE id = ? AND revokedAt IS NULL`, [now(), sessionId]);
}

export async function revokeUserSessions(userId, { exceptSessionId = null } = {}) {
  const db = await getSystemDb();
  db.run(`UPDATE sessions SET revokedAt = ? WHERE userId = ? AND revokedAt IS NULL AND id != ?`, [now(), userId, exceptSessionId || ""]);
}

export async function listUserSessions(userId) {
  const db = await getSystemDb();
  return db.all(`SELECT id, createdAt, expiresAt, revokedAt, ip, userAgent, lastSeenAt FROM sessions WHERE userId = ? ORDER BY createdAt DESC LIMIT 50`, [userId])
    .map((s) => ({ ...s, id: s.id.slice(0, 8), active: !s.revokedAt && new Date(s.expiresAt) > new Date() }));
}

export class UserError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}
