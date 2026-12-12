// Which tenant owns an API key? Keys live inside each tenant's own DB, so the
// lookup scans the tenants of ACTIVE users and caches positive hits briefly.
// A key found in more than one tenant (only possible through a crafted DB
// import) is rejected outright rather than guessed.
import { listActiveUsersWithTenants } from "./users.js";
import { sha256 } from "./secretBox.js";

const CACHE_TTL_MS = 30 * 1000;
const STATE_KEY = Symbol.for("9router.multiuser.apiKeyCache");
const cache = (globalThis[STATE_KEY] ||= new Map()); // sha256(key) → { userId, tenantId, at }

export function invalidateApiKeyCache() {
  cache.clear();
}

/** @returns {Promise<{userId, username, role, tenantId} | null>} */
export async function lookupApiKeyOwner(key) {
  if (!key || typeof key !== "string" || key.length > 512) return null;
  const h = sha256(key);
  const hit = cache.get(h);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.owner;

  const { getAdapterForTenant } = await import("@/lib/db/driver.js");
  const users = await listActiveUsersWithTenants();
  const owners = [];
  for (const u of users) {
    try {
      const db = await getAdapterForTenant(u.tenantId);
      if (db.get(`SELECT 1 AS ok FROM apiKeys WHERE key = ?`, [key])) {
        owners.push({ userId: u.id, username: u.username, role: u.role, tenantId: u.tenantId });
      }
    } catch (e) {
      console.warn(`[multiuser] api key lookup in tenant of ${u.username} failed: ${e.message}`);
    }
  }
  if (owners.length !== 1) {
    if (owners.length > 1) console.warn("[multiuser] API key present in several tenants — rejected");
    return null;
  }
  cache.set(h, { owner: owners[0], at: Date.now() });
  return owners[0];
}
