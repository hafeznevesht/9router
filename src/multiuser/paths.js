// Where tenant and system databases live. Dependency-light: imported by the DB driver.
import path from "node:path";
import fs from "node:fs";
import { DATA_DIR } from "@/lib/dataDir.js";
import { DATA_FILE, DB_DIR } from "@/lib/db/paths.js";
import { PRIMARY_TENANT, isValidTenantId } from "./context.js";

export const TENANTS_DIR = path.join(DATA_DIR, "tenants");
export const SYSTEM_DB_FILE = path.join(DB_DIR, "system.sqlite");

export function tenantDir(tenantId) {
  if (!isValidTenantId(tenantId) || tenantId === PRIMARY_TENANT) {
    throw new Error(`[multiuser] invalid tenant id: ${tenantId}`);
  }
  return path.join(TENANTS_DIR, tenantId);
}

export function tenantDbFile(tenantId) {
  if (tenantId === PRIMARY_TENANT) return DATA_FILE;
  return path.join(tenantDir(tenantId), "data.sqlite");
}

export function ensureTenantDir(tenantId) {
  if (tenantId === PRIMARY_TENANT) return;
  fs.mkdirSync(tenantDir(tenantId), { recursive: true, mode: 0o700 });
}
