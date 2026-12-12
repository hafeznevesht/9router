// AES-256-GCM encryption for secrets kept in the system DB (TOTP seeds).
// Key: MULTIUSER_SECRET env, else a random key generated once into
// DATA_DIR/multiuser-secret (mode 0600).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DATA_DIR } from "@/lib/dataDir.js";

let cachedKey = null;

function loadKey() {
  if (cachedKey) return cachedKey;
  let material = process.env.MULTIUSER_SECRET;
  if (!material) {
    const file = path.join(DATA_DIR, "multiuser-secret");
    try {
      material = fs.readFileSync(file, "utf8").trim();
    } catch {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      material = crypto.randomBytes(32).toString("hex");
      fs.writeFileSync(file, material, { mode: 0o600 });
    }
  }
  cachedKey = crypto.createHash("sha256").update(`9router-mu:${material}`).digest();
  return cachedKey;
}

export function seal(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", loadKey(), iv);
  const enc = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  return ["v1", iv.toString("base64"), cipher.getAuthTag().toString("base64"), enc.toString("base64")].join(".");
}

export function open(sealed) {
  if (!sealed) return null;
  const [v, iv, tag, data] = String(sealed).split(".");
  if (v !== "v1") throw new Error("unknown secret format");
  const decipher = crypto.createDecipheriv("aes-256-gcm", loadKey(), Buffer.from(iv, "base64"));
  decipher.setAuthTag(Buffer.from(tag, "base64"));
  return Buffer.concat([decipher.update(Buffer.from(data, "base64")), decipher.final()]).toString("utf8");
}

export function sha256(s) {
  return crypto.createHash("sha256").update(String(s)).digest("hex");
}

/** Purpose-bound 32-byte key derived from the multi-user secret. */
export function deriveKey(purpose) {
  return crypto.createHmac("sha256", loadKey()).update(`purpose:${purpose}`).digest();
}
