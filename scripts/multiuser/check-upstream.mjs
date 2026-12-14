#!/usr/bin/env node
// After merging upstream 9router: verify the multi-user hooks survived and
// list everything upstream added that needs a multi-user decision.
//
//   node scripts/multiuser/check-upstream.mjs            # check (exit 1 on problems)
//   node scripts/multiuser/check-upstream.mjs --update   # accept current state as reviewed
//
// It checks:
//   1. every hook point still carries its [multiuser] marker
//   2. new API routes / dashboard pages (decide: user, admin-only, public)
//   3. new module-level caches/state in server code (may need tenantScoped)
//   4. new code that touches the host (child processes, local servers, homedir, process.env writes)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const INVENTORY = path.join(ROOT, "scripts/multiuser/reviewed-inventory.json");
const update = process.argv.includes("--update");

// File → minimum number of "[multiuser]" markers expected after a merge.
const HOOKS = {
  "custom-server.js": 2,
  "src/dashboardGuard.js": 3,
  "src/lib/db/driver.js": 2,
  "src/lib/db/migrate.js": 1,
  "src/lib/auth/dashboardSession.js": 1,
  "src/lib/db/repos/usageRepo.js": 1,
  "src/lib/db/repos/requestDetailsRepo.js": 1,
  "src/lib/db/repos/pricingRepo.js": 1,
  "src/lib/network/connectionProxy.js": 1,
  "src/lib/network/outboundProxy.js": 2,
  "src/lib/oauth/utils/server.js": 3,
  "src/app/api/settings/route.js": 1,
  "src/app/api/oauth/[provider]/[action]/route.js": 1,
  "src/shared/components/Sidebar.js": 6,
  "src/shared/services/initializeApp.js": 1,
  "src/shared/services/quotaAutoPing.js": 2,
  "src/sse/handlers/chat.js": 2,
  "src/sse/services/auth.js": 1,
  "src/sse/services/model.js": 1,
  "src/sse/services/backgroundTokenRefresh.js": 1,
  "src/sse/services/antigravityQuota.js": 2,
  "src/sse/services/claudeQuotaRecovery.js": 1,
  "src/sse/services/codexQuotaRecovery.js": 1,
  "open-sse/services/combo.js": 1,
  "tests/vitest.config.js": 1,
};

const SERVER_DIRS = ["src/lib", "src/sse", "src/shared/services", "src/app/api", "src/mitm", "open-sse"];
const SKIP = /node_modules|\/__tests__\/|\.test\.js$|\/components\/|\/registry\/|\/translator\/|\/config\//;

function walk(dir, out = []) {
  const abs = path.join(ROOT, dir);
  if (!fs.existsSync(abs)) return out;
  for (const e of fs.readdirSync(abs, { withFileTypes: true })) {
    const rel = path.join(dir, e.name);
    if (e.isDirectory()) walk(rel, out);
    else if (/\.(m?js)$/.test(e.name)) out.push(rel.split(path.sep).join("/"));
  }
  return out;
}

const problems = [];
const review = { routes: [], pages: [], state: [], host: [] };

// 1. hooks
for (const [file, min] of Object.entries(HOOKS)) {
  const abs = path.join(ROOT, file);
  if (!fs.existsSync(abs)) { problems.push(`hook file missing: ${file} (renamed upstream? move the hook)`); continue; }
  const n = (fs.readFileSync(abs, "utf8").match(/\[multiuser\]/g) || []).length;
  if (n < min) problems.push(`hook lost in ${file}: expected ≥${min} [multiuser] markers, found ${n}`);
}

// 2. routes and pages
const routes = walk("src/app/api").filter((f) => f.endsWith("/route.js") && !f.startsWith("src/app/api/mu/"))
  .map((f) => f.replace(/^src\/app\/api/, "/api").replace(/\/route\.js$/, ""));
const pages = walk("src/app/(dashboard)/dashboard").filter((f) => f.endsWith("/page.js") && !f.includes("/dashboard/mu/"))
  .map((f) => f.replace(/^src\/app\/\(dashboard\)/, "").replace(/\/page\.js$/, ""));

// 3/4. state + host access
const STATE_RE = /^(?:export\s+)?(?:let|const)\s+(\w+)\s*=\s*(?:new\s+(?:Map|Set|WeakMap)\s*\(|\{\s*\}|\[\s*\]|null\b)/;
const HOST_RE = /child_process|\bspawn\(|\bexecFile\(|createServer\(|os\.homedir\(\)|homedir\(\)|process\.env\.[A-Z_]+\s*=(?!=)/;
const stateFound = [];
const hostFound = [];
for (const dir of SERVER_DIRS) {
  for (const f of walk(dir)) {
    if (SKIP.test(f) || f.startsWith("src/multiuser/")) continue;
    const lines = fs.readFileSync(path.join(ROOT, f), "utf8").split("\n");
    lines.forEach((line, i) => {
      const m = STATE_RE.exec(line);
      if (m && !/tenantScoped|\[multiuser\]/.test(line) && !/^[A-Z0-9_]+$/.test(m[1])) stateFound.push(`${f}: ${m[1]}`);
      if (HOST_RE.test(line)) hostFound.push(`${f}: ${line.trim().slice(0, 90)}`);
    });
  }
}

const inv = fs.existsSync(INVENTORY) ? JSON.parse(fs.readFileSync(INVENTORY, "utf8")) : { routes: [], pages: [], state: [], host: [] };
const fresh = (list, known) => list.filter((x) => !known.includes(x));
review.routes = fresh(routes, inv.routes);
review.pages = fresh(pages, inv.pages);
review.state = fresh([...new Set(stateFound)], inv.state);
review.host = fresh([...new Set(hostFound)], inv.host);

if (update) {
  fs.writeFileSync(INVENTORY, JSON.stringify({ routes: routes.sort(), pages: pages.sort(), state: [...new Set(stateFound)].sort(), host: [...new Set(hostFound)].sort() }, null, 2) + "\n");
  console.log(`inventory updated: ${path.relative(ROOT, INVENTORY)}`);
}

const section = (title, items, hint) => {
  if (!items.length) return;
  console.log(`\n${title} (${items.length}) — ${hint}`);
  for (const x of items) console.log(`  • ${x}`);
};

let policy = null;
try { policy = await import(path.join(ROOT, "src/multiuser/policy.js")); } catch { /* optional */ }
const label = (p) => {
  if (!policy) return p;
  const kind = policy.isAdminOnlyPath(p) ? "admin-only" : policy.isPublicApiPath(p) ? "PUBLIC" : policy.isLlmPath(p) ? "api-key" : "any signed-in user";
  return `${p}  → currently: ${kind}`;
};

console.log("Multi-user upstream check");
if (problems.length) { console.log("\n✗ Problems"); problems.forEach((p) => console.log(`  • ${p}`)); }
else console.log("\n✓ all hook points present");
if (!update) {
  section("New API routes", review.routes.map(label), "touches the host? add to ADMIN_ONLY_PREFIXES in src/multiuser/policy.js");
  section("New dashboard pages", review.pages.map(label), "admin-only by default; add to USER_PAGES in policy.js if regular users need it");
  section("New module-level state", review.state, "holds per-user data? wrap with tenantScoped()");
  section("New host access", review.host, "reads host secrets / spawns processes? restrict to admins or the primary tenant");
  const pending = review.routes.length + review.pages.length + review.state.length + review.host.length;
  if (pending) console.log(`\nAfter reviewing, run with --update to mark these as reviewed.`);
  else console.log("✓ nothing new to review");
}
process.exit(problems.length ? 1 : 0);
