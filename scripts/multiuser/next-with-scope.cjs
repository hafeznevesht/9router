#!/usr/bin/env node
// Run the Next.js CLI with custom-server.js preloaded in every Node process it
// starts (next dev forks a child server). The multi-user request scope lives in
// that wrapper; without it the guard refuses every request (fail closed).
//   node scripts/multiuser/next-with-scope.cjs dev --port 20127
const path = require("path");
const { spawn } = require("child_process");

const wrapper = path.join(__dirname, "..", "..", "custom-server.js");
const nextBin = require.resolve("next/dist/bin/next");
const preload = `--require ${JSON.stringify(wrapper)}`;
const env = { ...process.env, NODE_OPTIONS: [process.env.NODE_OPTIONS, preload].filter(Boolean).join(" ") };
const child = spawn(process.execPath, [nextBin, ...process.argv.slice(2)], { stdio: "inherit", env });
child.on("exit", (code, signal) => (signal ? process.kill(process.pid, signal) : process.exit(code ?? 0)));
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => child.kill(sig));
