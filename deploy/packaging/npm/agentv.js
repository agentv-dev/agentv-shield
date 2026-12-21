#!/usr/bin/env node
// npm launcher for AgentV Shield: runs the agentv binary from the
// platform package npm installed (an optional dependency chosen by
// os/cpu). No install scripts run; the binary ships inside the package.
"use strict";
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const plat = `${process.platform === "win32" ? "windows" : process.platform}-${process.arch === "x64" ? "amd64" : process.arch}`;
const pkg = `@agentv-shield/cli-${plat}`;
const exe = process.platform === "win32" ? "agentv.exe" : "agentv";
let bin;
try {
  bin = path.join(path.dirname(require.resolve(`${pkg}/package.json`)), "bin", exe);
} catch {
  console.error(`agentv: no build for ${plat} was installed (${pkg}). Reinstall without --no-optional, or see the install docs.`);
  process.exit(1);
}
const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (r.error) {
  console.error(`agentv: ${r.error.message}`);
  process.exit(1);
}
process.exit(r.status ?? 1);
