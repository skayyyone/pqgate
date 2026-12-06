#!/usr/bin/env node
// Launcher for the pqgate npm package. npm installs only the optional
// dependency that matches this machine (pqgate-<platform>-<arch>); this
// script finds its native binary and runs it with the same arguments.
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const pkg = `pqgate-${process.platform}-${process.arch}`;
const exe = process.platform === "win32" ? "pqgate.exe" : "pqgate";

let binary;
try {
  binary = require.resolve(`${pkg}/bin/${exe}`);
} catch {
  console.error(
    `pqgate: no prebuilt binary for ${process.platform}-${process.arch}.\n` +
      `Supported: linux, darwin and win32 on x64 and arm64. If you are on one of ` +
      `these, reinstall without --omit=optional or --no-optional.\n` +
      `Other install methods: https://github.com/skayyyone/pqgate#install`,
  );
  process.exit(1);
}

if (process.platform !== "win32") {
  try {
    fs.accessSync(binary, fs.constants.X_OK);
  } catch {
    try {
      fs.chmodSync(binary, 0o755);
    } catch {
      // Leave it to spawnSync to report a clear error.
    }
  }
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error) {
  console.error(`pqgate: failed to run ${binary}: ${result.error.message}`);
  process.exit(1);
}
if (result.signal) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
