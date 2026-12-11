#!/usr/bin/env node
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const { spawnSync } = require("node:child_process");

const bridge = fs.readFileSync(path.join(__dirname, "streamable-http-bridge.js"), "utf8").split("// Housekeeping / startup")[0];
const context = vm.createContext({
  require: (name) => name === "ssh2" ? { Client: class {} } : require(name),
  Buffer, URL, AbortController, console, setTimeout, clearTimeout,
  process: { env: { SSH_MCP_FILE_RSYNC_RETRY_LIMIT: "1" }, stdout: { write() {} } },
});
vm.runInContext(bridge, context);

const root = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-mcp-md5-test-"));
try {
  for (const [name, verifyMd5, corrupt, exitCode] of [
    ["match", true, false, 0],
    ["mismatch", true, true, 65],
    ["default off", undefined, true, 0],
  ]) {
    const dir = fs.mkdtempSync(path.join(root, "case-"));
    const source = path.join(dir, "source");
    const target = path.join(dir, "target");
    fs.writeFileSync(source, "good");
    context.spec = {
      id: "t_12345678", direction: "pull", sourcePath: source, targetPath: target,
      peerConfig: { username: "test", host: "fixture" },
      authKind: "key", authFile: path.join(dir, "auth"), autoInstall: false,
      options: { verifyMd5, includes: [], excludes: [] },
    };
    // Keep real rsync, but use local paths so no SSH connection is needed.
    let script = vm.runInContext("buildTransferScript(spec)", context).replaceAll("test@fixture:", "");
    if (corrupt) {
      // Damage the destination after copying; retain size and timestamp.
      const damage = `printf bad! > '${target}'; touch -r '${source}' '${target}'`;
      script = script.replace("  __mcp_rc=$?", `  __mcp_rc=$?\n  ${damage}`);
    }
    const result = spawnSync("sh", ["-c", script], { encoding: "utf8", timeout: 10000 });
    assert.ifError(result.error);
    const output = result.stdout + result.stderr;
    assert.equal(result.status, exitCode, output);
    if (verifyMd5) assert.match(output, new RegExp(`\\[md5 ${name}\\]`));
    else assert.doesNotMatch(output, /md5 /);
    if (exitCode) assert.doesNotMatch(output, /transfer completed/);
    else assert.match(output, /transfer completed/);
    if (corrupt) assert.equal(fs.readFileSync(target, "utf8"), "bad!", "verification must not rewrite the target");
    console.log(`PASS ${name}`);
  }
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
