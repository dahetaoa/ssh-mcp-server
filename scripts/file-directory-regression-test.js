#!/usr/bin/env node
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const { spawnSync } = require("node:child_process");

const bridge = fs.readFileSync(path.join(__dirname, "streamable-http-bridge.js"), "utf8")
  .split("// Housekeeping / startup")[0];
const context = vm.createContext({
  require: (name) => name === "ssh2" ? { Client: class {} } : require(name),
  Buffer, URL, AbortController, console, setTimeout, clearTimeout,
  process: { env: { SSH_MCP_FILE_RSYNC_RETRY_LIMIT: "1" }, stdout: { write() {} } },
});
vm.runInContext(bridge, context);

const root = fs.mkdtempSync(path.join(os.tmpdir(), "ssh-mcp-directory-test-"));
try {
  const bin = path.join(root, "bin");
  fs.mkdirSync(bin);
  // Execute the peer shell locally, keeping real rsync's remote protocol and
  // both layers of shell quoting, without requiring an SSH daemon or credentials.
  fs.writeFileSync(path.join(bin, "ssh"), `#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = 'test@fixture' ] || [ "$1" = 'fixture' ]; then
    shift
    exec /bin/sh -c "$*"
  fi
  shift
done
exit 99
`, { mode: 0o755 });

  for (const direction of ["push", "pull"]) {
    for (const name of ["rename file", "explicit directory", "existing directory", "directory without slash", "directory contents", "directory nesting", "special characters", "blocked parent", "blocked directory"]) {
      const dir = fs.mkdtempSync(path.join(root, "case-"));
      const source = path.join(dir, "source");
      const directorySource = name.startsWith("directory");
      if (directorySource) fs.mkdirSync(source);
      fs.writeFileSync(directorySource ? path.join(source, "item.txt") : source, "payload\n");
      let target = path.join(dir, "missing", "nested", "result");
      let expected = target;
      if (name === "explicit directory" || name === "blocked directory") {
        target += "/";
        expected = path.join(target, "source");
      } else if (name === "existing directory") {
        fs.mkdirSync(target, { recursive: true });
        fs.writeFileSync(path.join(target, "keep.txt"), "keep");
        expected = path.join(target, "source");
      } else if (directorySource) {
        expected = name === "directory contents" ? path.join(target, "item.txt") : path.join(target, "source", "item.txt");
        if (name === "directory contents") target += "/";
        if (name === "directory nesting") {
          fs.mkdirSync(target, { recursive: true });
          expected = path.join(target, "source", "item.txt");
        }
      } else if (name === "special characters") {
        target = path.join(dir, "spaces ' quote $(touch INJECTED) ;", "nested", "result");
        expected = target;
      }
      const blocked = name.startsWith("blocked");
      const blocker = name === "blocked parent" ? path.join(dir, "missing") : target.slice(0, -1);
      if (blocked) {
        fs.mkdirSync(path.dirname(blocker), { recursive: true });
        fs.writeFileSync(blocker, "do not change");
      }
      const authFile = path.join(dir, "auth");
      fs.writeFileSync(authFile, "fixture");
      context.spec = {
        direction, sourcePath: source + (name === "directory contents" ? "/" : ""), targetPath: target,
        peerConfig: { username: "test", host: "fixture" }, authKind: "key", authFile,
        options: { verifyMd5: true, includes: [], excludes: [] },
      };
      const script = vm.runInContext("buildTransferScript(spec)", context);
      const result = spawnSync("sh", ["-c", script], {
        encoding: "utf8", timeout: 10000, cwd: dir,
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
      });
      assert.ifError(result.error);
      const output = result.stdout + result.stderr;
      if (blocked) {
        assert.notEqual(result.status, 0, output);
        assert.match(output, /cannot create destination directory/);
        assert.doesNotMatch(output, /\[attempt|transfer completed/);
        assert.equal(fs.readFileSync(blocker, "utf8"), "do not change");
      } else {
        assert.equal(result.status, 0, output);
        assert(fs.existsSync(expected), `${name}: ${JSON.stringify(fs.readdirSync(dir, { recursive: true }))}\n${output}`);
        assert.equal(fs.readFileSync(expected, "utf8"), "payload\n");
        assert.match(output, /md5 match/);
        assert.match(output, /transfer completed/);
        if (name === "existing directory") assert.equal(fs.readFileSync(path.join(target, "keep.txt"), "utf8"), "keep");
      }
      assert.equal(fs.existsSync(path.join(dir, "INJECTED")), false);
      assert.equal(fs.existsSync(authFile), false, "authentication file must be cleaned up");
      console.log(`PASS ${direction}: ${name}`);
    }
  }
} finally {
  fs.rmSync(root, { recursive: true, force: true });
}
