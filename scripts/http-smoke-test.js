#!/usr/bin/env node
"use strict";

const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const [url = "http://127.0.0.1:18080/mcp", token = "", primary = "default", names = primary] = process.argv.slice(2);
const expected = names.split(",").filter(Boolean);
const sessions = [];
const activeTasks = new Map();
const root = `/tmp/ssh-mcp-smoke-${randomUUID()}`;
let nextId = 0;

async function rpc(method, params, session, headers = {}, notification = false) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}), ...(session ? { "mcp-session-id": session } : {}), ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", ...(notification ? {} : { id: ++nextId }), method, params }),
    signal: AbortSignal.timeout(90000),
  });
  assert(response.ok, `${method}: HTTP ${response.status}`);
  const body = await response.text();
  const data = body ? JSON.parse(body) : {};
  assert(!data.error, JSON.stringify(data.error));
  return { result: data.result, session: response.headers.get("mcp-session-id") };
}

async function initialize(headers = {}) {
  const { session } = await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "smoke-test", version: "1" } }, null, headers);
  assert(session, "initialize returned no session");
  sessions.push(session);
  await rpc("notifications/initialized", {}, session, {}, true);
  return session;
}

async function call(session, name, args) {
  const { result } = await rpc("tools/call", { name, arguments: args }, session);
  const text = (result?.content || []).map((item) => item.text || "").join("\n");
  assert(result && !result.isError, `${name}: ${text}`);
  assert(!/\[exit code\] [1-9]|\[(?:task [^ ]+|transfer) (?:failed|completed, exit code [1-9])/.test(text), text);
  return text;
}

async function finish(session, output) {
  const id = output.match(/task_id:\s*(t_[a-f0-9]+)/)?.[1];
  if (!id) return output;
  activeTasks.set(id, session);
  const deadline = Date.now() + 60000;
  while (Date.now() < deadline) {
    const chunk = await call(session, "TaskOutput", { task_id: id, timeout: 1000 });
    output += "\n" + chunk;
    if (chunk.includes(`[task ${id} completed]`)) {
      activeTasks.delete(id);
      return output;
    }
  }
  throw new Error(`Task ${id} did not complete: ${output}`);
}

async function main() {
  const session = await initialize();
  const codex = await initialize({ Hermes: "Codex" });
  const { result: base } = await rpc("tools/list", {}, session);
  const { result: adapted } = await rpc("tools/list", {}, codex);
  for (const name of ["Bash", "Read", "Edit", "Write", "TaskOutput", "TaskStop", "file", "server-config"]) {
    assert(base.tools.some((tool) => tool.name === name), `Missing tool: ${name}`);
  }
  const bash = base.tools.find((tool) => tool.name === "Bash");
  for (const name of expected) assert(bash.inputSchema.properties.server.enum.includes(name), `Missing server: ${name}`);
  assert("description" in bash.inputSchema.properties);
  assert("title" in adapted.tools.find((tool) => tool.name === "Bash").inputSchema.properties);

  const source = `${root}/source.txt`;
  const command = (text) => call(session, "Bash", { server: primary, command: text });
  const read = (server, file) => call(session, "Read", { server, file_path: file });
  await command(`mkdir -p ${root}; cd ${root}`);
  assert.equal((await command("pwd")).trim(), root);
  await call(session, "Write", { server: primary, file_path: source, content: "alpha\nbeta\n" });
  await command(`chmod 640 ${source}`);
  await call(session, "Edit", { server: primary, file_path: source, old_string: "beta", new_string: "gamma" });
  assert.match(await read(primary, source), /gamma/);
  assert.equal((await command(`stat -c '%a' ${source}`)).trim(), "640");

  const timed = await call(session, "Bash", { server: primary, command: "echo start; sleep 3; echo finished", timeout: 1000 });
  assert.match(timed, /task_id:/);
  assert.match(await finish(session, timed), /finished/);
  const timedId = timed.match(/task_id:\s*(t_[a-f0-9]+)/)[1];
  assert.match(await call(session, "TaskOutput", { task_id: timedId, block: false }), /no new output/);

  // Old clients may request ten-minute foreground waits. Both calls must return
  // below a typical 60s client deadline while the same remote command continues.
  const longStarted = Date.now();
  const long = await call(session, "Bash", {
    server: primary, command: "echo cap-start; sleep 62; echo cap-finished", timeout: 600000,
  });
  assert(Date.now() - longStarted < 45000, "Bash exceeded its response budget");
  assert.match(long, /still running after 30s/);
  const longId = long.match(/task_id:\s*(t_[a-f0-9]+)/)?.[1];
  assert(longId, long);
  activeTasks.set(longId, session);
  const pollStarted = Date.now();
  const poll = await call(session, "TaskOutput", { task_id: longId, timeout: 600000 });
  assert(Date.now() - pollStarted < 45000, "TaskOutput exceeded its response budget");
  assert.match(poll, /still running/);
  assert.match(await finish(session, long), /cap-finished/);

  const running = await call(session, "Bash", { server: primary, command: `sleep 20; touch ${root}/unexpected`, run_in_background: true });
  const stopId = running.match(/task_id:\s*(t_[a-f0-9]+)/)?.[1];
  assert(stopId, running);
  activeTasks.set(stopId, session);
  assert.match(await call(session, "TaskStop", { task_id: stopId }), /stopped/);
  activeTasks.delete(stopId);
  assert.match(await command(`test ! -e ${root}/unexpected && echo stopped`), /stopped/);

  async function copy(owner, from, to, input, output) {
    const result = await finish(owner, await call(owner, "file", { source_server: from, target_server: to, source_path: input, target_path: output, verify_md5: true }));
    assert.match(result, /completed\].*files: 1, size:/);
    assert.match(result, /md5: match/);
    assert.doesNotMatch(result, /Number of |Literal data:|Matched data:|File list |Total bytes|speedup is|xfr#|to-chk=/);
  }
  await copy(session, primary, primary, source, `${root}/missing/nested/copy.txt`);
  assert.match(await read(primary, `${root}/missing/nested/copy.txt`), /gamma/);
  // The compose fixture supplies a second endpoint for local/push/pull coverage.
  if (expected.includes("secondary")) {
    const local = await initialize({ "SSH-Local-Host": "ssh-target-2", "SSH-Local-Port": "2222", "SSH-Local-User": "root", "SSH-Local-Password": "rootpass123" });
    await copy(local, primary, "local", source, `${root}/missing/local/`);
    await copy(local, "local", primary, `${root}/missing/local/source.txt`, `${root}/missing/return/roundtrip.txt`);
    assert.match(await read(primary, `${root}/missing/return/roundtrip.txt`), /gamma/);
  }
  console.log("PASS: MCP schemas, bounded long calls, file operations, background/stop, rsync and MD5");
}

main().catch((error) => { console.error(error.message); process.exitCode = 1; }).finally(async () => {
  for (const [task_id, session] of activeTasks) await call(session, "TaskStop", { task_id }).catch(() => {});
  if (sessions[0]) {
    for (const server of new Set([primary, ...(expected.includes("secondary") ? ["secondary"] : [])])) {
      await call(sessions[0], "Bash", { server, command: `rm -rf ${root}` }).catch(() => {});
    }
  }
  for (const session of sessions) {
    await fetch(url, { method: "DELETE", headers: { "mcp-session-id": session, ...(token ? { authorization: `Bearer ${token}` } : {}) }, signal: AbortSignal.timeout(10000) }).catch(() => {});
  }
});
