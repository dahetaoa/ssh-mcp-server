#!/usr/bin/env node
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { EventEmitter } = require("node:events");
const { test } = require("node:test");
const { spawnSync } = require("node:child_process");
const os = require("node:os");

const source = fs.readFileSync(path.join(__dirname, "streamable-http-bridge.js"), "utf8")
  .split("// Housekeeping / startup")[0];

function harness() {
  let now = 1000;
  const timers = new Map();
  const clients = [];
  class Client extends EventEmitter {
    constructor() { super(); clients.push(this); this.connects = 0; this.destroyed = false; }
    connect() { this.connects += 1; }
    destroy() { this.destroyed = true; this.emit("close"); }
  }
  const context = vm.createContext({
    require: (name) => name === "ssh2" ? { Client } : require(name),
    Buffer, URL, AbortController,
    Date: class extends Date { static now() { return now; } },
    setTimeout: (fn, delay) => { const timer = {}; timers.set(timer, { at: now + delay, fn }); return timer; },
    clearTimeout: (timer) => timers.delete(timer),
    process: { env: {}, stdout: { write() {} } },
  });
  const run = (code) => vm.runInContext(code, context);
  run(source);
  const flush = async () => { for (let i = 0; i < 30; i += 1) await Promise.resolve(); };
  async function advance(ms) {
    await flush();
    const end = now + ms;
    while (true) {
      const next = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      now = next[1].at;
      timers.delete(next[0]);
      next[1].fn();
      await flush();
    }
    now = end;
    await flush();
  }
  return { context, run, advance, flush, clients, elapsed: () => now - 1000 };
}

function bashFixture(h, onExec) {
  const endpoint = { name: "test", poolKey: "test-key", identity: "test", config: {} };
  const channels = [];
  h.context.entry = {
    endpoint, name: "test", cwd: null,
    client: { exec(script, callback) {
      const channel = new EventEmitter();
      channel.stderr = new EventEmitter();
      channel.closed = false;
      channel.close = () => { channel.closed = true; };
      channels.push(channel);
      callback(null, channel);
      onExec?.(channel, script, channels.length);
    } },
  };
  h.run("resolveServerConfig = () => ({}); awaitConnection = async () => entry;");
  return channels;
}

test("completion during a log read includes the final output exactly once", () => {
  const h = harness();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-final-output-"));
  try {
    h.context.fixtureDir = dir;
    h.run("taskFiles = () => ({ log: fixtureDir + '/log', pos: fixtureDir + '/pos', lock: fixtureDir + '/lock', exit: fixtureDir + '/exit' })");
    fs.writeFileSync(path.join(dir, "log"), "start\n");
    fs.writeFileSync(path.join(dir, "pos"), "0");
    const script = h.run("buildTaskReadScript('t_12345678', 0)");
    const completionCheck = `if [ -f '${dir}/exit' ]; then`;
    assert(script.includes(completionCheck));
    // Finish after the initial size snapshot/read but before the status check.
    const raced = script.replace(completionCheck,
      `printf 'finished\\n' >> '${dir}/log'\nprintf '0\\n' > '${dir}/exit'\n${completionCheck}`);
    const first = spawnSync("sh", ["-c", raced], { encoding: "utf8", timeout: 5000 });
    assert.equal(first.status, 0, first.stderr);
    assert.match(first.stdout, /start\nfinished\n/);
    assert.match(first.stdout, /status=done code=0/);
    const second = spawnSync("sh", ["-c", script], { encoding: "utf8", timeout: 5000 });
    assert.equal(second.status, 0, second.stderr);
    assert.doesNotMatch(second.stdout, /start|finished/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("connection deadline includes a stalled proxy and disposes late sockets", async () => {
  const h = harness();
  h.run(`globalThis.entry = {name:'test', poolKey:'test', endpoint:{config:{}}};
    pool.set('test', entry);
    buildConnectConfig = () => new Promise(resolve => { globalThis.release = resolve; });`);
  const pending = h.run("connectEntry(entry)");
  const rejected = assert.rejects(pending, /SSH connection to 'test' timed out/);
  await h.advance(15000);
  await rejected;
  assert.equal(h.clients[0].destroyed, true);
  assert.equal(h.run("pool.has('test')"), false);
  let disposed = false;
  h.context.release({ sock: { destroy() { disposed = true; } } });
  await h.flush();
  assert.equal(disposed, true);
  assert.equal(h.clients[0].connects, 0, "must not connect after timeout");
});

test("stalled SSH handshake is evicted, while a ready connection remains reusable", async () => {
  const h = harness();
  h.run(`globalThis.entry = {name:'test', poolKey:'test', endpoint:{config:{}}};
    pool.set('test', entry); buildConnectConfig = async () => ({});`);
  const pending = h.run("connectEntry(entry)");
  const rejected = assert.rejects(pending, /timed out/);
  await h.advance(15000);
  await rejected;
  assert.equal(h.clients[0].connects, 1);
  assert.equal(h.clients[0].destroyed, true);
  h.run("globalThis.next = {name:'test', poolKey:'test', endpoint:{config:{}}}; pool.set('test', next);");
  const ready = h.run("connectEntry(next)");
  await h.flush();
  h.clients[1].emit("ready");
  await ready;
  await h.advance(15000);
  assert.equal(h.clients[1].destroyed, false);
  assert.equal(h.run("next.ready"), true);
});

test("Bash with no SSH reply returns a queryable id and never replays the command", async () => {
  const h = harness();
  const channels = bashFixture(h);
  const pending = h.run("handleBash({server:'test', command:'touch /some-side-effect'})");
  await h.advance(35000);
  const result = await pending;
  assert.match(result, /remote state unknown/);
  const id = result.match(/task_id: (t_[a-f0-9]+)/)[1];
  assert.equal(h.run(`getTask({task_id:'${id}'}).id`), id);
  assert.equal(channels.length, 1);
  assert.equal(channels[0].closed, true);
  assert.equal(h.elapsed(), 35000);
});

test("a dropped SSH acknowledgement preserves the id even for background launch", async () => {
  const h = harness();
  const channels = bashFixture(h);
  const pending = h.run("handleBash({server:'test', command:'touch /some-side-effect', run_in_background:true})");
  await h.flush();
  channels[0].emit("error", new Error("connection reset"));
  const result = await pending;
  assert.match(result, /task_id: t_[a-f0-9]+/);
  assert.match(result, /connection reset/);
  assert.equal(h.run("tasks.size"), 1);
  assert.equal(channels.length, 1);
});

test("slow connection and an oversized Bash timeout share a 45 second deadline", async () => {
  const h = harness();
  let script;
  bashFixture(h, (_, value) => { script = value; });
  h.run("awaitConnection = () => new Promise(resolve => setTimeout(() => resolve(entry), 14000));");
  let settled = false;
  const pending = h.run("handleBash({server:'test', command:'sleep 100', timeout:600000})")
    .then(value => { settled = true; return value; });
  await h.advance(44999);
  assert.equal(settled, false);
  assert.match(script, /\+ 30\)\)/, "remote foreground wait must be capped at 30 seconds");
  await h.advance(1);
  assert.match(await pending, /task_id:/);
  assert.equal(h.elapsed(), 45000);
});

test("the no-tmux fallback cannot restart the call deadline", async () => {
  const h = harness();
  const channels = bashFixture(h);
  h.run("awaitConnection = () => new Promise(resolve => setTimeout(() => resolve(entry), 14000));");
  const pending = h.run("handleBash({server:'test', command:'sleep 100', timeout:600000})");
  await h.advance(43000);
  channels[0].emit("close", 91);
  await h.flush();
  assert.equal(channels.length, 2);
  await h.advance(2000);
  assert.match(await pending, /tmux is not installed/);
  assert.equal(channels[1].closed, true);
  assert.equal(h.elapsed(), 45000);
});

test("TaskOutput caps long waits and returns promptly when completion is observed", async () => {
  for (const complete of [false, true]) {
    const h = harness();
    h.run(`globalThis.task = registerTask('t_12345678', null, 'bash', 'sleep 100');
      collectTaskOutput = async () => {};`);
    const pending = h.run("handleTaskOutput({task_id:'t_12345678', timeout:600000})");
    if (complete) {
      await h.advance(1000);
      h.run("finishTask(task, 'completed', 0)");
    } else await h.advance(30000);
    assert.match(await pending, complete ? /completed/ : /still running/);
    assert.equal(h.elapsed(), complete ? 1000 : 30000);
  }
});
