#!/usr/bin/env node
"use strict";

/*
 * SSH MCP gateway (Streamable HTTP).
 *
 * Design:
 *  - Connection pool keyed by server name; auto-connect, transparent reconnect.
 *  - Every Bash command runs inside tmux on the target; the log, exit code and
 *    read position live in files under /tmp/.mcp on the target, so the gateway
 *    itself holds no read-position state and survives restarts.
 *  - Foreground timeout converts the call into a background task without
 *    killing the remote process. TaskOutput streams incremental output via a
 *    remote .pos file; TaskStop kills the tmux session.
 *  - Write/Edit stream content to a same-directory temporary file through one
 *    SSH exec, verify it, preserve existing state, then replace the path.
 *  - file transfers probe both SSH directions and run through the same task
 *    framework on whichever endpoint can reach the other.
 */

const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { createHash, randomBytes, randomUUID } = require("node:crypto");
const { AsyncLocalStorage } = require("node:async_hooks");
const { Client } = require("ssh2");
const { resolveHermes, adaptToolsForHermes } = require("./hermes-adapter");

let SocksClient = null;
try {
  ({ SocksClient } = require("socks"));
} catch {
  SocksClient = null;
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const HOST = process.env.MCP_HTTP_HOST || "0.0.0.0";
const PORT = Number.parseInt(process.env.MCP_HTTP_PORT || "18080", 10);
const ENDPOINT_PATH = process.env.MCP_HTTP_PATH || "/mcp";
const AUTH_TOKEN = process.env.MCP_HTTP_AUTH_TOKEN || "";
const ALLOWED_ORIGINS = (process.env.MCP_HTTP_ALLOWED_ORIGINS || "")
  .split(",")
  .map((v) => v.trim())
  .filter(Boolean);

const SERVERS_FILE = process.env.SSH_MCP_CONFIG_FILE || "";
const KEYS_DIR =
  process.env.SSH_MCP_KEYS_DIR ||
  (SERVERS_FILE ? path.join(path.dirname(SERVERS_FILE), "keys") : "");

const IDLE_TIMEOUT_MS = Number.parseInt(process.env.MCP_HTTP_IDLE_TIMEOUT_MS || `${30 * 60 * 1000}`, 10);
const DEFAULT_COMMAND_TIMEOUT_MS = 120000;
const MAX_COMMAND_TIMEOUT_MS = 600000;
// Keep individual Bash/TaskOutput responses below common 60s client deadlines.
// These bound foreground observation, never the lifetime of a tmux command.
const DEFAULT_BASH_WAIT_MS = 20000;
const MAX_FOREGROUND_WAIT_MS = 30000;
const BASH_CALL_TIMEOUT_MS = 45000;
const DEFAULT_TASK_OUTPUT_TIMEOUT_MS = 30000;
const INTERNAL_TIMEOUT_MS = 15000;
const FINISHED_TASK_TTL_MS = Number.parseInt(process.env.SSH_MCP_TASK_TTL_MS || `${24 * 60 * 60 * 1000}`, 10);
const MAX_WATCHERS_PER_SERVER = 6;
const MAX_TOOL_OUTPUT_CHARS = 30000;
const MAX_EXEC_BUFFER = 8 * 1024 * 1024;
const MAX_READ_LINES = 2000;
const MAX_LINE_CHARS = 2000;
const MAX_BODY_BYTES = 8 * 1024 * 1024;
const REMOTE_TASK_DIR = "/tmp/.mcp";
const REMOTE_FILE_MAX_AGE_MINUTES = 2880; // opportunistic cleanup of stale task files

const FILE_RETRY_LIMIT = envInt("SSH_MCP_FILE_RSYNC_RETRY_LIMIT", 20, 1, 10000);
const FILE_RETRY_DELAY_SECONDS = envInt("SSH_MCP_FILE_RSYNC_RETRY_DELAY_SECONDS", 5, 0, 3600);
const FILE_RSYNC_TIMEOUT_SECONDS = envInt("SSH_MCP_FILE_RSYNC_TIMEOUT_SECONDS", 300, 1, 86400);
const FILE_CONNECT_TIMEOUT_SECONDS = envInt("SSH_MCP_FILE_RSYNC_CONNECT_TIMEOUT_SECONDS", 30, 1, 3600);
const FILE_FOREGROUND_WAIT_SECONDS = envInt("SSH_MCP_FILE_INITIAL_WAIT_MS", 15000, 0, MAX_COMMAND_TIMEOUT_MS) / 1000;
const FILE_PREPARATION_TIMEOUT_MS = envInt("SSH_MCP_FILE_PREPARATION_TIMEOUT_MS", 300000, 1, 3600000);
const FILE_AUTO_INSTALL_DEFAULT = process.env.SSH_MCP_FILE_AUTO_INSTALL_DEPENDENCIES !== "false";
const FILE_DIRECTION_PROBE_ATTEMPTS = 3;
const FILE_DIRECTION_PROBE_TIMEOUT_SECONDS = Math.min(FILE_CONNECT_TIMEOUT_SECONDS, 10);

const SERVER_NAME_PATTERN = /^[\p{L}\p{N}._-]+$/u;
const BLOCK_FIELD_ORDER = [
  "name", "host", "port", "username", "password", "privatekey", "passphrase", "socksproxy",
];
const LOCAL_HEADER_NAMES = {
  host: "ssh-local-host",
  port: "ssh-local-port",
  username: "ssh-local-user",
  password: "ssh-local-password",
  privateKey: "ssh-local-key",
  passphrase: "ssh-local-passphrase",
};
const requestContext = new AsyncLocalStorage();

// ---------------------------------------------------------------------------
// Errors / logging / small utils
// ---------------------------------------------------------------------------

class ToolInputError extends Error {}
class ProtocolError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function log(level, message, extra) {
  const entry = { time: new Date().toISOString(), level, message };
  if (extra) entry.extra = extra;
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}

function envInt(name, fallback, min, max) {
  const value = process.env[name] === undefined ? fallback : Number(process.env[name]);
  if (!Number.isInteger(value) || value < min || value > max) throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return value;
}

function shQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function clampInt(value, fallback, min, max, label) {
  if (value === undefined || value === null) return fallback;
  const n = Number(value);
  if (!Number.isFinite(n)) throw new ToolInputError(`${label} must be a number`);
  return Math.min(Math.max(Math.floor(n), min), max);
}

function requireString(args, key) {
  const value = args ? args[key] : undefined;
  if (typeof value !== "string" || value.length === 0) {
    throw new ToolInputError(`missing required string parameter: ${key}`);
  }
  return value;
}

function requireAbsolutePath(args, key) {
  const value = requireString(args, key);
  if (!value.startsWith("/")) throw new ToolInputError(`${key} must be an absolute path`);
  if (value.includes("\0")) throw new ToolInputError(`${key} must not contain NUL`);
  return value;
}

function newTaskId() {
  for (;;) {
    const id = `t_${randomBytes(4).toString("hex")}`;
    if (!tasks.has(id)) return id;
  }
}

// ---------------------------------------------------------------------------
// Output shaping
// ---------------------------------------------------------------------------

const ANSI_RE = /\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\-_])/g;

function cleanOutput(raw) {
  let text = String(raw).replace(/\r\n/g, "\n").replace(ANSI_RE, "");
  if (text.includes("\r")) {
    text = text
      .split("\n")
      .map((line) => {
        const idx = line.lastIndexOf("\r");
        return idx === -1 ? line : line.slice(idx + 1);
      })
      .join("\n");
  }
  return text;
}

function capOutput(text) {
  if (text.length <= MAX_TOOL_OUTPUT_CHARS) return text;
  const tail = text.slice(text.length - MAX_TOOL_OUTPUT_CHARS);
  return `[output truncated: showing last ${MAX_TOOL_OUTPUT_CHARS} of ${text.length} chars]\n${tail}`;
}

function shapeOutput(raw) {
  return capOutput(cleanOutput(raw).replace(/\s+$/, ""));
}

// ---------------------------------------------------------------------------
// Flat config file
// ---------------------------------------------------------------------------

function parseFlatServersConfig(filePath) {
  const content = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : "";
  const servers = {};
  const blocks = content
    .split(/^\s*---\s*$/m)
    .map((block) => block.trim())
    .filter(Boolean);

  for (const block of blocks) {
    const record = {};
    for (const rawLine of block.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      const eqIndex = rawLine.indexOf("=");
      if (eqIndex === -1) continue;
      const key = rawLine.slice(0, eqIndex).trim().toLowerCase();
      record[key] = rawLine.slice(eqIndex + 1).trim();
    }

    const name = (record.name || "").trim();
    if (!name) continue;

    const server = {
      host: record.host || "",
      port: record.port ? Number.parseInt(record.port, 10) : 22,
      username: record.username || "",
    };
    if ("password" in record) server.password = record.password;
    if ("privatekey" in record) server.privateKey = record.privatekey;
    if ("passphrase" in record) server.passphrase = record.passphrase;
    if ("socksproxy" in record) server.socksProxy = record.socksproxy;
    servers[name] = server;
  }

  return servers;
}

function serializeFlatServersConfig(servers) {
  const lines = ["# Flat SSH server config", "# Use --- to separate server blocks", ""];
  const names = Object.keys(servers).sort();

  for (const name of names) {
    const server = servers[name];
    const block = { name, host: server.host, username: server.username };
    if (server.port && server.port !== 22) block.port = server.port;
    if ("password" in server) block.password = server.password;
    if ("privateKey" in server) block.privatekey = server.privateKey;
    if ("passphrase" in server) block.passphrase = server.passphrase;
    if ("socksProxy" in server) block.socksproxy = server.socksProxy;
    for (const field of BLOCK_FIELD_ORDER) {
      if (!(field in block)) continue;
      const value = block[field];
      if (value === undefined || value === null) continue;
      lines.push(`${field}=${value}`);
    }
    lines.push("", "---", "");
  }

  while (lines.length > 0 && !lines[lines.length - 1].trim()) lines.pop();
  if (lines[lines.length - 1] === "---") lines.pop();
  return `${lines.join("\n").trimEnd()}\n`;
}

function getConfiguredServers() {
  return SERVERS_FILE ? parseFlatServersConfig(SERVERS_FILE) : {};
}

function resolveServerConfig(name) {
  if (name === "local") {
    const endpoint = requestContext.getStore()?.localEndpoint;
    if (!endpoint) {
      throw new ToolInputError(
        "no local endpoint configured for this MCP session; register it with SSH-Local-Host, SSH-Local-User and SSH-Local-Password or SSH-Local-Key headers",
      );
    }
    return endpoint;
  }
  const servers = getConfiguredServers();
  const config = servers[name];
  if (!config) throw new ToolInputError(`unknown server: ${name}`);
  return config;
}

// ---------------------------------------------------------------------------
// Private keys
// ---------------------------------------------------------------------------

function looksLikePrivateKeyContent(value) {
  return typeof value === "string" && /-----BEGIN [^-]*PRIVATE KEY-----/.test(value);
}

function normalizePrivateKeyContent(value) {
  let text = value.replace(/\r\n/g, "\n").replace(/\r/g, "\n").trim();
  if (!text.includes("\n") && text.includes("\\n")) text = text.replace(/\\n/g, "\n");
  return `${text}\n`;
}

function readPrivateKeyMaterial(value, label) {
  if (looksLikePrivateKeyContent(value)) return normalizePrivateKeyContent(value);
  if (!fs.existsSync(value)) throw new ToolInputError(`private key file does not exist for ${label}: ${value}`);
  return fs.readFileSync(value, "utf8");
}

function writePrivateKeyContent(content) {
  if (!KEYS_DIR) throw new ToolInputError("SSH_MCP_KEYS_DIR is not configured; cannot store private key content");
  const normalized = normalizePrivateKeyContent(content);
  const digest = createHash("sha256").update(normalized).digest("hex").slice(0, 16);
  const filePath = path.join(KEYS_DIR, `key_${digest}`);
  fs.mkdirSync(KEYS_DIR, { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, normalized, { mode: 0o600 });
  return filePath;
}

// ---------------------------------------------------------------------------
// SSH connection pool (remote servers by name; "local" by MCP session)
// ---------------------------------------------------------------------------

const pool = new Map();

function resolveEndpoint(target) {
  if (target && typeof target === "object" && target.poolKey) return target;
  const config = { ...resolveServerConfig(target) };
  if (config.privateKey) config.privateKey = readPrivateKeyMaterial(config.privateKey, `'${target}'`);
  const identity = createHash("sha256").update(JSON.stringify([
    config.host.toLowerCase(), config.port || 22, config.username,
    config.privateKey || "", config.password || "", config.passphrase || "", config.socksProxy || "",
  ])).digest("hex");
  return Object.freeze({ name: target, config: Object.freeze(config), identity, poolKey: `${target}:${identity}` });
}

function connectionPoolKey(target) {
  return resolveEndpoint(target).poolKey;
}

function abortError() {
  const error = new Error("task cancellation requested");
  error.name = "AbortError";
  return error;
}

function boundedOperation(start, options = {}) {
  const { timeoutMs = INTERNAL_TIMEOUT_MS, deadline, signal, timeoutResult, dispose = () => {}, label = "SSH operation" } = options;
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
      if (error) reject(error); else resolve(value);
    };
    const cancel = () => {
      finish(abortError());
      try { dispose(); } catch {}
    };
    const expire = () => {
      const error = new Error(`${label} timed out`);
      error.code = "SSH_OPERATION_TIMEOUT";
      if (timeoutResult) finish(null, timeoutResult()); else finish(error);
      try { dispose(); } catch {}
    };
    const remaining = deadline === undefined ? Infinity : deadline - Date.now();
    const budget = Math.min(timeoutMs > 0 ? timeoutMs : Infinity, remaining);
    if (signal?.aborted) { cancel(); return; }
    if (budget <= 0) { expire(); return; }
    signal?.addEventListener("abort", cancel, { once: true });
    if (Number.isFinite(budget)) timer = setTimeout(expire, budget);
    try { start({ finish, settled: () => settled }); } catch (error) { finish(error); }
  });
}

function awaitConnection(target, options = {}) {
  return boundedOperation(({ finish }) => {
    getConnection(target).then((entry) => finish(null, entry), (error) => finish(error));
  }, { ...options, label: "SSH connection" });
}

async function buildConnectConfig(name, serverConfig) {
  const connectConfig = {
    host: serverConfig.host,
    port: serverConfig.port || 22,
    username: serverConfig.username,
    readyTimeout: 15000,
    keepaliveInterval: 15000,
    keepaliveCountMax: 3,
  };

  if (serverConfig.socksProxy) {
    if (!SocksClient) throw new ToolInputError("socks dependency is not available but socksproxy is configured");
    const proxyUrl = new URL(serverConfig.socksProxy);
    const { socket } = await SocksClient.createConnection({
      proxy: { host: proxyUrl.hostname, port: Number.parseInt(proxyUrl.port, 10), type: 5 },
      command: "connect",
      destination: { host: serverConfig.host, port: serverConfig.port || 22 },
      timeout: INTERNAL_TIMEOUT_MS,
    });
    connectConfig.sock = socket;
  }

  if (serverConfig.privateKey) {
    connectConfig.privateKey = readPrivateKeyMaterial(serverConfig.privateKey, `'${name}'`);
    if (serverConfig.passphrase) connectConfig.passphrase = serverConfig.passphrase;
  } else if (serverConfig.password !== undefined) {
    connectConfig.password = serverConfig.password;
  } else {
    throw new ToolInputError(`no authentication method configured for '${name}'`);
  }

  return connectConfig;
}

function connectEntry(entry) {
  const client = new Client();
  entry.client = client;
  const discard = () => {
    entry.closed = true;
    entry.ready = false;
    if (pool.get(entry.poolKey) === entry) pool.delete(entry.poolKey);
    try { client.destroy(); } catch {}
  };
  return boundedOperation(({ finish, settled }) => {

    client.once("ready", () => {
      if (settled()) return;
      entry.ready = true;
      log("INFO", "SSH connected", { server: entry.name });
      finish(null, entry);
    });
    client.once("error", (error) => {
      entry.closed = true;
      if (pool.get(entry.poolKey) === entry) pool.delete(entry.poolKey);
      if (!settled()) {
        finish(new Error(`SSH connection to '${entry.name}' failed: ${error.message}`));
        discard();
      } else {
        log("WARN", "SSH connection error", { server: entry.name, error: error.message });
      }
    });
    client.once("close", () => {
      entry.closed = true;
      entry.ready = false;
      if (pool.get(entry.poolKey) === entry) pool.delete(entry.poolKey);
      if (!settled()) {
        finish(new Error(`SSH connection to '${entry.name}' closed before it became ready`));
      } else {
        log("INFO", "SSH connection closed", { server: entry.name });
      }
    });

    Promise.resolve()
      .then(() => buildConnectConfig(entry.name, entry.endpoint.config))
      .then((config) => {
        // A SOCKS connection may complete after our overall connection deadline.
        if (settled()) { config.sock?.destroy(); return; }
        client.connect(config);
      })
      .catch((error) => {
        if (!settled()) finish(error);
        discard();
      });
  }, { timeoutMs: INTERNAL_TIMEOUT_MS, label: `SSH connection to '${entry.name}'`, dispose: discard });
}

async function getConnection(target) {
  const endpoint = resolveEndpoint(target);
  const name = endpoint.name;
  const poolKey = endpoint.poolKey;
  const existing = pool.get(poolKey);
  if (existing) {
    if (existing.ready && !existing.closed) {
      existing.lastUsedAt = Date.now();
      return existing;
    }
    if (existing.promise) return existing.promise;
  }

  const entry = {
    name,
    poolKey,
    endpoint,
    client: null,
    ready: false,
    closed: false,
    cwd: null,
    lastUsedAt: Date.now(),
    promise: null,
  };
  entry.promise = connectEntry(entry).then(
    () => {
      entry.promise = null;
      entry.lastUsedAt = Date.now();
      armWatchers(entry);
      return entry;
    },
    (error) => {
      if (pool.get(poolKey) === entry) pool.delete(poolKey);
      throw error;
    },
  );
  pool.set(poolKey, entry);
  return entry.promise;
}

function closeConnection(name) {
  const poolKey = connectionPoolKey(name);
  closePoolEntry(poolKey);
}

function closePoolEntry(poolKey) {
  const entry = pool.get(poolKey);
  if (!entry) return;
  pool.delete(poolKey);
  entry.closed = true;
  try {
    if (entry.client) entry.client.end();
  } catch {}
}

function closeAllConnections() {
  for (const poolKey of [...pool.keys()]) closePoolEntry(poolKey);
}

function execOnEntry(entry, script, options = {}) {
  return executeChannel(entry, script, undefined, options);
}

function execOnEntryWithInput(entry, script, input, options = {}) {
  return executeChannel(entry, script, input, { timeoutMs: DEFAULT_COMMAND_TIMEOUT_MS, ...options });
}

function executeChannel(entry, script, input, options) {
  let channel;
  let stdout = "";
  let stderr = "";
  entry.lastUsedAt = Date.now();
  const close = () => { try { channel?.close(); } catch {} };
  return boundedOperation(({ finish, settled }) => {
    entry.client.exec(script, (error, stream) => {
      if (error) { finish(error); return; }
      channel = stream;
      stream.on("error", (err) => { finish(err); close(); });
      if (settled()) { close(); return; }
      stream.on("data", (chunk) => {
        if (!settled() && stdout.length < MAX_EXEC_BUFFER) stdout += chunk;
      });
      stream.stderr.on("data", (chunk) => {
        if (!settled() && stderr.length < MAX_EXEC_BUFFER) stderr += chunk;
      });
      stream.on("close", (code, signal) => {
        entry.lastUsedAt = Date.now();
        finish(null, { stdout, stderr, code, signal, timedOut: false });
      });
      if (input !== undefined) {
        try { stream.end(input); } catch (err) { finish(err); close(); }
      }
    });
  }, {
    ...options,
    label: "SSH exec",
    timeoutResult: () => ({ stdout, stderr, code: null, signal: null, timedOut: true }),
    dispose: close,
  });
}

async function execOnServer(target, script, options = {}) {
  const endpoint = resolveEndpoint(target);
  const deadline = options.deadline ?? Date.now() + (options.timeoutMs || INTERNAL_TIMEOUT_MS);
  // Do not replay side effects merely because an acknowledgement was lost.
  const entry = await awaitConnection(endpoint, { deadline, signal: options.signal });
  return execOnEntry(entry, script, { ...options, deadline });
}

// ---------------------------------------------------------------------------
// Task registry, watchers, completion notices
// ---------------------------------------------------------------------------

const tasks = new Map();
const pendingNotices = [];

function taskActive(task) {
  return ["preparing", "running", "stopping"].includes(task.status);
}

function registerTask(id, server, kind, command, options = {}) {
  const endpoint = server ? resolveEndpoint(server) : null;
  let complete;
  const completion = new Promise((resolve) => { complete = resolve; });
  const task = {
    id,
    server: endpoint?.name || null,
    endpoint,
    localScope: options.localScope || (endpoint?.name === "local" ? endpoint.identity : null),
    ownerSession: requestContext.getStore()?.sessionId,
    kind,
    command: String(command).slice(0, 200),
    status: options.status || "running",
    exitCode: null,
    createdAt: Date.now(),
    finishedAt: null,
    watching: false,
    stopRequested: false,
    observation: null,
    error: null,
    pendingOutput: "",
    completion,
    complete,
    resources: [],
    remoteLaunched: kind === "bash",
    controller: new AbortController(),
  };
  tasks.set(id, task);
  return task;
}

function finishTask(task, status, exitCode) {
  if (!taskActive(task)) return;
  task.status = status;
  task.exitCode = Number.isInteger(exitCode) ? exitCode : null;
  task.finishedAt = Date.now();
  log("INFO", "task finished", { task_id: task.id, kind: task.kind, status, exit_code: task.exitCode, elapsed_ms: task.finishedAt - task.createdAt });
  task.complete();
  if (task.kind === "file") scheduleTaskCleanup(task);
}

function taskFiles(id) {
  const base = `${REMOTE_TASK_DIR}/${id}`;
  return {
    cmd: `${base}.cmd`,
    runner: `${base}.sh`,
    log: `${base}.log`,
    exit: `${base}.exit`,
    pos: `${base}.pos`,
    pwd: `${base}.pwd`,
    lock: `${base}.pos.lock`,
    key: `${base}.key`,
    pass: `${base}.pass`,
    cancel: `${base}.cancel`,
    controlLock: `${base}.control.lock`,
    launched: `${base}.launched`,
    prepPid: `${base}.prep.pid`,
    prepCmd: `${base}.prep.cmd`,
    prepLog: `${base}.prep.log`,
    prepTemp: `${base}.auth.tmp`,
  };
}

function armWatchers(entry) {
  // A dead connection cannot host watchers; tasks stay running-unwatched and
  // are re-armed by the next getConnection() for this server.
  if (entry.closed || !entry.ready || !entry.client) return;
  let active = 0;
  for (const task of tasks.values()) {
    if (task.endpoint?.poolKey === entry.poolKey && taskActive(task) && task.watching) active += 1;
  }
  for (const task of tasks.values()) {
    if (active >= MAX_WATCHERS_PER_SERVER) break;
    if (task.endpoint?.poolKey !== entry.poolKey || !taskActive(task) || task.watching) continue;
    if (task.kind === "file" && !task.remoteLaunched) continue;
    armWatcher(entry, task);
    active += 1;
  }
}

function armWatcher(entry, task) {
  const f = taskFiles(task.id);
  const session = `mcp_${task.id}`;
  const channel = `mcp_done_${task.id}`;
  // tmux wait-for signals are not persistent: a signal sent before this watcher
  // armed (fast task, or reconnect after the task finished) would never wake it.
  // The remote-side .exit file check plus the low-frequency fallback loop close
  // that gap without SSH round-trips.
  const script = [
    `if [ ! -f ${shQuote(f.exit)} ]; then`,
    `  if tmux has-session -t ${shQuote(session)} 2>/dev/null; then`,
    `    tmux wait-for ${shQuote(channel)} 2>/dev/null &`,
    `    __mcp_w=$!`,
    `    while [ ! -f ${shQuote(f.exit)} ]; do`,
    `      kill -0 "$__mcp_w" 2>/dev/null || break`,
    `      tmux has-session -t ${shQuote(session)} 2>/dev/null || break`,
    `      sleep 1`,
    `    done`,
    `    kill "$__mcp_w" 2>/dev/null`,
    `  fi`,
    `fi`,
    `if [ -f ${shQuote(f.exit)} ]; then cat ${shQuote(f.exit)}; else echo LOST; fi`,
  ].join("\n");
  task.watching = true;
  try {
    entry.client.exec(script, (err, stream) => {
      if (err) {
        task.watching = false;
        return;
      }
      let out = "";
      stream.on("data", (chunk) => {
        out += chunk;
      });
      stream.stderr.on("data", () => {});
      stream.on("error", () => {});
      stream.on("close", () => {
        task.watching = false;
        const verdict = out.trim();
        if (taskActive(task)) {
          if (verdict === "LOST") {
            task.observation = "remote state unknown; use TaskOutput to retry or TaskStop to cancel";
          } else {
            const code = Number.parseInt(verdict, 10);
            if (Number.isInteger(code)) {
              const status = task.stopRequested && code !== 0 ? "stopped" : "completed";
              finishTask(task, status, code);
              if (!task.stopRequested) {
                pendingNotices.push({ taskId: task.id, scope: task.localScope, text: `[background task ${task.id} on ${task.server} finished, exit code ${code}; use TaskOutput to read output]` });
              }
            }
          }
        }
        if (taskActive(task)) {
          // no verdict (stream died mid-flight): retry with a delay so a broken
          // connection cannot spin exec calls
          setTimeout(() => armWatchers(entry), 3000).unref();
        } else {
          armWatchers(entry);
        }
      });
    });
  } catch {
    task.watching = false;
  }
}

function consumeNotices(text) {
  if (pendingNotices.length === 0) return text;
  let scope = null;
  try { scope = resolveEndpoint("local").identity; } catch {}
  const selected = pendingNotices.filter((notice) => !notice.scope || notice.scope === scope);
  for (const notice of selected) pendingNotices.splice(pendingNotices.indexOf(notice), 1);
  const notices = selected.map((notice) => notice.text).join("\n");
  if (!notices) return text;
  return text ? `${notices}\n\n${text}` : notices;
}

// ---------------------------------------------------------------------------
// Remote script builders (unified tmux execution)
// ---------------------------------------------------------------------------

function metaMarker(id) {
  return `__MCP_META_${id}__`;
}

function buildIncrementalReadLines(f) {
  return [
    `__mcp_locked=0`,
    `__mcp_try=0`,
    `while [ "$__mcp_try" -lt 100 ]; do`,
    `  if mkdir ${shQuote(f.lock)} 2>/dev/null; then __mcp_locked=1; break; fi`,
    `  __mcp_try=$((__mcp_try + 1))`,
    `  sleep 0.1 2>/dev/null || sleep 1`,
    `done`,
    `if [ "$__mcp_locked" = 1 ]; then`,
    `  __mcp_pos=$(cat ${shQuote(f.pos)} 2>/dev/null); [ -n "$__mcp_pos" ] || __mcp_pos=0`,
    `  __mcp_size=$(wc -c < ${shQuote(f.log)} 2>/dev/null | tr -d ' \\n'); [ -n "$__mcp_size" ] || __mcp_size=0`,
    `  if [ "$__mcp_size" -gt "$__mcp_pos" ] 2>/dev/null; then`,
    `    tail -c +"$((__mcp_pos + 1))" ${shQuote(f.log)} 2>/dev/null | head -c "$((__mcp_size - __mcp_pos))"`,
    `  fi`,
    `  printf '%s' "$__mcp_size" > ${shQuote(f.pos)} 2>/dev/null`,
    `  rmdir ${shQuote(f.lock)} 2>/dev/null`,
    `fi`,
  ];
}

function buildLaunchScript(id, command, cwd, waitSeconds) {
  const f = taskFiles(id);
  const session = `mcp_${id}`;
  const cmdDelim = `__MCP_CMD_${id}__`;
  const runnerDelim = `__MCP_RUN_${id}__`;
  const channel = `mcp_done_${id}`;
  const cdLine = cwd ? `cd ${shQuote(cwd)} 2>/dev/null || cd /` : ":";
  const marker = metaMarker(id);

  const lines = [
    `mkdir -p ${shQuote(REMOTE_TASK_DIR)} 2>/dev/null || exit 90`,
    `command -v tmux >/dev/null 2>&1 || exit 91`,
    // Only completed records are eligible for age-based cleanup. An old log
    // alone must never cause a long-running task's files to be removed.
    `find ${shQuote(REMOTE_TASK_DIR)} -maxdepth 1 -type f -name 't_*.exit' -mmin +${REMOTE_FILE_MAX_AGE_MINUTES} 2>/dev/null | while IFS= read -r __mcp_old; do`,
    `  __mcp_base=\${__mcp_old%.exit}; __mcp_id=\${__mcp_base##*/}`,
    `  [ -d "$__mcp_base.control.lock" ] && continue`,
    `  __mcp_pid=$(cat "$__mcp_base.prep.pid" 2>/dev/null)`,
    `  if [ -n "$__mcp_pid" ] && kill -0 "$__mcp_pid" 2>/dev/null; then continue; fi`,
    `  tmux has-session -t "mcp_$__mcp_id" 2>/dev/null && continue`,
    `  rm -f "$__mcp_base".cmd "$__mcp_base".sh "$__mcp_base".log "$__mcp_base".exit "$__mcp_base".pos "$__mcp_base".pwd "$__mcp_base".key "$__mcp_base".pass "$__mcp_base".cancel "$__mcp_base".launched "$__mcp_base".prep.cmd "$__mcp_base".prep.log "$__mcp_base".prep.pid "$__mcp_base".auth.tmp`,
    `  rmdir "$__mcp_base.pos.lock" 2>/dev/null || true`,
    `done`,
    `if ! mkdir ${shQuote(f.controlLock)} 2>/dev/null; then printf '${marker} status=starting\\n'; exit 0; fi`,
    `trap 'rmdir ${shQuote(f.controlLock)} 2>/dev/null' 0`,
    `if [ -f ${shQuote(f.cancel)} ]; then printf '${marker} status=stopped code=137\\n'; exit 0; fi`,
    `if [ -f ${shQuote(f.exit)} ] || tmux has-session -t ${shQuote(session)} 2>/dev/null; then :`,
    `elif [ -f ${shQuote(f.launched)} ]; then printf '${marker} status=unknown\\n'; exit 0`,
    `else`,
    `cat > ${shQuote(f.cmd)} <<'${cmdDelim}'`,
    cdLine,
    command,
    `__mcp_code=$?`,
    `pwd > ${shQuote(f.pwd)} 2>/dev/null`,
    `exit "$__mcp_code"`,
    cmdDelim,
    `cat > ${shQuote(f.runner)} <<'${runnerDelim}'`,
    `trap 'rm -f ${shQuote(f.key)} ${shQuote(f.pass)} ${shQuote(f.prepTemp)}' 0`,
    `sh ${shQuote(f.cmd)} > ${shQuote(f.log)} 2>&1`,
    `printf '%s\\n' "$?" > ${shQuote(f.exit)}`,
    `tmux wait-for -S ${shQuote(channel)} 2>/dev/null`,
    runnerDelim,
    `: > ${shQuote(f.log)}`,
    `printf '0' > ${shQuote(f.pos)}`,
    `rm -f ${shQuote(f.exit)} ${shQuote(f.pwd)}`,
    `sh -n ${shQuote(f.cmd)} || exit 95`,
    `: > ${shQuote(f.launched)}`,
    `tmux new-session -d -s ${shQuote(session)} "sh ${f.runner}" || { printf '92\\n' > ${shQuote(f.exit)}; exit 92; }`,
    `fi`,
    `rmdir ${shQuote(f.controlLock)} 2>/dev/null`,
    `trap - 0`,
  ];

  if (waitSeconds > 0) {
    lines.push(
      `__mcp_end=$(($(date +%s) + ${Math.ceil(waitSeconds)}))`,
      `while [ ! -f ${shQuote(f.exit)} ]; do`,
      `  if [ "$(date +%s)" -ge "$__mcp_end" ]; then`,
      ...buildIncrementalReadLines(f).map((line) => `    ${line}`),
      `    printf '\\n${marker} status=timeout\\n'`,
      `    exit 93`,
      `  fi`,
      `  sleep 0.2 2>/dev/null || sleep 1`,
      `done`,
      ...buildIncrementalReadLines(f),
      `printf '\\n${marker} status=done code=%s pwd=%s\\n' "$(cat ${shQuote(f.exit)} 2>/dev/null | tr -d ' \\n')" "$(cat ${shQuote(f.pwd)} 2>/dev/null | head -c 500)"`,
      `rm -f ${shQuote(f.cmd)} ${shQuote(f.runner)}`,
      `exit 0`,
    );
  } else {
    lines.push(`printf '${marker} status=started\\n'`, `exit 0`);
  }

  return lines.join("\n");
}

function buildTaskReadScript(id, waitSeconds) {
  const f = taskFiles(id);
  const session = `mcp_${id}`;
  const marker = metaMarker(id);
  const lines = [];

  if (waitSeconds > 0) {
    lines.push(
      `__mcp_end=$(($(date +%s) + ${Math.ceil(waitSeconds)}))`,
      `while [ ! -f ${shQuote(f.exit)} ]; do`,
      `  [ "$(date +%s)" -ge "$__mcp_end" ] && break`,
      `  tmux has-session -t ${shQuote(session)} 2>/dev/null || break`,
      `  sleep 0.5 2>/dev/null || sleep 1`,
      `done`,
    );
  }
  lines.push(
    ...buildIncrementalReadLines(f),
    `if [ -f ${shQuote(f.exit)} ]; then`,
    // Completion may appear after the first log-size snapshot. Once the exit
    // file exists, drain the final bytes before reporting the task as done.
    ...buildIncrementalReadLines(f).map((line) => `  ${line}`),
    `  printf '\\n${marker} status=done code=%s\\n' "$(cat ${shQuote(f.exit)} 2>/dev/null | tr -d ' \\n')"`,
    `elif tmux has-session -t ${shQuote(session)} 2>/dev/null; then`,
    `  printf '\\n${marker} status=running\\n'`,
    `else`,
    `  printf '\\n${marker} status=lost\\n'`,
    `fi`,
  );
  return lines.join("\n");
}

function buildTaskStopScript(id) {
  const f = taskFiles(id);
  const session = `mcp_${id}`;
  const channel = `mcp_done_${id}`;
  const marker = metaMarker(id);
  return [
    `mkdir -p ${shQuote(REMOTE_TASK_DIR)} || exit 90`,
    `: > ${shQuote(f.cancel)}`, 
    `if ! mkdir ${shQuote(f.controlLock)} 2>/dev/null; then printf '${marker} status=stopping\\n'; exit 0; fi`,
    `trap 'rmdir ${shQuote(f.controlLock)} 2>/dev/null' 0`,
    `__mcp_pid=$(cat ${shQuote(f.prepPid)} 2>/dev/null)`,
    `if [ -n "$__mcp_pid" ] && kill -0 "$__mcp_pid" 2>/dev/null; then printf '${marker} status=stopping\\n'; exit 0; fi`,
    `if [ -f ${shQuote(f.exit)} ]; then printf '${marker} status=done code=%s\\n' "$(cat ${shQuote(f.exit)})"; exit 0; fi`,
    `if [ -f ${shQuote(f.launched)} ]; then`,
    `  command -v tmux >/dev/null 2>&1 || { printf '${marker} status=unknown\\n'; exit 0; }`,
    `  tmux has-session -t ${shQuote(session)} 2>/dev/null`,
    `  __mcp_has=$?`,
    `  if [ "$__mcp_has" != 0 ] && [ "$__mcp_has" != 1 ]; then printf '${marker} status=unknown\\n'; exit 0; fi`,
    `  if [ "$__mcp_has" = 0 ]; then`,
    `    tmux kill-session -t ${shQuote(session)} 2>/dev/null || { printf '${marker} status=unknown\\n'; exit 0; }`,
    `    tmux has-session -t ${shQuote(session)} 2>/dev/null`,
    `    if [ "$?" != 1 ]; then printf '${marker} status=stopping\\n'; exit 0; fi`,
    `  fi`,
    `fi`,
    `printf '137\\n' > ${shQuote(f.exit)}`,
    `rm -f ${shQuote(f.key)} ${shQuote(f.pass)}`,
    `tmux wait-for -S ${shQuote(channel)} 2>/dev/null`,
    `printf '${marker} status=stopped code=137\\n'`,
  ].join("\n");
}

function parseMeta(stdout, id) {
  const marker = metaMarker(id);
  const idx = stdout.lastIndexOf(marker);
  if (idx === -1) return { body: stdout, meta: null };
  let body = stdout.slice(0, idx);
  if (body.endsWith("\n")) body = body.slice(0, -1);
  const line = stdout.slice(idx + marker.length).split("\n")[0].trim();
  const meta = { status: null, code: null, pwd: null };
  const statusMatch = line.match(/status=(\S+)/);
  if (statusMatch) meta.status = statusMatch[1];
  const codeMatch = line.match(/code=(\S*)/);
  if (codeMatch && codeMatch[1] !== "") {
    const code = Number.parseInt(codeMatch[1], 10);
    if (Number.isInteger(code)) meta.code = code;
  }
  const pwdMatch = line.match(/pwd=(.*)$/);
  if (pwdMatch && pwdMatch[1].trim()) meta.pwd = pwdMatch[1].trim();
  return { body, meta };
}

// ---------------------------------------------------------------------------
// SFTP helpers
// ---------------------------------------------------------------------------

function openSftp(entry, options = {}) {
  return boundedOperation(({ finish, settled }) => {
    entry.client.sftp((error, sftp) => {
      if (settled()) { try { sftp?.end(); } catch {} return; }
      finish(error, sftp);
    });
  }, { ...options, label: "SFTP open" });
}

async function withSftp(name, fn) {
  const deadline = Date.now() + INTERNAL_TIMEOUT_MS;
  const entry = await awaitConnection(name, { deadline });
  const sftp = await openSftp(entry, { deadline });
  try { return await fn(sftp, entry); }
  finally { try { sftp.end(); } catch {} }
}

function sftpOperation(sftp, method, args, options = {}) {
  return boundedOperation(({ finish }) => {
    sftp[method](...args, (error, result) => finish(error, result));
  }, { ...options, label: `SFTP ${method}`, dispose: () => { try { sftp.end(); } catch {} } });
}

function sftpReadFile(sftp, filePath, options) {
  return sftpOperation(sftp, "readFile", [filePath], options);
}

function sftpLstat(sftp, filePath, options) {
  return sftpOperation(sftp, "lstat", [filePath], options);
}

function isNoSuchFile(error) {
  return error && (error.code === 2 || /no such file/i.test(error.message || ""));
}

async function readRemoteFileBuffer(name, filePath) {
  return withSftp(name, async (sftp) => {
    try {
      return await sftpReadFile(sftp, filePath);
    } catch (error) {
      if (isNoSuchFile(error)) throw new ToolInputError(`file does not exist: ${filePath}`);
      throw error;
    }
  });
}

async function readRemoteTextFile(name, filePath) {
  const data = await readRemoteFileBuffer(name, filePath);
  return data.toString("utf8");
}

async function readRemoteFileState(name, filePath) {
  return withSftp(name, async (sftp) => {
    let attrs;
    try {
      attrs = await sftpLstat(sftp, filePath);
    } catch (error) {
      if (isNoSuchFile(error)) return null;
      throw error;
    }
    if (attrs && typeof attrs.isSymbolicLink === "function" && attrs.isSymbolicLink()) {
      throw new ToolInputError(`destination is a symbolic link: ${filePath}`);
    }
    if (!attrs || typeof attrs.isFile !== "function" || !attrs.isFile()) {
      throw new ToolInputError(`destination is not a regular file: ${filePath}`);
    }
    return {
      uid: attrs.uid,
      gid: attrs.gid,
      mode: (attrs.mode & 0o7777).toString(8),
    };
  });
}

async function readRemoteFileStateWithRetry(name, filePath) {
  try {
    return await readRemoteFileState(name, filePath);
  } catch (error) {
    if (error instanceof ToolInputError) throw error;
    closeConnection(name);
    return readRemoteFileState(name, filePath);
  }
}

const fileMutationLocks = new Map();

async function withFileMutationLock(name, filePath, fn) {
  const key = `${connectionPoolKey(name)}\0${path.posix.normalize(filePath)}`;
  const previous = fileMutationLocks.get(key) || Promise.resolve();
  let release;
  const current = new Promise((resolve) => {
    release = resolve;
  });
  fileMutationLocks.set(key, current);

  await previous.catch(() => {});
  try {
    return await fn();
  } finally {
    release();
    if (fileMutationLocks.get(key) === current) fileMutationLocks.delete(key);
  }
}

function buildRemoteSafeWriteScript(filePath, expectedSize, expectedHash, expectedOldHash, existingState) {
  const dir = path.posix.dirname(filePath);
  const marker = `__MCP_WRITE_${randomBytes(6).toString("hex")}__`;
  const lines = [
    `__mcp_dst=${shQuote(filePath)}`,
    `__mcp_dir=${shQuote(dir)}`,
    `__mcp_expected_size=${shQuote(expectedSize)}`,
    `__mcp_expected_hash=${shQuote(expectedHash)}`,
    `__mcp_expected_old_hash=${shQuote(expectedOldHash || "")}`,
    `__mcp_fallback_uid=${shQuote(existingState ? String(existingState.uid) : "")}`,
    `__mcp_fallback_gid=${shQuote(existingState ? String(existingState.gid) : "")}`,
    `__mcp_fallback_mode=${shQuote(existingState ? existingState.mode : "")}`,
    `__mcp_tmp=`,
    `mcp_cleanup() { if [ -n "$__mcp_tmp" ]; then rm -f "$__mcp_tmp" 2>/dev/null || :; fi; }`,
    `mcp_fail() { printf '%s\n' "$1" >&2; exit "$2"; }`,
    `mcp_sha256() {`,
    `  __mcp_hash_path=$1`,
    `  if command -v sha256sum >/dev/null 2>&1; then`,
    `    __mcp_hash_line=$(sha256sum "$__mcp_hash_path") || return 1`,
    `    printf '%s\n' "\${__mcp_hash_line%% *}"`,
    `  elif command -v shasum >/dev/null 2>&1; then`,
    `    __mcp_hash_line=$(shasum -a 256 "$__mcp_hash_path") || return 1`,
    `    printf '%s\n' "\${__mcp_hash_line%% *}"`,
    `  elif command -v openssl >/dev/null 2>&1; then`,
    `    __mcp_hash_line=$(openssl dgst -sha256 "$__mcp_hash_path") || return 1`,
    `    printf '%s\n' "\${__mcp_hash_line##* }"`,
    `  else`,
    `    return 127`,
    `  fi`,
    `}`,
    `mcp_native_stat_state() {`,
    `  __mcp_stat_path=$1`,
    `  __mcp_stat_value=$(stat -c '%u %g %a' "$__mcp_stat_path" 2>/dev/null) && { printf '%s\n' "$__mcp_stat_value"; return 0; }`,
    `  __mcp_stat_value=$(stat -f '%u %g %Lp' "$__mcp_stat_path" 2>/dev/null) && { printf '%s\n' "$__mcp_stat_value"; return 0; }`,
    `  return 1`,
    `}`,
    `mcp_stat_state() {`,
    `  mcp_native_stat_state "$1" && return 0`,
    `  if [ -n "$__mcp_fallback_uid" ] && [ -n "$__mcp_fallback_gid" ] && [ -n "$__mcp_fallback_mode" ]; then`,
    `    printf '%s %s %s\n' "$__mcp_fallback_uid" "$__mcp_fallback_gid" "$__mcp_fallback_mode"`,
    `    return 0`,
    `  fi`,
    `  return 1`,
    `}`,
    `mcp_replace() {`,
    `  __mcp_mv_help=$(mv --help 2>&1 || :)`,
    `  case "$__mcp_mv_help" in`,
    `    *-T*|*finT*) mv -fT "$__mcp_tmp" "$__mcp_dst" ;;`,
    `    *) [ ! -d "$__mcp_dst" ] && mv -f "$__mcp_tmp" "$__mcp_dst" ;;`,
    `  esac`,
    `}`,
    `trap 'mcp_cleanup' EXIT`,
    `trap 'exit 129' HUP INT TERM`,
    `if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1 && ! command -v openssl >/dev/null 2>&1; then`,
    `  mcp_fail 'cannot safely write: sha256sum, shasum or openssl is required on the remote machine' 69`,
    `fi`,
    `mkdir -p "$__mcp_dir" || mcp_fail 'cannot create the destination directory' 73`,
    `if [ -n "$__mcp_expected_old_hash" ]; then`,
    `  if [ -L "$__mcp_dst" ]; then mcp_fail 'refusing to edit a symbolic link' 76; fi`,
    `  if [ ! -f "$__mcp_dst" ]; then mcp_fail 'file changed during edit: it is no longer a regular file' 75; fi`,
    `  __mcp_old_hash=$(mcp_sha256 "$__mcp_dst") || mcp_fail 'cannot read the file before editing' 77`,
    `  if [ "$__mcp_old_hash" != "$__mcp_expected_old_hash" ]; then`,
    `    mcp_fail 'file changed during edit; read it again before retrying' 75`,
    `  fi`,
    `fi`,
    `__mcp_tmp=$(mktemp "$__mcp_dir/.mcp-write-XXXXXXXX") || mcp_fail 'cannot create a temporary file beside the destination' 73`,
    `cat > "$__mcp_tmp" || mcp_fail 'failed while receiving the new file content' 74`,
    `__mcp_actual_size=$(wc -c < "$__mcp_tmp" | tr -d '[:space:]') || mcp_fail 'cannot measure the received file' 74`,
    `if [ "$__mcp_actual_size" != "$__mcp_expected_size" ]; then`,
    `  mcp_fail "incomplete file content: expected $__mcp_expected_size bytes, received $__mcp_actual_size" 74`,
    `fi`,
    `__mcp_actual_hash=$(mcp_sha256 "$__mcp_tmp") || mcp_fail 'cannot verify the received file content' 74`,
    `if [ "$__mcp_actual_hash" != "$__mcp_expected_hash" ]; then`,
    `  mcp_fail 'received file content failed verification' 74`,
    `fi`,
    `if [ -L "$__mcp_dst" ]; then mcp_fail 'refusing to replace a symbolic link' 76; fi`,
    `if [ -e "$__mcp_dst" ]; then`,
    `  if [ ! -f "$__mcp_dst" ]; then mcp_fail 'destination exists and is not a regular file' 76; fi`,
    `  if [ -n "$__mcp_expected_old_hash" ]; then`,
    `    __mcp_current_hash=$(mcp_sha256 "$__mcp_dst") || mcp_fail 'cannot recheck the file before editing' 77`,
    `    if [ "$__mcp_current_hash" != "$__mcp_expected_old_hash" ]; then`,
    `      mcp_fail 'file changed during edit; the new content was not installed' 75`,
    `    fi`,
    `  fi`,
    `  __mcp_state=$(mcp_stat_state "$__mcp_dst") || mcp_fail 'cannot read the existing file ownership and permissions' 77`,
    `  set -- $__mcp_state`,
    `  if [ "$#" -ne 3 ]; then mcp_fail 'received an invalid file state from stat' 77; fi`,
    `  __mcp_uid=$1`,
    `  __mcp_gid=$2`,
    `  __mcp_mode=$3`,
    `  __mcp_owner_ready=0`,
    `  __mcp_tmp_state=$(mcp_native_stat_state "$__mcp_tmp" 2>/dev/null || :)`,
    `  set -- $__mcp_tmp_state`,
    `  if [ "$#" -ge 2 ] && [ "$1" = "$__mcp_uid" ] && [ "$2" = "$__mcp_gid" ]; then __mcp_owner_ready=1; fi`,
    `  if [ "$__mcp_owner_ready" = 0 ] && [ "$(id -u)" = "$__mcp_uid" ] && [ "$(id -g)" = "$__mcp_gid" ]; then __mcp_owner_ready=1; fi`,
    `  if [ "$__mcp_owner_ready" = 0 ]; then`,
    `    chown "$__mcp_uid:$__mcp_gid" "$__mcp_tmp" || mcp_fail 'cannot preserve the existing file owner and group' 77`,
    `  fi`,
    `  chmod "$__mcp_mode" "$__mcp_tmp" || mcp_fail 'cannot preserve the existing file permissions' 77`,
    `  if command -v getfacl >/dev/null 2>&1 && command -v setfacl >/dev/null 2>&1; then`,
    `    getfacl -cp "$__mcp_dst" 2>/dev/null | setfacl --set-file=- "$__mcp_tmp" 2>/dev/null || :`,
    `  fi`,
    `  if command -v cp >/dev/null 2>&1 && cp --help 2>&1 | grep -q -- '--attributes-only'; then`,
    `    cp --attributes-only --preserve=xattr,context "$__mcp_dst" "$__mcp_tmp" 2>/dev/null || :`,
    `  fi`,
    `  touch -m "$__mcp_tmp" 2>/dev/null || :`,
    `else`,
    `  chmod =rw "$__mcp_tmp" || mcp_fail 'cannot set permissions on the new file' 77`,
    `fi`,
    `if command -v sync >/dev/null 2>&1; then sync -f "$__mcp_tmp" 2>/dev/null || :; fi`,
    `mcp_replace || mcp_fail 'failed to replace the destination file' 73`,
    `__mcp_tmp=`,
    `printf '%s %s\n' ${shQuote(marker)} "$__mcp_actual_hash" 2>/dev/null || :`,
    `exit 0`,
  ];
  return { script: lines.join("\n"), marker };
}

async function remoteFileMatches(name, filePath, expectedHash) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const data = await withSftp(name, async (sftp) => {
        const attrs = await sftpLstat(sftp, filePath);
        if (!attrs || typeof attrs.isFile !== "function" || !attrs.isFile()) return null;
        return sftpReadFile(sftp, filePath);
      });
      if (!data) return false;
      return createHash("sha256").update(data).digest("hex") === expectedHash;
    } catch (error) {
      if (isNoSuchFile(error)) return false;
      if (attempt === 0) closeConnection(name);
    }
  }
  return false;
}

async function writeRemoteTextFileSafely(name, filePath, content, { expectedOldHash = "" } = {}) {
  const data = Buffer.from(content, "utf8");
  const expectedHash = createHash("sha256").update(data).digest("hex");
  let existingState = await readRemoteFileStateWithRetry(name, filePath);
  let { script, marker } = buildRemoteSafeWriteScript(
    filePath,
    String(data.length),
    expectedHash,
    expectedOldHash,
    existingState,
  );

  let entry = await getConnection(name);
  let result;
  let executionError = null;
  try {
    result = await execOnEntryWithInput(entry, script, data, { timeoutMs: DEFAULT_COMMAND_TIMEOUT_MS });
  } catch (error) {
    executionError = error;
  }

  const explicitlyConfirmed =
    result &&
    result.code === 0 &&
    !result.timedOut &&
    result.stdout.includes(`${marker} ${expectedHash}`);
  if (explicitlyConfirmed) return { confirmedByReadback: false };

  // A connection can disappear after rename but before its success response
  // reaches the gateway. The actual destination content is authoritative.
  if (await remoteFileMatches(name, filePath, expectedHash)) {
    return { confirmedByReadback: true };
  }

  const outcomeUncertain =
    executionError || !result || result.timedOut || !Number.isInteger(result.code);
  if (outcomeUncertain) {
    closeConnection(name);
    existingState = await readRemoteFileStateWithRetry(name, filePath);
    entry = await getConnection(name);
    ({ script, marker } = buildRemoteSafeWriteScript(
      filePath,
      String(data.length),
      expectedHash,
      expectedOldHash,
      existingState,
    ));
    try {
      result = await execOnEntryWithInput(entry, script, data, { timeoutMs: DEFAULT_COMMAND_TIMEOUT_MS });
    } catch (retryError) {
      if (await remoteFileMatches(name, filePath, expectedHash)) return { confirmedByReadback: true };
      throw new Error(`failed to send file content to '${name}': ${retryError.message}`);
    }
    if (result.code === 0 && !result.timedOut && result.stdout.includes(`${marker} ${expectedHash}`)) {
      return { confirmedByReadback: false };
    }
    if (await remoteFileMatches(name, filePath, expectedHash)) return { confirmedByReadback: true };
  }

  const stderr = shapeOutput(result && result.stderr ? result.stderr : "");
  if (result && (result.code === 75 || result.code === 76)) {
    throw new ToolInputError(stderr || "the destination changed or is not a regular file");
  }
  const detail = stderr || (result && result.timedOut ? "write timed out" : `remote exit ${result ? result.code : "unknown"}`);
  throw new Error(`safe write failed for ${filePath}: ${detail}`);
}

// ---------------------------------------------------------------------------
// Tool: Bash
// ---------------------------------------------------------------------------

async function runPlainCommand(entry, command, timeoutMs, serverName, deadline) {
  const id = newTaskId();
  const marker = metaMarker(id);
  const prefix = entry.cwd ? `cd ${shQuote(entry.cwd)} 2>/dev/null || cd /\n` : "";
  const script = `${prefix}${command}\n__mcp_code=$?\nprintf '\\n${marker} status=done code=%s pwd=%s\\n' "$__mcp_code" "$PWD"\nexit "$__mcp_code"`;
  const result = await execOnEntry(entry, script, { timeoutMs, deadline });

  const { body, meta } = parseMeta(result.stdout, id);
  if (meta && meta.pwd) entry.cwd = meta.pwd;

  const parts = [];
  const stdout = shapeOutput(body);
  if (stdout) parts.push(stdout);
  const stderr = shapeOutput(result.stderr);
  if (stderr) parts.push(`[stderr]\n${stderr}`);
  if (result.timedOut) {
    parts.push(
      `[timeout] foreground wait ended (limit ${timeoutMs}ms, also bounded by the call deadline); the remote process may still be running (tmux is not installed on '${serverName}', so it could not be converted to a background task)`,
    );
  } else if (meta && Number.isInteger(meta.code) && meta.code !== 0) {
    parts.push(`[exit code] ${meta.code}`);
  }
  parts.push(`[hint] tmux is not installed on '${serverName}'; install it to enable background tasks and lossless timeouts`);
  return parts.join("\n");
}

async function handleBash(args) {
  const deadline = Date.now() + BASH_CALL_TIMEOUT_MS;
  const server = requireString(args, "server");
  const command = requireString(args, "command");
  resolveServerConfig(server);
  const background = args.run_in_background === true;
  const timeoutMs = clampInt(args.timeout, DEFAULT_BASH_WAIT_MS, 1000, MAX_FOREGROUND_WAIT_MS, "timeout");

  const entry = await awaitConnection(server, { deadline });
  const id = newTaskId();
  const waitSeconds = background ? 0 : Math.ceil(timeoutMs / 1000);
  const script = buildLaunchScript(id, command, entry.cwd, waitSeconds);
  const execTimeout = background ? INTERNAL_TIMEOUT_MS : timeoutMs + INTERNAL_TIMEOUT_MS;

  let result;
  try {
    result = await execOnEntry(entry, script, { timeoutMs: execTimeout, deadline });
  } catch (error) {
    // The command may have started before the SSH acknowledgement was lost.
    // Preserve its id and never automatically replay a command with side effects.
    const task = registerTask(id, entry.endpoint, "bash", command);
    task.observation = `SSH execution acknowledgement unavailable: ${error.message}`;
    return `[warn] remote state is unknown; task_id: ${id}. Use TaskOutput to check before retrying the command. ${task.observation}`;
  }

  if (result.code === 90) {
    throw new Error(`cannot create ${REMOTE_TASK_DIR} on '${server}': ${result.stderr.trim()}`);
  }
  if (result.code === 91) {
    return runPlainCommand(entry, command, timeoutMs, server, deadline);
  }
  if (result.code === 92) {
    throw new Error(`failed to start tmux session on '${server}': ${result.stderr.trim()}`);
  }
  if (result.code === 95) {
    throw new ToolInputError(`command script failed syntax validation: ${result.stderr.trim()}`);
  }

  if (result.timedOut) {
    const task = registerTask(id, entry.endpoint, "bash", command);
    task.observation = "SSH execution acknowledgement timed out; remote state unknown";
    return `[warn] ${task.observation}; task_id: ${id}. Use TaskOutput to check before retrying the command.`;
  }

  if (background) {
    registerTask(id, entry.endpoint, "bash", command);
    armWatchers(entry);
    return `task_id: ${id}\n[running in background] Use TaskOutput to read output, TaskStop to kill.`;
  }

  const { body, meta } = parseMeta(result.stdout, id);

  if (result.code === 93 || (meta && meta.status === "timeout")) {
    registerTask(id, entry.endpoint, "bash", command);
    armWatchers(entry);
    const partial = shapeOutput(body);
    const notice = `[timeout] still running after ${Math.round(timeoutMs / 1000)}s; continuing in background. task_id: ${id}. Use TaskOutput to stream new output, TaskStop to kill.`;
    return partial ? `${partial}\n${notice}` : notice;
  }

  if (result.timedOut || !meta || meta.status !== "done") {
    registerTask(id, entry.endpoint, "bash", command);
    return `[warn] lost track of the command while waiting; task_id: ${id}; remote state is unknown. Use TaskOutput to read output.`;
  }

  if (meta.pwd) entry.cwd = meta.pwd;
  const output = shapeOutput(body);
  const parts = [];
  if (output) parts.push(output);
  if (Number.isInteger(meta.code) && meta.code !== 0) parts.push(`[exit code] ${meta.code}`);
  return parts.length > 0 ? parts.join("\n") : "Done";
}

// ---------------------------------------------------------------------------
// Tools: TaskOutput / TaskStop
// ---------------------------------------------------------------------------

function getTask(args) {
  const taskId = requireString(args, "task_id");
  const task = tasks.get(taskId);
  if (!task) throw new ToolInputError(`unknown task_id: ${taskId}`);
  if (task.localScope && resolveEndpoint("local").identity !== task.localScope) {
    throw new ToolInputError(`task ${taskId} belongs to a different local endpoint; reconnect with the original local configuration`);
  }
  return task;
}

function describeTaskStatus(task) {
  const observation = task.observation ? `; ${task.observation}` : "";
  if (task.status === "preparing") return `[task ${task.id} preparing: ${task.phase || "connecting"}${observation}]`;
  if (task.status === "stopping") return `[task ${task.id} stopping; confirmation pending${observation}]`;
  if (task.status === "running") return `[task ${task.id} still running${observation}]`;
  if (task.status === "stopped") return `[task ${task.id} stopped]`;
  if (task.status === "failed") return `[task ${task.id} failed: ${task.error || "remote command failed"}]`;
  if (Number.isInteger(task.exitCode) && task.exitCode !== 0) return `[task ${task.id} completed, exit code ${task.exitCode}]`;
  return `[task ${task.id} completed]`;
}

function appendTaskOutput(task, text, partial = false) {
  if (task.kind !== "file") {
    if (text) task.pendingOutput = (task.pendingOutput + text + "\n").slice(-MAX_EXEC_BUFFER);
    return;
  }
  // Keep only the summary and errors; log reads may split an rsync line.
  const state = task.fileOutput ||= { buffer: "", summary: { retries: 0 } };
  const lines = (state.buffer + String(text).replace(ANSI_RE, "") + (partial ? "" : "\n")).split(/\r\n|[\r\n]/);
  state.buffer = lines.pop();
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const summary = state.summary;
    let match;
    if ((match = line.match(/^\[attempt (\d+)\]$/))) {
      state.summary = { retries: Math.max(0, Number(match[1]) - 1) };
    } else if ((match = line.match(/^([\d,]+)\s+(\d+)%\s+([\d.,]+\w+\/s)\s+[\d:]+(?:\s+\(.*\))?$/))) {
      Object.assign(summary, { transferred: `${match[1]} bytes`, progress: `${match[2]}%`, speed: match[3] });
    } else if (line.startsWith("Number of files:")) {
      summary.files = line.match(/\breg: (\d+(?:,\d{3})*)/)?.[1] || "0";
    } else if ((match = line.match(/^Total file size: ([\d,]+) bytes$/))) {
      summary.size = `${match[1]} bytes`;
      delete summary.transferred;
      delete summary.progress;
    } else if ((match = line.match(/^sent [\d,]+ bytes\s+received [\d,]+ bytes\s+([\d.,]+) bytes\/sec$/))) {
      summary.speed = `${match[1]} bytes/s`;
    } else if ((match = line.match(/^\[md5 (match|mismatch|verification error|verification)\]/))) {
      summary.md5 = match[1] === "verification" ? "verifying" : match[1];
    } else if (/^(?:Number of |Total |Literal data:|Matched data:|File list |total size is |\[transfer completed\]|\[direction probe )/.test(line)) {
      continue;
    } else {
      task.pendingOutput = (task.pendingOutput + line + "\n").slice(-MAX_EXEC_BUFFER);
    }
  }
}

function drainTaskOutput(task) {
  // A response that includes this task's status supersedes its completion notice.
  if (task.kind === "file") {
    for (let i = pendingNotices.length - 1; i >= 0; i--) {
      if (pendingNotices[i].taskId === task.id) pendingNotices.splice(i, 1);
    }
  }
  const text = shapeOutput(task.pendingOutput);
  task.pendingOutput = "";
  return text;
}

function formatFileResult(task, initial = false) {
  const output = drainTaskOutput(task);
  const summary = task.fileOutput?.summary || { retries: 0 };
  const status = task.status === "completed" && Number.isInteger(task.exitCode) && task.exitCode !== 0
    ? `[task ${task.id} failed, exit code ${task.exitCode}]`
    : describeTaskStatus(task);
  const heading = initial ? status.replace(`[task ${task.id} `, "[transfer ") : status;
  const fields = ["files", "size", "transferred", "progress", "speed", "retries", "md5"]
    .filter((key) => summary[key] !== undefined && (key !== "progress" || taskActive(task)))
    .map((key) => `${key}: ${summary[key]}`);
  const taskId = initial && (taskActive(task) || task.observation || task.status === "failed") ? `task_id: ${task.id}\n` : "";
  return `${taskId}${output ? output + "\n" : ""}${heading} ${fields.join(", ")}`;
}

function waitForCompletion(task, timeoutMs) {
  if (!taskActive(task)) return Promise.resolve(true);
  if (timeoutMs <= 0) return Promise.resolve(false);
  return boundedOperation(({ finish }) => task.completion.then(() => finish(null, true)), {
    timeoutMs, timeoutResult: () => false,
  });
}

function collectTaskOutput(task, deadline = Date.now() + INTERNAL_TIMEOUT_MS) {
  if (!task.endpoint || (task.kind === "file" && !task.remoteLaunched)) return Promise.resolve();
  if (task.outputRead) return task.outputRead;
  task.outputRead = (async () => {
    try {
      const result = await execOnServer(task.endpoint, buildTaskReadScript(task.id, 0), { deadline });
      const { body, meta } = parseMeta(result.stdout, task.id);
      appendTaskOutput(task, body, task.kind === "file" && meta?.status !== "done");
      if (result.timedOut || !meta || result.code !== 0) throw new Error("remote output acknowledgement unavailable");
      if (meta.status === "done") {
        task.observation = null;
        finishTask(task, task.stopRequested && meta.code !== 0 ? "stopped" : "completed", meta.code);
      } else if (meta.status === "running") task.observation = null;
      else task.observation = "remote state unknown; retry TaskOutput or TaskStop";
    } catch (error) {
      task.observation = `remote state unknown: ${error.message}`;
    } finally { task.outputRead = null; }
  })();
  return task.outputRead;
}

async function handleTaskOutput(args) {
  const task = getTask(args);
  const timeoutMs = clampInt(args.timeout, DEFAULT_TASK_OUTPUT_TIMEOUT_MS, 0, MAX_FOREGROUND_WAIT_MS, "timeout");
  const deadline = Date.now() + (args.block === false ? 0 : timeoutMs) + INTERNAL_TIMEOUT_MS;
  if (args.block !== false) await waitForCompletion(task, timeoutMs);
  await collectTaskOutput(task, deadline);
  if (task.kind === "file") return formatFileResult(task);
  const output = drainTaskOutput(task);
  return `${output || "(no new output)"}\n${describeTaskStatus(task)}`;
}

function requestTaskStop(task) {
  if (task.stopPromise) return task.stopPromise;
  task.stopRequested = true;
  task.status = "stopping";
  task.controller.abort();
  task.stopPromise = (async () => {
    while (taskActive(task)) {
      let confirmed = !task.workerRunning;
      let naturalExit = null;
      const endpoints = task.resources.length ? task.resources : task.endpoint ? [task.endpoint] : [];
      for (const endpoint of endpoints) {
        try {
          const result = await execOnServer(endpoint, buildTaskStopScript(task.id), { timeoutMs: INTERNAL_TIMEOUT_MS });
          const { meta } = parseMeta(result.stdout, task.id);
          if (result.timedOut || result.code !== 0 || !meta || !["done", "stopped"].includes(meta.status)) {
            confirmed = false;
            task.observation = "waiting for remote preparation or stop acknowledgement";
          } else if (endpoint.poolKey === task.endpoint?.poolKey && task.remoteLaunched && meta.status === "done") {
            naturalExit = meta.code;
          }
        } catch (error) { confirmed = false; task.observation = error.message; }
      }
      if (confirmed && !task.workerRunning) {
        task.observation = null;
        finishTask(task, task.error ? "failed" : naturalExit !== null && naturalExit !== 137 ? "completed" : "stopped", naturalExit ?? 137);
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  })();
  return task.stopPromise;
}

async function handleTaskStop(args) {
  const task = getTask(args);
  if (!taskActive(task)) return `${describeTaskStatus(task)} (already finished; nothing to stop)`;
  requestTaskStop(task);
  await waitForCompletion(task, INTERNAL_TIMEOUT_MS);
  return `${describeTaskStatus(task)} task_id: ${task.id}. Use TaskOutput to read output or check stop confirmation.`;
}

// ---------------------------------------------------------------------------
// Tools: Read / Edit / Write
// ---------------------------------------------------------------------------

function formatFileWithLineNumbers(content, offset, limit) {
  const lines = content.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const total = lines.length;
  const start = Math.max(offset, 1);
  const end = Math.min(total, start + limit - 1);

  if (total === 0) return "(empty file)";
  if (start > total) return `(file has only ${total} lines; offset ${start} is beyond the end)`;

  const rendered = [];
  for (let n = start; n <= end; n += 1) {
    let line = lines[n - 1];
    if (line.length > MAX_LINE_CHARS) line = `${line.slice(0, MAX_LINE_CHARS)}…`;
    rendered.push(`${String(n).padStart(6)}\t${line}`);
  }
  let text = rendered.join("\n");
  if (start > 1 || end < total) {
    text += `\n\n[Showing lines ${start}-${end} of ${total}. Use offset/limit to read more.]`;
  }
  return text;
}

async function handleRead(args) {
  const server = requireString(args, "server");
  const filePath = requireAbsolutePath(args, "file_path");
  resolveServerConfig(server);
  const offset = clampInt(args.offset, 1, 1, Number.MAX_SAFE_INTEGER, "offset");
  const limit = clampInt(args.limit, MAX_READ_LINES, 1, MAX_READ_LINES, "limit");
  const content = await readRemoteTextFile(server, filePath);
  return formatFileWithLineNumbers(content, offset, limit);
}

function countOccurrences(haystack, needle) {
  let count = 0;
  let index = 0;
  for (;;) {
    index = haystack.indexOf(needle, index);
    if (index === -1) return count;
    count += 1;
    index += needle.length;
  }
}

async function handleEdit(args) {
  const server = requireString(args, "server");
  const filePath = requireAbsolutePath(args, "file_path");
  resolveServerConfig(server);
  const oldString = requireString(args, "old_string");
  const newString = typeof args.new_string === "string" ? args.new_string : "";
  if (oldString === newString) throw new ToolInputError("old_string and new_string are identical");
  const replaceAll = args.replace_all === true;

  return withFileMutationLock(server, filePath, async () => {
    const originalData = await readRemoteFileBuffer(server, filePath);
    const content = originalData.toString("utf8");
    const occurrences = countOccurrences(content, oldString);
    if (occurrences === 0) throw new ToolInputError("old_string not found in file");
    if (occurrences > 1 && !replaceAll) {
      throw new ToolInputError(`old_string appears ${occurrences} times; add more context to make it unique or set replace_all`);
    }

    const updated = replaceAll ? content.split(oldString).join(newString) : content.replace(oldString, newString);
    const expectedOldHash = createHash("sha256").update(originalData).digest("hex");
    await writeRemoteTextFileSafely(server, filePath, updated, { expectedOldHash });
    return `Edited ${filePath} (${replaceAll ? occurrences : 1} replacement${occurrences > 1 && replaceAll ? "s" : ""})`;
  });
}

async function handleWrite(args) {
  const server = requireString(args, "server");
  const filePath = requireAbsolutePath(args, "file_path");
  resolveServerConfig(server);
  const content = args && typeof args.content === "string" ? args.content : null;
  if (content === null) throw new ToolInputError("missing required string parameter: content");
  return withFileMutationLock(server, filePath, async () => {
    await writeRemoteTextFileSafely(server, filePath, content);
    return `Wrote ${Buffer.byteLength(content, "utf8")} bytes to ${filePath}`;
  });
}

// ---------------------------------------------------------------------------
// Tool: file (rsync transfer through the task framework)
// ---------------------------------------------------------------------------

function formatRsyncHost(host) {
  return host.includes(":") ? `[${host}]` : host;
}

// POSIX-sh dependency installer used on the machine executing rsync.
const DEPENDENCY_LIBRARY = `mcp_root() { if [ "$(id -u)" = 0 ]; then "$@"; elif command -v sudo >/dev/null 2>&1; then sudo -n "$@"; else return 1; fi; }
mcp_pkg() {
  if command -v apt-get >/dev/null 2>&1; then mcp_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$1"
  elif command -v apk >/dev/null 2>&1; then mcp_root apk add --no-cache "$1"
  elif command -v dnf >/dev/null 2>&1; then mcp_root dnf install -y "$1"
  elif command -v yum >/dev/null 2>&1; then mcp_root yum install -y "$1"
  elif command -v zypper >/dev/null 2>&1; then mcp_root zypper --non-interactive install "$1"
  elif command -v pacman >/dev/null 2>&1; then mcp_root pacman -Sy --noconfirm "$1"
  else return 1; fi
}
mcp_need() {
  __mcp_bin=$1; shift
  command -v "$__mcp_bin" >/dev/null 2>&1 && return 0
  if [ "$MCP_AUTO_INSTALL" = 1 ]; then
    if [ "$(id -u)" != 0 ] && ! sudo -n true >/dev/null 2>&1; then
      echo "[error] cannot install $__mcp_bin: root or passwordless sudo is required"
      exit 94
    fi
    if command -v apt-get >/dev/null 2>&1; then mcp_root apt-get update -qq >/dev/null 2>&1; fi
    for __mcp_p in "$@"; do
      echo "[installing dependency $__mcp_p on transfer host]"
      mcp_pkg "$__mcp_p" >/dev/null 2>&1
      command -v "$__mcp_bin" >/dev/null 2>&1 && return 0
    done
  fi
  echo "[error] missing dependency on transfer host: $__mcp_bin (auto install failed or disabled)"
  exit 94
}`;

// Runs on the peer via ssh before rsync; no single quotes inside.
const PEER_RSYNC_INSTALL =
  'command -v rsync >/dev/null 2>&1 && exit 0; ' +
  'if [ "$(id -u)" = 0 ]; then S=""; elif command -v sudo >/dev/null 2>&1; then S="sudo -n"; else exit 1; fi; ' +
  'if command -v apt-get >/dev/null 2>&1; then $S apt-get update -qq && $S env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rsync; ' +
  'elif command -v apk >/dev/null 2>&1; then $S apk add --no-cache rsync; ' +
  'elif command -v dnf >/dev/null 2>&1; then $S dnf install -y rsync; ' +
  'elif command -v yum >/dev/null 2>&1; then $S yum install -y rsync; ' +
  'elif command -v zypper >/dev/null 2>&1; then $S zypper --non-interactive install rsync; ' +
  'elif command -v pacman >/dev/null 2>&1; then $S pacman -Sy --noconfirm rsync; ' +
  'else exit 1; fi';

function resolveTransferAuth(serverName, serverConfig) {
  if (serverConfig.privateKey) {
    if (serverConfig.passphrase) {
      throw new ToolInputError(`'${serverName}' uses a passphrase-protected key; rsync cannot authenticate non-interactively`);
    }
    return {
      kind: "key",
      material: readPrivateKeyMaterial(serverConfig.privateKey, `'${serverName}'`),
    };
  }
  if (serverConfig.password !== undefined && serverConfig.password !== "") {
    return { kind: "password", material: serverConfig.password };
  }
  throw new ToolInputError(`'${serverName}' has no usable password or private key for rsync`);
}

function buildTransferSsh(peerConfig, authKind, authFile, connectTimeoutSeconds) {
  const port = peerConfig.port || 22;
  const sshParts = [
    "ssh",
    `-p ${port}`,
    "-o StrictHostKeyChecking=no",
    "-o UserKnownHostsFile=/dev/null",
    `-o ConnectTimeout=${connectTimeoutSeconds}`,
    "-o LogLevel=ERROR",
  ];
  if (authKind === "key") sshParts.push(`-i ${authFile}`, "-o BatchMode=yes");
  const prefix = authKind === "password" ? `sshpass -f ${shQuote(authFile)} ` : "";
  const peerLogin = `${peerConfig.username}@${peerConfig.host}`;
  return {
    command: sshParts.join(" "),
    invocation: `${prefix}${sshParts.join(" ")} ${shQuote(peerLogin)}`,
    prefix,
  };
}

function buildDirectionProbeScript({ direction, peerConfig, authKind, authFile, autoInstall }) {
  const ssh = buildTransferSsh(peerConfig, authKind, authFile, FILE_DIRECTION_PROBE_TIMEOUT_SECONDS);
  const lines = [
    `MCP_AUTO_INSTALL=${autoInstall ? 1 : 0}`,
    DEPENDENCY_LIBRARY,
    `mcp_need ssh openssh-client openssh-clients openssh`,
  ];
  if (authKind === "password") lines.push(`mcp_need sshpass sshpass`);
  lines.push(
    `__mcp_attempt=0`,
    `while [ "$__mcp_attempt" -lt ${FILE_DIRECTION_PROBE_ATTEMPTS} ]; do`,
    `  __mcp_attempt=$((__mcp_attempt + 1))`,
    `  echo "[direction probe ${direction} attempt $__mcp_attempt/${FILE_DIRECTION_PROBE_ATTEMPTS}]"`,
    `  ${ssh.invocation} true`,
    `  __mcp_rc=$?`,
    `  [ "$__mcp_rc" -eq 0 ] && exit 0`,
    `  [ "$__mcp_attempt" -lt ${FILE_DIRECTION_PROBE_ATTEMPTS} ] && sleep ${FILE_RETRY_DELAY_SECONDS}`,
    `done`,
    `exit "$__mcp_rc"`,
  );
  return lines.join("\n");
}

function buildTransferScript({
  direction,
  sourcePath,
  targetPath,
  peerConfig,
  authKind,
  authFile,
  options,
}) {
  const ssh = buildTransferSsh(peerConfig, authKind, authFile, FILE_CONNECT_TIMEOUT_SECONDS);
  const remotePath = direction === "push" ? targetPath : sourcePath;
  const localPath = direction === "push" ? sourcePath : targetPath;
  const remote = `${peerConfig.username}@${formatRsyncHost(peerConfig.host)}:${remotePath}`;
  const operands = direction === "push" ? [localPath, remote] : [remote, localPath];

  // Preserve rsync's destination naming rules: only an explicit trailing slash
  // makes the entire path a directory. Otherwise rsync creates the final entry.
  const targetDirectory = targetPath.endsWith("/") ? targetPath : path.posix.dirname(targetPath);
  const mkdirCommand = `mkdir -p ${shQuote(targetDirectory)}`;
  const prepareDirectory = direction === "push"
    ? `${ssh.invocation} ${shQuote(mkdirCommand)}`
    : mkdirCommand;

  const rsyncArgs = [
    "-a",
    "--partial",
    "--partial-dir=.rsync-partial",
    "--protect-args",
    "--info=progress2,stats2",
    "--outbuf=L",
    `--timeout=${FILE_RSYNC_TIMEOUT_SECONDS}`,
  ];
  if (options.compress) rsyncArgs.push("--compress");
  if (options.delete) rsyncArgs.push("--delete");
  if (options.bwlimit) rsyncArgs.push(`--bwlimit=${options.bwlimit}`);
  for (const pattern of options.includes) rsyncArgs.push(`--include=${pattern}`);
  for (const pattern of options.excludes) rsyncArgs.push(`--exclude=${pattern}`);

  const rsyncCommand = `${ssh.prefix}rsync ${rsyncArgs.map(shQuote).join(" ")} -e ${shQuote(ssh.command)} ${operands.map(shQuote).join(" ")}`;

  // A second, read-only rsync pass preserves filters and path mapping while
  // explicitly selecting MD5 (rsync's negotiated default may be another hash).
  const verifyArgs = ["-a", "--protect-args", "--dry-run", "--checksum", "--checksum-choice=md5",
    `--timeout=${FILE_RSYNC_TIMEOUT_SECONDS}`, "--out-format=MD5-CHECK:%i"];
  for (const pattern of options.includes) verifyArgs.push(`--include=${pattern}`);
  for (const pattern of options.excludes) verifyArgs.push(`--exclude=${pattern}`);
  const verifyCommand = `${ssh.prefix}rsync ${verifyArgs.map(shQuote).join(" ")} -e ${shQuote(ssh.command)} ${operands.map(shQuote).join(" ")}`;

  const lines = [
    "export LC_ALL=C",
    prepareDirectory,
    `__mcp_rc=$?`,
    `if [ "$__mcp_rc" -ne 0 ]; then`,
    `  printf '%s\\n' ${shQuote(`[transfer failed] cannot create destination directory: ${targetDirectory}`)} >&2`,
    `  rm -f ${shQuote(authFile)}`,
    `  exit "$__mcp_rc"`,
    `fi`,
    `__mcp_attempt=0`,
    `while :; do`,
    `  __mcp_attempt=$((__mcp_attempt + 1))`,
    `  echo "[attempt $__mcp_attempt]"`,
    `  ${rsyncCommand}`,
    `  __mcp_rc=$?`,
    `  if [ "$__mcp_rc" -eq 0 ]; then break; fi`,
    `  if [ "$__mcp_attempt" -ge ${FILE_RETRY_LIMIT} ]; then echo "[transfer failed after $__mcp_attempt attempts, rsync exit $__mcp_rc]"; break; fi`,
    `  echo "[rsync exit $__mcp_rc, retrying in ${FILE_RETRY_DELAY_SECONDS}s]"`,
    `  sleep ${FILE_RETRY_DELAY_SECONDS}`,
    `done`,
  ];
  if (options.verifyMd5) {
    lines.push(
      `if [ "$__mcp_rc" -eq 0 ]; then`,
      `  echo '[md5 verification] calculating and comparing source and target file checksums'`,
      `  __mcp_verify_output=$(${verifyCommand} 2>&1)`,
      `  __mcp_rc=$?`,
      `  if [ "$__mcp_rc" -ne 0 ]; then`,
      `    printf '%s\\n' "$__mcp_verify_output"`,
      `    echo '[md5 verification error] could not verify consistency; both endpoints must support rsync --checksum-choice=md5'`,
      // File content updates start with <f or >f. Metadata-only changes and
      // symlinks are not file-content MD5 mismatches. No filenames are parsed.
      `  elif printf '%s\\n' "$__mcp_verify_output" | grep -Eq '^MD5-CHECK:[<>]f'; then`,
      `    echo '[md5 mismatch] source and target file contents differ or target files are missing'`,
      `    __mcp_rc=65`,
      `  else`,
      `    echo '[md5 match] all selected regular files have matching source and target contents'`,
      `  fi`,
      `fi`,
    );
  }
  lines.push(
    `if [ "$__mcp_rc" -eq 0 ]; then echo '[transfer completed]'; fi`,
    `rm -f ${shQuote(authFile)}`,
    `exit "$__mcp_rc"`,
  );
  return lines.join("\n");
}

function normalizePatternList(value, label) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new ToolInputError(`${label} must be an array of strings`);
  return value.map((item) => {
    if (typeof item !== "string" || !item) throw new ToolInputError(`${label} must contain non-empty strings`);
    if (item.includes("\0")) throw new ToolInputError(`${label} must not contain NUL`);
    return item;
  });
}

function checkTaskCancellation(task) {
  if (task.stopRequested || task.controller.signal.aborted) throw abortError();
}

function setTaskPhase(task, phase) {
  task.phase = phase;
  log("INFO", "task phase", { task_id: task.id, phase, server: task.server, elapsed_ms: Date.now() - task.createdAt });
}

function buildPreparationScript(id, command) {
  const f = taskFiles(id);
  const delimiter = `__MCP_PREP_${id}__`;
  return [
    `mkdir -p ${shQuote(REMOTE_TASK_DIR)} && chmod 700 ${shQuote(REMOTE_TASK_DIR)} || exit 90`,
    `if ! mkdir ${shQuote(f.controlLock)} 2>/dev/null; then exit 97; fi`,
    `trap 'rmdir ${shQuote(f.controlLock)} 2>/dev/null' 0`,
    `if [ -f ${shQuote(f.cancel)} ]; then exit 96; fi`,
    `__mcp_pid=$(cat ${shQuote(f.prepPid)} 2>/dev/null)`,
    `if [ -n "$__mcp_pid" ] && kill -0 "$__mcp_pid" 2>/dev/null; then exit 97; fi`,
    `cat > ${shQuote(f.prepCmd)} <<'${delimiter}'`,
    command,
    delimiter,
    `printf '%s\n' "$$" > ${shQuote(f.prepPid)}`,
    // A package manager may safely finish after the control connection closes.
    // Its PID remains visible; cancellation fences off the later transfer launch.
    `trap '' HUP`,
    `trap 'rm -f ${shQuote(f.prepPid)}' 0`,
    `rmdir ${shQuote(f.controlLock)} 2>/dev/null`,
    `sh ${shQuote(f.prepCmd)} > ${shQuote(f.prepLog)} 2>&1`,
    `__mcp_rc=$?`,
    `cat ${shQuote(f.prepLog)}`,
    `exit "$__mcp_rc"`,
  ].join("\n");
}

async function runPreparation(task, endpoint, command, { input, timeoutMs = INTERNAL_TIMEOUT_MS } = {}) {
  checkTaskCancellation(task);
  const entry = await awaitConnection(endpoint, { deadline: task.prepareDeadline, signal: task.controller.signal });
  checkTaskCancellation(task);
  if (!task.resources.some((item) => item.poolKey === endpoint.poolKey)) task.resources.push(endpoint);
  const script = buildPreparationScript(task.id, command);
  const options = { timeoutMs, deadline: task.prepareDeadline };
  const result = input === undefined
    ? await execOnEntry(entry, script, options)
    : await execOnEntryWithInput(entry, script, input, options);
  // Successful setup (including a recovered push probe) needs no transcript.
  if (result.code !== 0 || result.timedOut) appendTaskOutput(task, shapeOutput(result.stdout));
  checkTaskCancellation(task);
  if (result.timedOut || !Number.isInteger(result.code)) {
    throw new Error(`preparation acknowledgement unavailable on '${endpoint.name}'`);
  }
  if (result.code === 96) throw abortError();
  return { ...result, entry };
}

async function prepareDirection(task, executor, peer, direction, autoInstall) {
  checkTaskCancellation(task);
  setTaskPhase(task, `connecting to ${executor.name} (${direction})`);
  let auth;
  try {
    auth = resolveTransferAuth(peer.name, peer.config);
    await awaitConnection(executor, { deadline: task.prepareDeadline, signal: task.controller.signal });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    return { ok: false, error: error.message };
  }
  const f = taskFiles(task.id);
  const authFile = auth.kind === "key" ? f.key : f.pass;
  const write = await runPreparation(task, executor, [
    "umask 077",
    `cat > ${shQuote(f.prepTemp)} || exit 94`,
    `if [ -f ${shQuote(f.cancel)} ]; then rm -f ${shQuote(f.prepTemp)}; exit 96; fi`,
    `mv -f ${shQuote(f.prepTemp)} ${shQuote(authFile)}`,
  ].join("\n"), { input: Buffer.from(auth.kind === "key" ? auth.material : `${auth.material}\n`) });
  if (write.code !== 0) throw new Error(`cannot prepare transfer authentication on '${executor.name}' (exit ${write.code})`);
  setTaskPhase(task, `probing ${direction} from ${executor.name}`);
  const probe = await runPreparation(task, executor, buildDirectionProbeScript({
    direction, peerConfig: peer.config, authKind: auth.kind, authFile, autoInstall,
  }), { timeoutMs: Math.min(FILE_PREPARATION_TIMEOUT_MS, 120000) });
  if (probe.code !== 0) return { ok: false, error: shapeOutput(probe.stdout || probe.stderr) || `probe exit ${probe.code}` };
  return { ok: true, endpoint: executor, peer, authKind: auth.kind, authFile, direction };
}

async function runFileWorker(task, source, target, paths, options, autoInstall) {
  task.workerRunning = true;
  try {
    let selected = await prepareDirection(task, source, target, "push", autoInstall);
    if (!selected.ok) {
      const pushError = selected.error;
      selected = await prepareDirection(task, target, source, "pull", autoInstall);
      if (!selected.ok) throw new Error(`cannot establish an rsync SSH direction; push: ${pushError}; pull: ${selected.error}`);
    }
    checkTaskCancellation(task);
    task.endpoint = selected.endpoint;
    task.server = selected.endpoint.name;
    setTaskPhase(task, `checking dependencies on ${task.server}`);
    const dependencies = [
      `MCP_AUTO_INSTALL=${autoInstall ? 1 : 0}`, DEPENDENCY_LIBRARY,
      "mcp_need tmux tmux", "mcp_need rsync rsync", "mcp_need ssh openssh-client openssh-clients openssh",
    ];
    if (selected.authKind === "password") dependencies.push("mcp_need sshpass sshpass");
    const dependencyResult = await runPreparation(task, task.endpoint, dependencies.join("\n"), { timeoutMs: 120000 });
    if (dependencyResult.code !== 0) throw new Error(`background transfer dependencies unavailable on '${task.server}': ${shapeOutput(dependencyResult.stdout || dependencyResult.stderr)}`);
    if (autoInstall) {
      setTaskPhase(task, "checking rsync on peer");
      const ssh = buildTransferSsh(selected.peer.config, selected.authKind, selected.authFile, FILE_CONNECT_TIMEOUT_SECONDS);
      const peerResult = await runPreparation(task, task.endpoint, `${ssh.invocation} ${shQuote(PEER_RSYNC_INSTALL)}`, { timeoutMs: 120000 });
      if (peerResult.code !== 0) throw new Error(`cannot verify or install rsync on '${selected.peer.name}'`);
    }
    const transferScript = buildTransferScript({
      direction: selected.direction, sourcePath: paths.source, targetPath: paths.target,
      peerConfig: selected.peer.config, authKind: selected.authKind, authFile: selected.authFile,
      options,
    });
    setTaskPhase(task, "launching transfer");
    const launch = buildLaunchScript(task.id, transferScript, null, 0);
    // A retry reuses the same remote launch lock and record; it never resets logs
    // or launches a second rsync after a lost acknowledgement.
    while (taskActive(task)) {
      checkTaskCancellation(task);
      try {
        const result = await execOnServer(task.endpoint, launch, { timeoutMs: INTERNAL_TIMEOUT_MS });
        if ([90, 91, 92, 95].includes(result.code)) throw Object.assign(new Error(`cannot launch background transfer on '${task.server}' (exit ${result.code}): ${shapeOutput(result.stderr)}`), { launchRejected: true });
        const { meta } = parseMeta(result.stdout, task.id);
        if (!result.timedOut && result.code === 0 && meta?.status === "stopped") throw abortError();
        if (!result.timedOut && result.code === 0 && ["started", "done", "unknown"].includes(meta?.status)) {
          task.remoteLaunched = true;
          setTaskPhase(task, "transferring");
          task.observation = meta.status === "unknown" ? "launch state unknown; retry TaskOutput or TaskStop" : null;
          if (!task.stopRequested) task.status = "running";
          const entry = await awaitConnection(task.endpoint);
          armWatchers(entry);
          return;
        }
        task.observation = "launch acknowledgement pending; recovering the same task";
      } catch (error) {
        if (error.launchRejected || error.name === "AbortError") throw error;
        task.observation = `launch state unknown: ${error.message}`;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  } catch (error) {
    if (error.name !== "AbortError") {
      task.error = error.message;
      appendTaskOutput(task, `[error] ${error.message}`);
    }
    requestTaskStop(task);
  } finally {
    task.workerRunning = false;
    if (task.stopRequested && taskActive(task)) requestTaskStop(task);
  }
}

function scheduleTaskCleanup(task) {
  if (task.cleanupPending) return;
  task.cleanupPending = true;
  const cleanup = async () => {
    try {
      const f = taskFiles(task.id);
      for (const endpoint of task.resources) {
        const result = await execOnServer(endpoint, [
          `__mcp_pid=$(cat ${shQuote(f.prepPid)} 2>/dev/null)`,
          `if [ -n "$__mcp_pid" ] && kill -0 "$__mcp_pid" 2>/dev/null; then exit 97; fi`,
          `rm -f ${[f.key, f.pass, f.prepTemp, f.prepCmd, f.prepLog, f.prepPid].map(shQuote).join(" ")}`,
        ].join("\n"));
        if (result.timedOut || result.code !== 0) throw new Error("task resources are not yet ready for cleanup");
      }
      task.cleanupPending = false;
    } catch {
      setTimeout(cleanup, 5000).unref();
    }
  };
  cleanup();
}

async function handleFileTool(args) {
  const responseDeadline = Date.now() + FILE_FOREGROUND_WAIT_SECONDS * 1000;
  if (args.action !== undefined && args.action !== "copy") {
    throw new ToolInputError("only action=copy is supported; use TaskOutput/TaskStop for progress and cancellation");
  }
  const sourceServer = requireString(args, "source_server");
  const sourcePath = requireAbsolutePath(args, "source_path");
  const targetServer = requireString(args, "target_server");
  const targetPath = requireAbsolutePath(args, "target_path");
  if (sourceServer === "local" && targetServer === "local") {
    throw new ToolInputError("source_server and target_server cannot both be local");
  }
  if (args.verify_md5 !== undefined && typeof args.verify_md5 !== "boolean") {
    throw new ToolInputError("verify_md5 must be a boolean");
  }

  const options = {
    compress: args.compress === true,
    delete: args.delete === true,
    verifyMd5: args.verify_md5 === true,
    bwlimit: undefined,
    includes: normalizePatternList(args.includes, "includes"),
    excludes: normalizePatternList(args.excludes, "excludes"),
  };
  if (args.bwlimit !== undefined) {
    const bwlimit = String(args.bwlimit).trim();
    if (!/^[0-9]+(?:\.[0-9]+)?[kmgtp]?$/i.test(bwlimit)) throw new ToolInputError("invalid bwlimit (examples: 10m, 1000)");
    options.bwlimit = bwlimit;
  }
  const autoInstall = args.auto_install_dependencies === undefined ? FILE_AUTO_INSTALL_DEFAULT : args.auto_install_dependencies === true;

  const source = resolveEndpoint(sourceServer);
  const target = resolveEndpoint(targetServer);
  const id = newTaskId();
  const task = registerTask(id, null, "file", `file copy ${sourceServer}:${sourcePath} -> ${targetServer}:${targetPath}`, {
    status: "preparing",
    localScope: sourceServer === "local" ? source.identity : targetServer === "local" ? target.identity : null,
  });
  task.prepareDeadline = Date.now() + FILE_PREPARATION_TIMEOUT_MS;
  task.worker = runFileWorker(task, source, target, { source: sourcePath, target: targetPath }, options, autoInstall);
  const ready = task.completion.then(() => collectTaskOutput(task));
  const initialWait = Math.max(0, FILE_FOREGROUND_WAIT_SECONDS * 1000);
  let resultReady = false;
  if (initialWait > 0) {
    resultReady = await boundedOperation(({ finish }) => ready.then(() => finish(null, true)), {
      timeoutMs: initialWait, deadline: responseDeadline, timeoutResult: () => false,
    });
  }
  // A finished task whose output is still being fetched must remain queryable.
  const output = formatFileResult(task, resultReady || taskActive(task) || task.status === "failed");
  if (task.status === "failed") throw new ToolInputError(output);
  if (!resultReady && !taskActive(task)) return `task_id: ${id}\n${output}`;
  return output;
}

// ---------------------------------------------------------------------------
// Tool: server-config
// ---------------------------------------------------------------------------

function requireServersFile() {
  if (!SERVERS_FILE) throw new ToolInputError("SSH_MCP_CONFIG_FILE is not configured; server-config is unavailable");
}

function validateServerName(name) {
  if (typeof name !== "string" || !name || name.length > 64 || !SERVER_NAME_PATTERN.test(name) || name === "local") {
    throw new ToolInputError("invalid server name (letters, digits, dot, underscore, hyphen; max 64 chars; not 'local')");
  }
  return name;
}

function handleServerConfig(args) {
  requireServersFile();
  const action = requireString(args, "action");

  if (action === "read") {
    const servers = getConfiguredServers();
    if (args.name === undefined) return JSON.stringify(servers);
    const name = validateServerName(args.name);
    if (!servers[name]) throw new ToolInputError(`unknown server: ${name}`);
    return JSON.stringify({ [name]: servers[name] });
  }

  if (action === "delete") {
    const name = validateServerName(requireString(args, "name"));
    const servers = getConfiguredServers();
    if (!servers[name]) throw new ToolInputError(`unknown server: ${name}`);
    delete servers[name];
    fs.writeFileSync(SERVERS_FILE, serializeFlatServersConfig(servers), "utf8");
    closeConnection(name);
    return JSON.stringify({ ok: true, deleted: name });
  }

  if (action === "write") {
    const name = validateServerName(requireString(args, "name"));
    const servers = getConfiguredServers();
    if (servers[name] && args.overwrite !== true) {
      throw new ToolInputError(`server '${name}' already exists; set overwrite=true to replace it`);
    }

    const record = {
      host: requireString(args, "host"),
      port: clampInt(args.port, 22, 1, 65535, "port"),
      username: requireString(args, "username"),
    };
    if (typeof args.password === "string") record.password = args.password;
    if (typeof args.privatekey === "string" && args.privatekey) {
      record.privateKey = looksLikePrivateKeyContent(args.privatekey)
        ? writePrivateKeyContent(args.privatekey)
        : args.privatekey;
      if (typeof args.passphrase === "string" && args.passphrase) record.passphrase = args.passphrase;
    }
    if (!record.password && !record.privateKey) {
      throw new ToolInputError("provide password or privatekey (raw key content is stored to a key file automatically)");
    }
    if (typeof args.socksproxy === "string" && args.socksproxy) record.socksProxy = args.socksproxy;

    servers[name] = record;
    fs.writeFileSync(SERVERS_FILE, serializeFlatServersConfig(servers), "utf8");
    closeConnection(name);
    return JSON.stringify({ ok: true, saved: name });
  }

  throw new ToolInputError("action must be read, write or delete");
}

// ---------------------------------------------------------------------------
// Tool definitions
// ---------------------------------------------------------------------------

function buildBaseTools(localEndpoint = null) {
  const servers = getConfiguredServers();
  const names = Object.keys(servers).sort();
  const hasLocal = Boolean(localEndpoint);

  const serverProp = { type: "string", description: "Target server" };
  if (names.length > 0) serverProp.enum = names;
  const endpointNames = hasLocal ? [...names, "local"] : names;
  const endpointProp = (role) => {
    const prop = { type: "string", description: role };
    if (endpointNames.length > 0) prop.enum = endpointNames;
    return prop;
  };

  return [
    {
      name: "Bash",
      description:
        "Run a shell command on an SSH server. Working directory persists across calls. If the command outlives the foreground wait (default 20s, capped at 30s) it keeps running and the call returns a task_id for TaskOutput/TaskStop. Set run_in_background for long commands.",
      inputSchema: {
        type: "object",
        properties: {
          server: serverProp,
          command: { type: "string", description: "Shell command to run" },
          description: {
            type: "string",
            description: "Clear, concise description of what this command does in active voice, shown to the user",
          },
          timeout: { type: "number", description: "Foreground wait in ms (default 20000, capped at 30000); does not limit background command runtime" },
          run_in_background: { type: "boolean", description: "Return a task_id immediately" },
        },
        required: ["server", "command"],
      },
    },
    {
      name: "TaskOutput",
      description:
        "Read new output from a background task since the last read (incremental). With block=true (default) waits up to timeout ms for the task to finish.",
      inputSchema: {
        type: "object",
        properties: {
          task_id: { type: "string" },
          block: { type: "boolean", description: "Wait for completion (default true)" },
          timeout: { type: "number", description: "Max wait in ms (default 30000, capped at 30000); call again to keep waiting" },
        },
        required: ["task_id"],
      },
    },
    {
      name: "TaskStop",
      description: "Cancel a preparing or running task. Reports stopping while remote confirmation is pending; use TaskOutput to check again.",
      inputSchema: {
        type: "object",
        properties: { task_id: { type: "string" } },
        required: ["task_id"],
      },
    },
    {
      name: "Read",
      description: "Read a UTF-8 text file from a server. Returns line-numbered content (up to 2000 lines per call).",
      inputSchema: {
        type: "object",
        properties: {
          server: serverProp,
          file_path: { type: "string", description: "Absolute path" },
          offset: { type: "number", description: "1-based first line" },
          limit: { type: "number", description: "Max lines" },
        },
        required: ["server", "file_path"],
      },
    },
    {
      name: "Edit",
      description: "Replace an exact string in a text file on a server. old_string must match exactly and be unique unless replace_all.",
      inputSchema: {
        type: "object",
        properties: {
          server: serverProp,
          file_path: { type: "string", description: "Absolute path" },
          old_string: { type: "string" },
          new_string: { type: "string" },
          replace_all: { type: "boolean" },
        },
        required: ["server", "file_path", "old_string", "new_string"],
      },
    },
    {
      name: "Write",
      description: "Create or overwrite a UTF-8 text file on a server.",
      inputSchema: {
        type: "object",
        properties: {
          server: serverProp,
          file_path: { type: "string", description: "Absolute path" },
          content: { type: "string" },
        },
        required: ["server", "file_path", "content"],
      },
    },
    {
      name: "file",
      description:
        `Copy files/directories with resumable rsync and automatic push/pull fallback. Returns a task_id for long operations; use TaskOutput/TaskStop. Requires tmux; auto_install_dependencies controls installation.${hasLocal ? " 'local' is the session's configured SSH endpoint." : ""}`,
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["copy"], description: "Only copy" },
          source_server: endpointProp("Source server"),
          source_path: { type: "string", description: "Absolute source path (rsync trailing-slash rules apply)" },
          target_server: endpointProp("Target server"),
          target_path: { type: "string", description: "Absolute destination path. Missing parent directories are created automatically; end with / to create and copy into a destination directory." },
          delete: { type: "boolean", description: "Mirror: delete extra files on target" },
          compress: { type: "boolean" },
          verify_md5: { type: "boolean", default: false, description: "Verify selected files after copying; mismatches fail the task. Adds disk I/O; recommended for large files or poor connections. Both endpoints need rsync --checksum-choice=md5." },
          bwlimit: { type: "string", description: "e.g. 10m" },
          includes: { type: "array", items: { type: "string" }, description: "rsync --include patterns" },
          excludes: { type: "array", items: { type: "string" }, description: "rsync --exclude patterns" },
          auto_install_dependencies: { type: "boolean", description: "Default true" },
        },
        required: ["source_server", "source_path", "target_server", "target_path"],
      },
    },
    {
      name: "server-config",
      description:
        "Read, write or delete SSH server entries. write needs name+host+username and password or privatekey (raw key content is stored to a key file automatically).",
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["read", "write", "delete"] },
          name: { type: "string" },
          host: { type: "string" },
          port: { type: "number" },
          username: { type: "string" },
          password: { type: "string" },
          privatekey: { type: "string", description: "Raw key content or a key file path" },
          passphrase: { type: "string" },
          socksproxy: { type: "string", description: "SOCKS5 URL" },
          overwrite: { type: "boolean" },
        },
        required: ["action"],
      },
    },
  ];
}

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------

async function handleToolCall(name, args) {
  const safeArgs = args && typeof args === "object" ? args : {};
  let text;
  switch (name) {
    case "Bash":
      text = await handleBash(safeArgs);
      break;
    case "TaskOutput":
      text = await handleTaskOutput(safeArgs);
      break;
    case "TaskStop":
      text = await handleTaskStop(safeArgs);
      break;
    case "Read":
      text = await handleRead(safeArgs);
      break;
    case "Edit":
      text = await handleEdit(safeArgs);
      break;
    case "Write":
      text = await handleWrite(safeArgs);
      break;
    case "file":
      text = await handleFileTool(safeArgs);
      break;
    case "server-config":
      text = handleServerConfig(safeArgs);
      break;
    default:
      throw new ProtocolError(-32602, `unknown tool: ${name}`);
  }
  return { content: [{ type: "text", text: consumeNotices(text) }] };
}

function toolCallError(message) {
  return { content: [{ type: "text", text: consumeNotices(message) }], isError: true };
}

// ---------------------------------------------------------------------------
// HTTP / MCP transport
// ---------------------------------------------------------------------------

const httpSessions = new Map();

function parseLocalEndpointHeaders(headers) {
  const values = Object.fromEntries(
    Object.entries(LOCAL_HEADER_NAMES).map(([field, header]) => [field, headers[header]]),
  );
  const supplied = Object.values(values).some((value) => typeof value === "string" && value !== "");
  if (!supplied) return null;
  if (!values.host) throw new ProtocolError(-32602, "SSH-Local-Host is required when local endpoint headers are used");
  if (!values.username) throw new ProtocolError(-32602, "SSH-Local-User is required when local endpoint headers are used");
  if (!values.password && !values.privateKey) {
    throw new ProtocolError(-32602, "SSH-Local-Password or SSH-Local-Key is required when local endpoint headers are used");
  }
  if (values.password && values.privateKey) {
    throw new ProtocolError(-32602, "use only one of SSH-Local-Password and SSH-Local-Key");
  }

  let port = 22;
  if (values.port !== undefined && values.port !== "") {
    if (!/^\d+$/.test(values.port)) throw new ProtocolError(-32602, "SSH-Local-Port must be an integer from 1 to 65535");
    port = Number.parseInt(values.port, 10);
    if (port < 1 || port > 65535) throw new ProtocolError(-32602, "SSH-Local-Port must be an integer from 1 to 65535");
  }

  const endpoint = { host: values.host, port, username: values.username };
  if (values.privateKey) {
    endpoint.privateKey = values.privateKey;
    if (values.passphrase) endpoint.passphrase = values.passphrase;
  } else {
    endpoint.password = values.password;
  }
  return endpoint;
}

function sendJson(res, status, payload, extraHeaders) {
  const body = payload === null ? "" : JSON.stringify(payload);
  const headers = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Expose-Headers": "mcp-session-id",
    ...extraHeaders,
  };
  if (body) headers["Content-Type"] = "application/json; charset=utf-8";
  res.writeHead(status, headers);
  res.end(body);
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id === undefined ? null : id, error: { code, message } };
}

function getRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new ProtocolError(-32600, "request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function assertAuthorized(req) {
  if (!AUTH_TOKEN) return;
  const header = req.headers.authorization || "";
  if (header !== `Bearer ${AUTH_TOKEN}`) throw new ProtocolError(-32001, "unauthorized");
}

function assertOriginAllowed(req) {
  if (ALLOWED_ORIGINS.length === 0) return;
  const origin = req.headers.origin;
  if (origin && !ALLOWED_ORIGINS.includes(origin)) throw new ProtocolError(-32001, "origin not allowed");
}

async function handleRequest(req, res) {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname !== ENDPOINT_PATH) {
    sendJson(res, 404, { error: "not found" });
    return;
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, Hermes, SSH-Local-Host, SSH-Local-Port, SSH-Local-User, SSH-Local-Password, SSH-Local-Key, SSH-Local-Passphrase, mcp-session-id, mcp-protocol-version",
      "Access-Control-Max-Age": "86400",
    });
    res.end();
    return;
  }

  try {
    assertAuthorized(req);
    assertOriginAllowed(req);
  } catch (error) {
    sendJson(res, 401, jsonRpcError(null, error.code || -32001, error.message));
    return;
  }

  if (req.method === "DELETE") {
    const sessionId = req.headers["mcp-session-id"];
    if (sessionId && httpSessions.has(sessionId)) {
      httpSessions.delete(sessionId);
      // Endpoint pools outlive individual HTTP sessions while tasks need them.
      sendJson(res, 200, { ok: true });
    } else {
      sendJson(res, 404, jsonRpcError(null, -32001, "session not found"));
    }
    return;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, jsonRpcError(null, -32600, "method not allowed"));
    return;
  }

  let message;
  try {
    const raw = await getRawBody(req);
    message = JSON.parse(raw);
  } catch (error) {
    sendJson(res, 400, jsonRpcError(null, -32700, `parse error: ${error.message}`));
    return;
  }

  if (Array.isArray(message)) {
    sendJson(res, 400, jsonRpcError(null, -32600, "batch requests are not supported"));
    return;
  }
  if (!message || message.jsonrpc !== "2.0" || typeof message.method !== "string") {
    sendJson(res, 400, jsonRpcError(message && message.id, -32600, "invalid JSON-RPC request"));
    return;
  }

  const { method, id, params } = message;

  if (method === "initialize") {
    const sessionId = randomUUID();
    const hermes = resolveHermes(req.headers.hermes);
    let localEndpoint;
    try {
      localEndpoint = parseLocalEndpointHeaders(req.headers);
    } catch (error) {
      sendJson(res, 400, jsonRpcError(id, error.code || -32602, error.message));
      return;
    }
    httpSessions.set(sessionId, { sessionId, hermes, localEndpoint, createdAt: Date.now(), lastUsedAt: Date.now() });
    const requested = params && typeof params.protocolVersion === "string" ? params.protocolVersion : "2024-11-05";
    sendJson(
      res,
      200,
      {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: requested,
          capabilities: { tools: {} },
          serverInfo: { name: "ssh-mcp-gateway", version: "2.0.0" },
        },
      },
      { "mcp-session-id": sessionId },
    );
    return;
  }

  const sessionId = req.headers["mcp-session-id"];
  const session = sessionId ? httpSessions.get(sessionId) : null;
  if (!session) {
    sendJson(res, 404, jsonRpcError(id, -32001, "session not found; send initialize first"));
    return;
  }
  session.lastUsedAt = Date.now();

  if (id === undefined || id === null) {
    // notification (e.g. notifications/initialized)
    sendJson(res, 202, null);
    return;
  }

  if (method === "ping") {
    sendJson(res, 200, { jsonrpc: "2.0", id, result: {} });
    return;
  }

  if (method === "tools/list") {
    const tools = adaptToolsForHermes(buildBaseTools(session.localEndpoint), session.hermes);
    sendJson(res, 200, { jsonrpc: "2.0", id, result: { tools } });
    return;
  }

  if (method === "tools/call") {
    const toolName = params && typeof params.name === "string" ? params.name : "";
    const toolArgs = params ? params.arguments : {};
    const startedAt = Date.now();
    const callInfo = { request_id: id, session_id: sessionId, tool: toolName };
    log("INFO", "tool call started", callInfo);
    res.once("finish", () => log("INFO", "tool response sent", { ...callInfo, elapsed_ms: Date.now() - startedAt }));
    res.once("close", () => {
      if (!res.writableFinished) log("WARN", "tool client disconnected before response", { ...callInfo, elapsed_ms: Date.now() - startedAt });
    });
    try {
      const result = await requestContext.run(session, () => handleToolCall(toolName, toolArgs));
      sendJson(res, 200, { jsonrpc: "2.0", id, result });
    } catch (error) {
      if (error instanceof ProtocolError) {
        sendJson(res, 200, jsonRpcError(id, error.code, error.message));
      } else if (error instanceof ToolInputError) {
        sendJson(res, 200, { jsonrpc: "2.0", id, result: toolCallError(error.message) });
      } else {
        log("ERROR", "tool call failed", { tool: toolName, error: error.message });
        sendJson(res, 200, { jsonrpc: "2.0", id, result: toolCallError(`[error] ${error.message}`) });
      }
    }
    return;
  }

  sendJson(res, 200, jsonRpcError(id, -32601, `method not found: ${method}`));
}

// ---------------------------------------------------------------------------
// Housekeeping / startup
// ---------------------------------------------------------------------------

function hasRunningTasks(poolKey) {
  for (const task of tasks.values()) {
    if (taskActive(task) && (task.endpoint?.poolKey === poolKey || task.resources.some((endpoint) => endpoint.poolKey === poolKey))) return true;
  }
  return false;
}

setInterval(() => {
  const now = Date.now();
  for (const [sessionId, session] of httpSessions) {
    if (now - session.lastUsedAt > IDLE_TIMEOUT_MS) {
      httpSessions.delete(sessionId);
      // Endpoint pools outlive individual HTTP sessions while tasks need them.
    }
  }
  for (const [poolKey, entry] of pool) {
    if (now - entry.lastUsedAt > IDLE_TIMEOUT_MS && !hasRunningTasks(poolKey)) {
      log("INFO", "closing idle SSH connection", { server: entry.name });
      closePoolEntry(poolKey);
    }
  }
  for (const [taskId, task] of tasks) {
    if (!taskActive(task) && !task.cleanupPending && task.finishedAt && now - task.finishedAt > FINISHED_TASK_TTL_MS) {
      tasks.delete(taskId);
    }
  }
}, 60000).unref();

if (SERVERS_FILE) {
  const watchDir = path.dirname(SERVERS_FILE);
  let debounce = null;
  try {
    fs.watch(watchDir, () => {
      if (debounce) clearTimeout(debounce);
      debounce = setTimeout(() => {
        debounce = null;
        log("INFO", "config directory changed; closing SSH connections");
        closeAllConnections();
      }, 250);
    });
  } catch (error) {
    log("WARN", "cannot watch config directory", { dir: watchDir, error: error.message });
  }
}

process.on("unhandledRejection", (reason) => {
  log("ERROR", "unhandled rejection", { error: reason instanceof Error ? reason.message : String(reason) });
});

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((error) => {
    log("ERROR", "request failed", { error: error.message });
    try {
      sendJson(res, 500, jsonRpcError(null, -32603, "internal error"));
    } catch {}
  });
});

server.listen(PORT, HOST, () => {
  log("INFO", "ssh-mcp-gateway listening", { host: HOST, port: PORT, path: ENDPOINT_PATH });
  if (!SERVERS_FILE) log("WARN", "SSH_MCP_CONFIG_FILE is not set; no servers are configured");
});

function shutdown(signal) {
  log("INFO", `received ${signal}, shutting down`);
  try {
    server.close();
  } catch {}
  closeAllConnections();
  process.exit(0);
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
