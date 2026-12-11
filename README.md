# ssh-mcp-server

基于 Streamable HTTP 的 SSH MCP 网关服务（源码提取整理自 `dahetao/ssh-mcp-server` 镜像）。

## 功能特性

- **SSH 连接池**：按服务器名称复用连接，自动连接、透明重连与空闲回收，支持密码、私钥（含 passphrase）与 SOCKS5 代理。
- **tmux 持久化任务**：`Bash` 命令在远端 `tmux` 中运行，日志、退出码与读取偏移保存在目标主机的 `/tmp/.mcp`，支持前台等待超时后自动转后台任务，并通过 `TaskOutput` 增量拉取输出、`TaskStop` 终止任务。
- **安全文件读写与编辑**：`Read`、`Write`、`Edit` 通过 SFTP / 单次 SSH 校验流程读写 UTF-8 文件，保持原有文件属性并避免并发写覆盖。
- **跨主机断点续传文件传输**：`file` 工具基于 `rsync` 实现目录/文件复制，自动探测 push/pull 双向连通性、自动创建目标父目录、可选 MD5 校验，并支持通过请求头注入会话级 `local` 端点。
- **动态配置管理**：`server-config` 工具支持读写和删除扁平格式的 SSH 服务器配置文件，并在配置目录变更时自动刷新连接池。
- **客户端适配**：支持 `Hermes` 请求头（如 `Hermes: Codex`）自动适配工具 schema。

## MCP 工具列表

| 工具名 | 说明 |
| --- | --- |
| `Bash` | 在指定 SSH 服务器上执行 Shell 命令（保留工作目录，长任务自动转后台并返回 `task_id`） |
| `TaskOutput` | 增量读取后台任务输出，支持阻塞等待或非阻塞轮询 |
| `TaskStop` | 终止准备中或运行中的后台任务 |
| `Read` | 按行号读取远端 UTF-8 文本文件（单次最多 2000 行） |
| `Edit` | 精确替换远端文本文件中的字符串 |
| `Write` | 创建或覆写远端 UTF-8 文本文件 |
| `file` | 使用 `rsync` 在服务器之间复制文件/目录（支持 `verify_md5`、`delete`、`compress`、`bwlimit`、`includes`/`excludes`） |
| `server-config` | 读取、写入或删除 `SSH_MCP_CONFIG_FILE` 中的服务器配置 |

## 目录结构

```text
.
├── Dockerfile
├── docker-compose.yml
├── package.json
├── config/
│   └── servers.conf.example
└── scripts/
    ├── streamable-http-bridge.js         # MCP Streamable HTTP 服务主入口
    ├── hermes-adapter.js                 # Hermes 客户端工具 schema 适配器
    ├── timeout-regression-test.js        # 连接与命令超时回归测试
    ├── file-md5-regression-test.js       # rsync MD5 校验回归测试
    ├── file-directory-regression-test.js # rsync 目录与路径回归测试
    └── http-smoke-test.js                # 端到端 HTTP MCP 冒烟测试
```

## 快速开始

### 1. 准备服务器配置

参考 [config/servers.conf.example](config/servers.conf.example) 创建 `config/servers.conf`，多个服务器之间使用 `---` 分隔：

```ini
name=prod-1
host=192.168.1.10
port=22
username=root
password=your-password

---

name=prod-2
host=192.168.1.20
port=22
username=ubuntu
privatekey=/config/keys/prod-2.pem
# socksproxy=socks5://127.0.0.1:1080
```

### 2. 本地运行（Node.js >= 22）

```bash
npm install
SSH_MCP_CONFIG_FILE=./config/servers.conf npm start
```

### 3. Docker 运行

```bash
docker compose up -d --build
```

或直接使用 `docker build` / `docker run`：

```bash
docker build -t ssh-mcp-server .
docker run -d --name ssh-mcp-server \
  -p 18080:18080 \
  -e SSH_MCP_CONFIG_FILE=/config/servers.conf \
  -e MCP_HTTP_AUTH_TOKEN=your-secret-token \
  -v "$(pwd)/config:/config" \
  ssh-mcp-server
```

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `MCP_HTTP_HOST` | `0.0.0.0` | HTTP 监听地址 |
| `MCP_HTTP_PORT` | `18080` | HTTP 监听端口 |
| `MCP_HTTP_PATH` | `/mcp` | MCP Streamable HTTP 路径 |
| `MCP_HTTP_AUTH_TOKEN` | 空 | Bearer Token 鉴权密钥（留空则不校验） |
| `MCP_HTTP_ALLOWED_ORIGINS` | 空 | 允许的 `Origin` 白名单，逗号分隔 |
| `MCP_HTTP_IDLE_TIMEOUT_MS` | `1800000` | 会话与空闲 SSH 连接超时时间（ms） |
| `SSH_MCP_CONFIG_FILE` | 空 | 扁平格式服务器配置文件路径 |
| `SSH_MCP_KEYS_DIR` | `<config目录>/keys` | `server-config` 写入原始私钥时的存放目录 |
| `SSH_MCP_TASK_TTL_MS` | `86400000` | 已完成任务元数据的内存保留时间（ms） |
| `SSH_MCP_FILE_RSYNC_RETRY_LIMIT` | `20` | `file` 传输 rsync 最大重试次数 |
| `SSH_MCP_FILE_RSYNC_RETRY_DELAY_SECONDS` | `5` | rsync 重试间隔（秒） |
| `SSH_MCP_FILE_RSYNC_TIMEOUT_SECONDS` | `300` | rsync I/O 超时（秒） |
| `SSH_MCP_FILE_RSYNC_CONNECT_TIMEOUT_SECONDS` | `30` | rsync SSH 连接超时（秒） |
| `SSH_MCP_FILE_INITIAL_WAIT_MS` | `15000` | `file` 传输初始前台等待时间（ms） |
| `SSH_MCP_FILE_PREPARATION_TIMEOUT_MS` | `300000` | 依赖准备阶段超时（ms） |
| `SSH_MCP_FILE_AUTO_INSTALL_DEPENDENCIES` | `true` | 设为 `false` 时禁用远端自动安装 `rsync`/`tmux` 等依赖 |

### 会话级 `local` 端点请求头

在 `initialize` 请求中附带以下 HTTP Header，可在当前 MCP 会话中注册 `local` 端点供 `file` 等工具使用：

- `SSH-Local-Host`（必填）
- `SSH-Local-User`（必填）
- `SSH-Local-Port`（可选，默认 `22`）
- `SSH-Local-Password` 或 `SSH-Local-Key`（二选一）
- `SSH-Local-Passphrase`（可选，配合私钥使用）

## 测试

运行本地回归测试（无需真实 SSH 目标）：

```bash
npm test
```

针对运行中的服务执行 HTTP 冒烟测试：

```bash
node scripts/http-smoke-test.js http://127.0.0.1:18080/mcp "<token>" "<primary-server>"
```
