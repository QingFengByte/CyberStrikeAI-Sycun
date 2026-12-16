# 部署指南

本文说明 CyberStrikeAI 的常见部署方式。生产环境部署前，请先阅读 [安全模型](security-model.md)，确认授权范围、认证、HITL、审计和高风险功能开关。

## 部署前准备

基础依赖：

- Go：用于源码运行或构建二进制。
- Python：部分 MCP 服务或工具脚本需要 Python 运行环境。
- SQLite：默认使用文件型数据库，无需单独服务。
- 安全工具：`tools/` 中的 YAML 只是工具定义，实际命令如 `nmap`、`sqlmap`、`nuclei` 仍需安装到系统 PATH。
- 模型服务：至少配置一个 `ai.channels` 通道；`provider: openai_compatible` 适用于 OpenAI 兼容 API，`provider: claude` 使用 Pi 原生 Claude 组件。

建议目录：

```text
CyberStrikeAI-main/
  config.yaml
  data/
  tools/
  roles/
  skills/
  agents/
  knowledge_base/
```

`data/`、`config.yaml`、自定义 `tools/roles/skills/agents/knowledge_base` 是最重要的持久化内容，升级前应备份。

## 快速启动

仓库提供 `run.sh`，适合本地体验和小规模部署：

```bash
chmod +x run.sh && ./run.sh
```

默认配置中 `server.tls_enabled: true` 且 `tls_auto_self_sign: true`，访问地址通常是：

```text
https://127.0.0.1:8080/
```

自签证书会触发浏览器安全提示，这是本地测试的正常现象。生产环境建议配置真实证书。

自动生成的证书和私钥保存在配置目录下的 `data/tls/self-signed.pem`，后续启动和一键更新都会复用。首次从内存自签版本升级时会生成新的证书。需要轮换时，先停止服务并移走此文件，下次启动会生成新的证书。

`run.sh` 是最常用的启动入口，适合：

- 本机体验。
- 开发调试。
- 小团队临时内网使用。
- 升级后快速验证新版是否能启动。

如果需要长期运行、开机自启、日志托管或进程崩溃自动恢复，建议改用 Docker Compose 或 systemd 托管二进制。

## Docker 部署

仓库内置多阶段 `Dockerfile` 与 `docker-compose.yml`，提供两种镜像档位（均支持 `linux/amd64` 与 `linux/arm64`）：

| 镜像档位 | 预构建镜像标签 / 构建 target | 基础环境与预装范围 | 适用场景 |
| --- | --- | --- | --- |
| **标准轻量版（默认）** | `ghcr.io/sycun/cyberstrikeai:latest`（`--target slim`） | Debian Bookworm Slim + Go 服务 + Node.js 22（Pi 1.10.0）+ Python `venv` + `nmap` / `curl` / `dig` / `nc` / `git` | 体积小、启动快；通过外部 MCP 接入工具或仅用内置/Python 工具 |
| **Kali 工具增强版** | `ghcr.io/sycun/cyberstrikeai:kali`（`--target kali`） | Kali Rolling + 上述平台运行时 + 常见渗透测试 CLI（`nmap`、`sqlmap`、`nuclei`、`ffuf`、`gobuster`、`subfinder`、`httpx-toolkit`、`hydra`、`nikto`、`whatweb`、`radare2` 等） | 开箱即用的容器化安全测试执行环境 |

### 1. 使用 Docker Compose 启动

```bash
cp .env.example .env

# 直接拉取 GHCR 预构建镜像启动（如需 Kali 全量工具版，修改 .env 中 CSAI_IMAGE=ghcr.io/sycun/cyberstrikeai:kali）
docker compose up -d

# 或在本地构建镜像并启动（如需构建 Kali 档位：CSAI_DOCKER_TARGET=kali docker compose up -d --build）
docker compose up -d --build

# 首次启动查看自动生成的初始 admin 密码
docker compose logs -f cyberstrike-ai
```

国内网络环境在本地执行 `--build` 时，可在 `.env` 中取消注释镜像加速源：

```dotenv
GOPROXY=https://goproxy.cn,direct
PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
NPM_REGISTRY=https://registry.npmmirror.com
```

### 2. 数据持久化与目录挂载设计

`docker-compose.yml` 默认将运行数据统一映射到宿主机 `./docker-data/`（可通过 `CSAI_DATA_DIR` 修改）：

- `./docker-data/config -> /app/config`：存放持久化的 `config.yaml`。首次启动若为空，容器入口脚本会自动从 `config.example.yaml` 初始化配置并建立符号链接，**避免单文件 bind mount 在 Web 端原子保存配置（`os.Rename`）时触发 `EBUSY` 错误**。
- `./docker-data/data -> /app/data`：SQLite 数据库（`conversations.db`、`knowledge.db`）、`pi-sessions/` 原生会话记录及 `tls/self-signed.pem` 自签证书。
- `./docker-data/chat_uploads -> /app/chat_uploads`：对话上传附件。
- `./docker-data/knowledge_base -> /app/knowledge_base`：知识库文档（首次启动若挂载为空目录，自动拷入内置示例且不覆盖已有文件）。
- `./docker-data/log -> /app/log` 与 `./docker-data/tmp -> /app/tmp`：诊断日志与任务工作区产物。
- 若你会在 Web 控制台自定义 `roles`、`skills`、`tools`、`agents`，可取消 `docker-compose.yml` 中对应目录挂载的注释；容器首次启动会自动用内置种子文件初始化空目录，并在后续升级中保留你的改动。

### 3. 常见容器运维操作

- **前置 Nginx / Caddy / Traefik 反向代理**：在 `.env` 中设置 `CSAI_BIND_HOST=127.0.0.1` 与 `CYBERSTRIKE_HTTP=true`，由宿主机反向代理统一终结 HTTPS。
- **访问宿主机本地模型或外部 MCP 服务**：`docker-compose.yml` 已配置 `host.docker.internal:host-gateway`，容器内可直接填写 `http://host.docker.internal:11434/v1`（如宿主机 Ollama）等地址。
- **重置内置 `admin` 密码**：
  ```bash
  docker compose exec -it cyberstrike-ai cyberstrike-ai --reset-admin-password
  ```
- **升级容器版本**：容器模式默认禁用容器内拉取源码重编译（保持运行镜像无编译工具链、干净可复现）。升级时直接拉取新镜像或重建即可，数据卷与 `config.yaml` 会自动保留并同步新版本号：
  ```bash
  docker compose pull && docker compose up -d
  ```

## 源码运行

适合开发调试：

```bash
go run ./cmd/server --config config.yaml
```

如果依赖下载较慢，可以先配置 Go 代理：

```bash
go env -w GOPROXY=https://goproxy.cn,direct
```

## 构建二进制

```bash
go build -o cyberstrike-ai ./cmd/server
./cyberstrike-ai --config config.yaml
```

交付二进制时仍需要携带：

- `web/templates/`
- `web/static/`
- `tools/`
- `roles/`
- `skills/`
- `agents/`
- `config.yaml`

## HTTPS

本地测试可以使用自签：

```yaml
server:
  tls_enabled: true
  tls_auto_self_sign: true
```

生产环境建议使用证书文件：

```yaml
server:
  host: 0.0.0.0
  port: 8080
  tls_enabled: true
  tls_cert_path: /etc/letsencrypt/live/example.com/fullchain.pem
  tls_key_path: /etc/letsencrypt/live/example.com/privkey.pem
```

启用 TLS 后，同端口 HTTP 请求默认会 308 跳转到 HTTPS。若前面有反向代理负责 TLS，可以关闭应用内 TLS，在代理层处理 HTTPS。

## 反向代理

Nginx 示例：

```nginx
server {
    listen 443 ssl http2;
    server_name cyberstrike.example.com;

    ssl_certificate /etc/letsencrypt/live/cyberstrike.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/cyberstrike.example.com/privkey.pem;

    client_max_body_size 200m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
    }
}
```

`proxy_buffering off` 对 SSE 流式输出和 WebSocket 终端更友好。

## systemd

示例服务：

```ini
[Unit]
Description=CyberStrikeAI
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/CyberStrikeAI
ExecStart=/opt/CyberStrikeAI/cyberstrike-ai --config /opt/CyberStrikeAI/config.yaml
Restart=on-failure
RestartSec=5
Environment=GIN_MODE=release

[Install]
WantedBy=multi-user.target
```

启用：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cyberstrikeai
sudo journalctl -u cyberstrikeai -f
```

## 数据与备份

重点备份：

- `config.yaml`
- `data/conversations.db`
- `data/secret.key`（或密钥管理器中的 `CSAI_SECRET_KEY`）
- `data/knowledge.db`（配置了独立知识库时）
- `data/pi-sessions/`
- 自定义 `tools/roles/skills/agents/knowledge_base`
- 上传文件目录 `chat_uploads/`

完整备份前先停止所有写入进程，再一起复制配置、整个数据目录、附件和自定义目录。路径以当前配置及实际挂载为准。加密凭据依赖会话数据库同目录的 `secret.key`。如果部署使用 `CSAI_SECRET_KEY`，请在密钥管理器中保留对应版本，恢复时先配置相同的值。

在线备份单个 SQLite 数据库时，使用 SQLite 自带的 `.backup` 生成一致快照。逐个复制活动的数据库及 WAL 文件可能跨越不同的提交。以下示例在默认路径运行，把快照写入一个新建的私有目录。

```bash
backup_dir=$(mktemp -d) &&
sqlite3 -readonly data/conversations.db ".backup '$backup_dir/conversations.db'" &&
sqlite3 "$backup_dir/conversations.db" 'PRAGMA integrity_check;'
```

完整性检查应返回 `ok`。将验证过的快照转存至持久备份位置。独立知识库需要另做快照。多个数据库各自的快照与附件可能对应不同时间点，需要整站一致时使用停写备份。恢复演练应在空目录中进行，用备份配置和原密钥打开历史会话、读取附件并解密一条测试凭据。

## 升级

**优先用平台自带的「一键更新」**（控制台「系统设置 → 一键更新」、`POST /api/system/update/apply`、
或键盘上的 `./cyberstrike-ai -update`）。它从**更新源仓库**（默认官方仓库
`https://github.com/AIPentest/CyberStrikeAI.git`，可一处配置改成自己的二开或镜像）拉取该仓库默认分支的
最新代码：fetch → 快进合并 → `go build` → 原子换二进制（旧的留作 `cyberstrike-ai.prev`），并把
`roles/ skills/ tools/ agents/ knowledge_base/ data/ config.yaml` 等运维者内容先暂存再放回，结果里点名
保留了哪些文件。本地源码有改动、或本地历史与更新源分叉时它会拒绝并说明原因，而不是硬来。
构建失败或本机没有 Go 工具链时源码照样更新、二进制保持原样：欠编译会记在安装目录（`.update-build-pending`）
并被页面标出，装好 go 后再点一次「一键更新」即补编译。
细节见 [开发者指南](developer-guide.md) 的「一键更新」一节。

在 macOS/Linux 上，从配置文件同目录的 `cyberstrike-ai` 启动时，点击「一键更新」后，控制台在构建成功时自动切换到新二进制。
构建期间旧服务继续提供服务；切换时连接会短暂中断，页面在新服务应答后自动刷新并沿用仍然有效的登录会话。
刷新后可以在「一键更新」的「运行中的构建」字段核对当前服务的提交号。
这一步不依赖 systemd 或 launchd；长期部署仍建议用守护进程做开机自启和异常恢复。通过 API 或命令行换过
二进制后，可以在支持自动切换的安装上用控制台的「立即重启服务」启用磁盘上的版本。

更新源是 `config.yaml` `update` 段里的**一个仓库地址**（`repo`），也可以直接在控制台「一键更新」页填写保存：
想跟随官方仓库、自己的二开、别人的二开或镜像，改的都是这一处；不写就是官方仓库。**用 Release 包解压安装、
目录里没有 git 的**，在同一页点「预览并接入」（不配置也能用默认的官方仓库）：预览先列出会被目标版本替换的
文件与会保留的运维者内容，被替换的都会备份在 `.update-backup/<唯一备份目录>/overwritten/`，确认后目录成为可一键
更新的正常安装。

`upgrade.sh` 仍然可用，它现在只是这条实现的薄壳，并按安装形态分两条路：

- **本目录是 git 工作树**：直接调用 `./cyberstrike-ai -update`（还没有二进制时先
  `go build -o cyberstrike-ai ./cmd/server` 再更新；两者都没有就明确报错并说明怎么装 Go）。
  `--check` 只检查不改动，走 `-check-update`。
- **本目录不是 git 工作树**（Release tarball 安装）：才回落到"下载 Release 包 + `rsync --delete`"的老路径。
  此时源码仓库取自 `--repo owner/name` 或环境变量 `GITHUB_REPO`，两者都没给才用内置默认值，
  并且会打一行警告说明代码正从哪个仓库取。`config.yaml`、`data/`、`tools/`、`roles/`、`skills/`、
  `agents/`、`venv/`（`--no-venv` 可关闭）以及回滚点 `.update-backup/`、`.update-state.json`、
  `cyberstrike-ai.prev` 都在 rsync 的保留名单里，不会被 `--delete` 顺手删掉。

推荐流程：

1. 停止服务。
2. 备份 `config.yaml`、`data/` 和自定义目录。
3. 拉取或替换新版代码/二进制。
4. 保留原配置，按新版 `config.yaml` 示例补新增字段。
5. 启动服务，检查登录、模型测试、工具列表、知识库状态。

一键更新只做 3（以及需要时的换二进制），1/2/4/5 仍是运维者的判断：数据库结构变更不会因为二进制换了
就自动兼容。`upgrade.sh` 适合无兼容性问题的快速升级；生产环境仍建议先备份再运行。
Python 依赖方面：`venv/` 由 `run.sh` 自动创建和管理，保留它就不会被升级打掉；用 `--no-venv` 才会删除并由
`run.sh` 重装。

## 回滚

一键更新自带回滚点：`./cyberstrike-ai -update-rollback` 或页面上的回滚按钮，会撤到那次更新前的提交并把
`cyberstrike-ai.prev` 换回原位；它只在"HEAD 仍是那次更新写下的提交"时才执行，之后的工作不会被顺手抹掉。
被暂存过的内容也留在 `.update-backup/<唯一备份目录>/` 里。

除此之外，回滚时同时恢复：

- 上一版本二进制或代码。
- 升级前的 `config.yaml`。
- 升级前的 `data/`。

如果新版已经写入数据库结构变更，单独回滚二进制可能不够，建议整体恢复备份。

## 生产部署决策表

| 场景 | 推荐部署 | 关键配置 | 不建议 |
| --- | --- | --- | --- |
| 单人本机测试 | `./run.sh` + 自签 HTTPS | `tls_auto_self_sign: true` | 暴露公网 |
| 小团队内网 | 二进制 + systemd + 内网 HTTPS | 强密码、审计、备份、限制来源 IP | 所有人共用弱密码 |
| 生产红队平台 | 反向代理 + 独立运行用户 + 日志采集 | 真实证书、反向代理认证、C2 按需启用 | Web 管理面直连公网 |
| 只做知识库/对话 | 关闭 C2，禁用不需要的外部 MCP | `c2.enabled: false` | 默认开启所有高风险模块 |
| 多工具自动化 | 独立工作目录 + HITL + 工具白名单 | `workspace_root_dir`、`hitl`、`monitor` | 让 Agent 拥有全局 Shell 权限且免审批 |

## 运行时文件分层

部署时最容易出问题的是“代码、配置、运行数据混在一起”。建议按下面方式理解：

- 可替换：二进制、`web/`、默认 `tools/roles/skills/agents/docs`。
- 必须保留：`config.yaml`、`data/`、自定义工具/角色/技能/子代理、`knowledge_base/`、`chat_uploads/`。
- `data/pi-sessions/` 是会话数据，应与数据库共同备份，通过对话删除机制清理，不能当作缓存直接删除。临时 workspace、旧 payload 和工具记录按保留策略处理。

升级时如果覆盖整个目录，应先把自定义目录和 `data/` 移出或备份。很多“升级后配置丢了”的问题，本质是把运行态文件当成发布包的一部分覆盖掉。

## 启动后验收清单

启动成功不代表可用，至少做下面检查：

1. 打开 `/`，确认 HTTPS/反向代理没有跳转循环。
2. 登录后访问 `/api/auth/validate`，确认会话可用。
3. 系统设置中执行模型测试。
4. 打开工具列表，确认 `tools/` 被加载，核心工具 schema 正常。
5. 若启用知识库，访问知识库页，确认 `index-status` 正常。
6. 若启用外部 MCP，查看外部 MCP 状态和工具是否出现在对话侧。
7. 若启用 C2，只在授权网络启动一个测试 listener，并确认停止/删除正常。
8. 查看审计页面，确认登录和配置读取有记录。

## 反向代理容易踩的坑

- SSE 被缓冲：表现为 Agent 一直不输出，结束时一次性吐出。关闭 `proxy_buffering`。
- WebSocket 失败：终端或事件流异常。检查 `Upgrade` 和 `Connection` 头。
- HTTPS 混用：应用内 TLS 和 Nginx TLS 同时启用时，`proxy_pass` 协议必须匹配。
- 上传失败：调大 `client_max_body_size`，并检查应用侧上传限制。
- 308 循环：如果应用启用同端口 HTTPS 跳转，而代理又用 HTTP 回源，需要关闭应用 TLS 或改代理回源 HTTPS。

## 源码锚点

- 服务组装和路由：`internal/app/app.go`
- HTTPS 和自签证书：`internal/app/main_server_tls.go`
- HTTP 到 HTTPS 跳转：`internal/app/main_server_http_redirect.go`
- 配置结构和默认值：`internal/config/config.go`
- 配置应用逻辑：`internal/handler/config.go`
