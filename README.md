<p align="center">
  <img src="docs/cover.svg" width="100%" alt="SecWatch · Linux 多机安全看板">
</p>

<p align="center">
  <a href="https://github.com/ohbaby30/secwatch/releases/latest"><img alt="最新正式版" src="https://img.shields.io/github/v/release/ohbaby30/secwatch?label=Release&amp;color=087f8c&amp;style=flat-square"></a>
  <a href="https://github.com/ohbaby30/secwatch/actions/workflows/docker-publish.yml"><img alt="镜像构建状态" src="https://img.shields.io/github/actions/workflow/status/ohbaby30/secwatch/docker-publish.yml?branch=main&amp;label=Build&amp;style=flat-square"></a>
  <a href="https://github.com/ohbaby30/secwatch/pkgs/container/secwatch-hub"><img alt="Linux AMD64 和 ARM64" src="https://img.shields.io/badge/Linux-AMD64%20%2F%20ARM64-2563eb?style=flat-square"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-only 许可证" src="https://img.shields.io/badge/License-AGPL--3.0--only-475569?style=flat-square"></a>
</p>

<h1 align="center">SecWatch · 多机安全看板</h1>

<p align="center">
  <strong>一个 IP 试过哪些主机？哪一次登录成功了？</strong><br>
  在一张看板上追踪多台 Linux 服务器的安全事件。
</p>

<p align="center">
  <a href="#快速开始">快速开始</a>　·　
  <a href="#看板能回答什么">看板能回答什么</a>　·　
  <a href="#手动部署">手动部署</a>　·　
  <a href="#更新与日常运维">更新与运维</a>　·　
  <a href="#账号救援">账号救援</a>　·　
  <a href="#工作原理">工作原理</a>
</p>

SecWatch 是一款自托管的安全看板，面向 Debian 和 Ubuntu 服务器。每台被监控的服务器运行一个轻量 Agent，主动上报登录、提权、端口、容器等安全事件；主控端 Hub 在一个容器里完成存储、关联分析和告警推送。你可以在浏览器或 Telegram 中查看和处理告警，**无需把服务器的 SSH 密钥交给看板**。

| 组成 | 装在哪里 | 做什么 |
| :--- | :--- | :--- |
| **主控端 Hub** | 一台运行 Docker 的 Linux 服务器 | 提供看板网页，存储与分析事件，推送告警 |
| **被控端 Agent** | 每台要监控的 Debian / Ubuntu 服务器 | 采集安全事件，通过 HTTPS 上报给 Hub |

> [!TIP]
> 已经在运行 SecWatch？无需重新安装，直接看[更新与日常运维](#更新与日常运维)，保留原有的 `.env` 和 `data/`。

<a name="快速部署"></a>

## 快速开始

三步上手：**在主控服务器安装 Hub → 浏览器登录 → 接入第一台服务器**。下面是最短路径（一键安装，测试版），支持 AMD64 / ARM64。想自己管理 Compose 文件和反向代理，请看[手动部署](#手动部署)。

### 安装主控端

**开始前请确认：**

- 一台 Debian / Ubuntu 服务器作为主控端，可以使用 root，已安装 `curl` 和 Python 3.8+。
- 一个域名，其 A 记录（IPv4）指向这台服务器的公网 IP。使用 Cloudflare 时选择「仅 DNS」。
- 本机 TCP 80、443 端口未被占用，且云安全组或防火墙已对公网放行。安装器不会修改防火墙。

> [!NOTE]
> **IP 归属地查询默认开启。** Hub 会按需把登录、访客和安全事件来源的公网 IP 发给 `ipwho.is`。如需在首次启动前关闭，请把下方命令末尾的 `./install-hub` 改成 `./install-hub --no-geoip`。

在**主控服务器**的 root 会话中进入一个空目录，运行：

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub
```

下载或赋予执行权限任一步失败都会停止，不会继续执行。

按向导输入域名，选择 **独立 Caddy**，核对安装计划后输入 `yes`。缺少 Docker 时，向导会安装 Docker 和 Compose，随后启动 Hub，由 Caddy 自动申请并续期 HTTPS 证书。如果已有 Docker 但缺少 Compose 插件，向导会停止，请先补齐插件再运行。

| 结束时显示 | 下一步 |
| :--- | :--- |
| **已就绪** | 继续[登录看板](#登录看板) |
| **待配置** | 检查域名解析、证书和反代后，在同一目录运行 `./install-hub --check`。安装时用过 `--dir` 的，复查时带上同样的参数 |

已有 Nginx、Caddy 或 Nginx Proxy Manager（NPM）时，向导可选择对应模式，只生成接入说明，不改动现有站点。六种部署模式、只读预检和故障恢复，见[主控端安装指南](docs/安装主控端.md)。

> [!NOTE]
> 一键安装仍为测试版。目前已在预装 Docker 的临时 Ubuntu 上实测 nginx 模式安装，`--check` 容器健康检查通过（DNS 与 HTTPS 为模拟环境）；在空白机上自动安装 Docker、签发公网证书尚未实测。

### 登录看板

1. 在主控服务器的 root 私有终端读取初始密码，不要在共享屏幕或会被记录的终端中显示。以下为默认安装目录，自定义过 `--dir` 时请替换路径。

   ```bash
   cat /opt/secwatch-hub/data/secwatch.db.initial-password
   ```

2. 用浏览器打开你的 HTTPS 域名，以用户名 `admin` 登录。
3. 立即修改密码，并删除初始密码文件。建议启用两步验证，把只显示一次的恢复码离线保存。

<a name="接入第一台被控端-agent"></a>

### 接入第一台服务器

要监控的服务器需要 Python 3.8+ 和 systemd。

1. 在看板进入 **节点与系统设置 → 服务器节点**，创建节点。
2. 在**要监控的服务器**上运行页面生成的安装命令。
3. 回到看板，确认节点在线、Agent 版本正确、采集器状态符合预期。若某项显示不可用，先查看对应的数据源与权限提示。

> [!IMPORTANT]
> 节点密钥只显示一次。请勿把安装命令贴到公开工单或聊天记录中。

<details>
<summary><strong>手动安装 Agent 与可选采集参数</strong></summary>

将 [secwatch-agent/](secwatch-agent/) 下的四个文件放到目标服务器的同一目录，在该目录运行下面的命令。`sec.example.com` 换成你的主控域名，`edge-01` 换成节点名称，然后按提示输入节点密钥。

```bash
sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name edge-01
```

| 安装参数 | 用途 |
| :--- | :--- |
| `--critical-ports tcp/22,tcp/443` | 监控关键监听端口的停听与恢复 |
| `--watch-services`、`--watch-ports` | 补充要观察活跃访客的服务进程或本地端口 |
| `--web-logs`、`--frp-logs` | 指定 Web 或 FRP 日志来源 |
| `--net-iface` | 指定流量统计网卡 |

默认使用 HTTPS。`--allow-http` 会显式允许明文传输，节点密钥和上报内容将失去 TLS 保护。

</details>

## 看板能回答什么

| 你关心的问题 | 可查看的证据 |
| :--- | :--- |
| **谁动过系统？** | SSH 认证、`sudo` / `su` 提权、账号变更、关键文件与 systemd 定时器变化、可疑进程 |
| **服务还在监听吗？** | 新增监听端口、关键端口连续两轮缺失及恢复记录 |
| **容器为什么退出？** | 退出码、`OOMKilled`、重启次数变化和错误分类；另可检查特权容器与宿主机根目录挂载 |
| **谁在连接代理服务？** | Xray、sing-box、v2ray、frps 等服务的活跃连接来源，FRP 日志异常和月流量配额预警 |
| **没有告警，还是没采到？** | 节点心跳、采集器健康状态、权限不足、日志缺失、游标重置与采集缺口 |

<a name="事件调查"></a>

### 一次典型的事件调查

你刚收到一条 SSH 登录成功的通知。单看这条记录，很难判断是同事在维护，还是有人刚猜中了密码。在 SecWatch 中，可以沿着同一个来源 IP 查下去：

1. **看登录前发生了什么。** 打开事件详情，核对时间、主机、账号和认证方式。Hub 会结合本批日志顺序和过去 15 分钟的失败记录，把达到关联阈值的登录升级为严重告警。
2. **看还有哪些主机受影响。** 在「跨节点异常 IP 聚合」中选择该来源 IP，查看其他节点的关联事件。需要交接时可导出 TXT 或 CSV。
3. **核实后再处理。** 复制详情页的排查命令，到对应主机上核实。确认后在看板标记已处理、忽略，或为特定节点和规则添加白名单。

> 标记已处理只会更新告警记录。SecWatch 不会替你封禁 IP，也不会在节点上执行看板里的命令。

## 手动部署

使用 Docker Compose 自行部署 Hub，适合需要掌控 Compose 文件和反代配置的用户。需要：

- 一台已安装 Docker 和 Compose 插件的 Linux 主机（AMD64 / ARM64）；
- 一个浏览器和各节点都能访问的 HTTPS 域名；
- 一个有权限管理 Docker 和数据目录的账号。

**第一步：准备目录和配置。** 在主控服务器上执行：

```bash
umask 077
mkdir secwatch-hub && cd secwatch-hub
curl -fL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/docker-compose.yml -o docker-compose.yml
curl -fL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/.env.example -o .env.example
cp -n .env.example .env
chmod 600 .env
sudo install -d -m 700 -o 10001 -g 10001 ./data
vi .env
```

**第二步：在 `.env` 中确认隐私和监听设置。** 如不希望外部查询公网 IP，请在首次启动前设置 `SECWATCH_GEOIP_ENABLED=false`。

[配置模板](secwatch-hub/.env.example)默认绑定 `0.0.0.0:8780`，并启用安全 Cookie。建议浏览器和 Agent 统一通过 HTTPS 访问。

| 部署方式 | 建议配置 |
| :--- | :--- |
| 同机宿主进程反代 | 设置 `SECWATCH_BIND_ADDR=127.0.0.1`，参考 [Caddy 配置](secwatch-hub/Caddyfile.example) |
| 另一台主机运行反代 | 绑定 Hub 的内网或隧道地址，防火墙仅放行反代主机。参考 [Nginx Proxy Manager 配置](secwatch-hub/npm-advanced.conf.example)关闭 SSE 缓冲 |
| 无反代直连 | 设置 `SECWATCH_TRUST_PROXY=false`，忽略转发头。不要把明文管理端口暴露到公网 |

使用反代时，保持 `SECWATCH_TRUST_PROXY=true`，并把 `SECWATCH_TRUSTED_PROXIES` 明确设为 **Hub 实际看到的反代来源 IP 或网段**。容器网络下，这个地址可能与宿主机监听地址不同。

**第三步：启动并登录。**

```bash
docker compose config --quiet
docker compose pull
docker compose up -d
docker compose ps
```

通过配置好的 HTTPS 域名打开看板，默认管理员为 `admin`。`SECWATCH_ADMIN_PASS` 只在首次建库时生效；留空时，在主控服务器的私有终端读取自动生成的初始密码：

```bash
sudo cat ./data/secwatch.db.initial-password
```

登录后修改密码并删除初始密码文件，建议启用两步验证并离线保存恢复码。随后按[接入第一台服务器](#接入第一台服务器)添加节点。

<a name="日常运维"></a>

## 更新与日常运维

**先更新 Hub，确认看板可用后，再逐台更新 Agent。** 更新前备份 `.env` 和完整的 `./data/`。用文件复制备份 SQLite 时，请先停服再复制整个目录。

主控端命令在 Compose 目录执行：一键安装默认为 `/opt/secwatch-hub`（用过 `--dir` 则为该目录），手动部署为你创建的 `secwatch-hub` 目录。

> [!NOTE]
> 一键安装的默认 Compose 项目名为 `secwatch-hub`。如果安装时用过 `--project-name`，或安装目录名与项目名不同，运行下表及救援章节的 `docker compose` 命令时都要加 `-p` 和对应项目名，例如 `docker compose -p secwatch-hub ps`。

| 操作 | 主控端 | 被控端 |
| :--- | :--- | :--- |
| 查看状态 | `docker compose ps` | `sudo systemctl status secwatch-agent` |
| 查看日志 | `docker compose logs --tail=100 secwatch-hub` | `sudo journalctl -u secwatch-agent -n 100 --no-pager` |
| 更新 | `docker compose pull && docker compose up -d` | `sudo secwatch-update` |
| 暂停 | `docker compose stop` | `sudo systemctl stop secwatch-agent` |
| 恢复 | `docker compose start` | `sudo systemctl start secwatch-agent` |

**镜像版本：** 手动部署的 [Compose 模板](secwatch-hub/docker-compose.yml)默认使用 `ghcr.io/ohbaby30/secwatch-hub:latest`；一键安装使用固定版本的镜像。固定版本时，先在安装目录的 `docker-compose.yml` 中改为[发布页](https://github.com/ohbaby30/secwatch/releases)上对应的镜像标签，再执行上表的更新命令。一键安装的实例可随时在 `install-hub` 所在目录运行 `./install-hub --check` 做只读复查；自定义过安装目录时须带上相同的 `--dir`，例如安装在 `/srv/secwatch-hub` 则运行 `./install-hub --check --dir /srv/secwatch-hub`。

> [!WARNING]
> 卸载 Agent 会删除本机配置、离线队列和备份。确认不再需要这些数据后，才在安装器所在目录执行 `sudo bash ./install-agent.sh --uninstall`。

### 通知与数据保留

- **Telegram**：使用出站长轮询，可用 `/status`、`/pending` 查询状态与待处理事件。群聊默认只允许查询，开放处理权限前请配置允许的用户 ID。
- **Webhook**：与 Telegram 独立重试。私网地址默认关闭，需要时设置 `SECWATCH_ALLOW_PRIVATE_WEBHOOK=1`；回环、链路本地和云元数据等受限目标始终被拒绝。
- **数据保留**：默认高危及严重事件 30 天、中危 14 天、信息记录 7 天。
- **IP 归属地**默认通过 `ipwho.is` 查询公网 IP，结果在本机缓存 30 天。已有实例可按[GeoIP 隐私与关闭方法](docs/安装主控端.md#geoip-隐私与关闭方法)调整。

## 账号救援

| 遇到的情况 | 处理方式 |
| :--- | :--- |
| 丢失验证器，但还有恢复码 | 在登录页选择「改用恢复码」，输入密码和一次性恢复码。按提示重新绑定验证器，保存新恢复码后进入看板 |
| 验证器和恢复码都丢失 | 在 Hub 宿主机签发紧急恢复码（见下方命令），再走恢复码登录流程 |
| 登录失败次数过多 | 先确认受限范围。用户名、全局与单 IP 限流各自独立，单 IP 锁定需等待到期 |

<details>
<summary><strong>宿主机救援命令</strong> · 仅供有管理权限的操作员使用</summary>

在 Hub 的 Compose 目录运行，按需选择一条，并把 `admin` 换成实际账号。命令以容器用户 `10001` 执行，避免生成属于 root 的 SQLite 辅助文件。

**签发一次性紧急恢复码**：立即吊销该账号现有会话，两步验证保持开启。

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli issue-recovery-code --username admin
```

**重置指定用户名的失败计数**

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --username admin
```

**重置全局失败计数**

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --global
```

两种解锁都会保留原有审计记录，新增一条 `HUB-900` 事件，单 IP 限流不受影响。

</details>

## 工作原理

```text
Debian / Ubuntu                         Docker Compose
┌──────────────────┐                    ┌──────────────────┐
│  Agent · edge-01 │──┐                 │                  │── SSE ──▶ Web
└──────────────────┘  ├── HTTPS ──────▶ │  Hub + SQLite    │
┌──────────────────┐  │   Bearer Token  │                  │── HTTPS ▶ Telegram
│  Agent · edge-02 │──┘                 │  WAL + Outbox    │── HTTPS ▶ Webhook
└──────────────────┘                    └──────────────────┘
```

- **节点采集**：Agent 只用 Python 3.8+ 标准库。常规 systemd 环境默认设置 `CPUQuota=10%` 与 `MemoryMax=80M`，安装器会针对 LXC 等环境调整沙箱配置。
- **断网补报**：Agent 使用 5 MiB 本地持久化队列，容量紧张时优先保留高危和严重事件。Hub 按事件标识去重，支持 30 天内重投。
- **存储与查询**：Hub 使用 Python 3.11 标准库和 SQLite WAL。跨节点分析通过独立只读连接查询，并设有并发和时间上限。前端不依赖外部 CDN，支持浅色、深色和跟随系统。
- **更新信任**：执行更新命令时，Agent 从 Hub 的受鉴权端点拉取文件，校验 SHA-256 和语法后原子替换；启动就绪检查失败时，更新器会尝试回退。校验值和文件来自同一 Hub，未提供独立的离线签名。

## 安全漏洞

发现疑似漏洞时，请[私密报告](https://github.com/ohbaby30/secwatch/security/advisories/new)，不要在公开 Issue 或 PR 披露细节。参见[安全报告指南](SECURITY.md)。报告漏洞无需签署 CLA。

## 参与贡献

欢迎报告问题或提出建议，无需签署协议。希望提交代码、文档或其他作品的外部贡献者，请先阅读[贡献指南](CONTRIBUTING.md)和[个人贡献者许可协议（CLA 1.1）](CLA.md)。你保留自己依法享有的著作权。确认 CLA 后，项目方可在授权范围内再许可，并将贡献用于闭源或收费版本。

## 许可证

Copyright (c) 2026 ohbaby30

本项目采用 **GNU Affero General Public License v3.0 only**（SPDX：`AGPL-3.0-only`）开源，完整协议见 [LICENSE](LICENSE)。已发布的 `v3.0.7` 至 `v3.0.14` 版本继续适用其发布时的 MIT 许可证；更早版本的许可不予推定。

SecWatch 目前以开源项目形式免费提供，个人及企业均可在遵守 AGPL-3.0-only 许可证的前提下使用。项目暂未开放独立的商业授权、闭源集成授权及付费服务；未来如有相关计划，将通过官方仓库另行公布。当前安排不构成永久免费的承诺，也不限制 AGPL-3.0-only 已赋予用户的权利。

[Hub 源码](secwatch-hub/) · [Agent 源码](secwatch-agent/) · [回归测试](tests/) · [构建流程](.github/workflows/docker-publish.yml) · [AGPL-3.0-only 许可证](LICENSE)
