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
  <strong>自托管的 Linux 多机安全事件监控与关联分析平台</strong><br>
  集中采集、关联分析并告警多台服务器的登录、提权、端口与容器事件。
</p>

<p align="center">
  <a href="#快速开始">快速开始</a>　·　
  <a href="#功能概览">功能概览</a>　·　
  <a href="#手动部署">手动部署</a>　·　
  <a href="#更新与日常运维">更新与运维</a>　·　
  <a href="#账号救援">账号救援</a>　·　
  <a href="#工作原理">工作原理</a>
</p>

SecWatch 是面向 Debian / Ubuntu 服务器的自托管安全看板。各被控服务器运行轻量 Agent，主动上报登录、提权、端口、容器等安全事件；主控端 Hub 以单容器形式提供存储、关联分析与告警推送。告警可在浏览器或 Telegram 中查看与处置，**看板无需持有服务器 SSH 密钥**。

| 组件 | 部署位置 | 职责 |
| :--- | :--- | :--- |
| **主控端 Hub** | 一台运行 Docker 的 Linux 服务器 | 提供看板界面，存储与分析事件，推送告警 |
| **被控端 Agent** | 每台受监控的 Debian / Ubuntu 服务器 | 采集安全事件，经 HTTPS 上报至 Hub |

> [!TIP]
> 已部署 SecWatch 的用户无需重新安装，请参阅[更新与日常运维](#更新与日常运维)，并保留现有的 `.env` 与 `data/`。

<a name="快速部署"></a>

## 快速开始

部署分为三步：安装主控端 Hub、登录看板、接入被控服务器。以下为一键安装方式（测试版），支持 AMD64 / ARM64。如需自行管理 Compose 文件与反向代理，请参阅[手动部署](#手动部署)。

### 安装主控端

**前置条件**

- 一台 Debian / Ubuntu 服务器，具备 root 权限，已安装 `curl` 与 Python 3.8+。
- 一个域名，其 A 记录（IPv4）指向该服务器公网 IP；使用 Cloudflare 时设为「仅 DNS」。
- 本机 TCP 80、443 端口空闲，且已在云安全组或防火墙中对公网放行（安装器不修改防火墙配置）。

> [!NOTE]
> **IP 归属地查询默认开启。** Hub 会按需将登录、访客及安全事件来源的公网 IP 发送至 `ipwho.is` 查询。如需在首次启动前关闭，请将下方命令末尾的 `./install-hub` 替换为 `./install-hub --no-geoip`。

在主控服务器上以 root 身份进入一个空目录，执行：

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub
```

下载或授权任一步骤失败时，命令将立即终止。

按向导输入域名，选择 **独立 Caddy** 模式，核对安装计划后输入 `yes` 确认。若系统未安装 Docker，向导将自动安装 Docker 与 Compose 并启动 Hub，由 Caddy 自动申请和续期 HTTPS 证书。若已安装 Docker 但缺少 Compose 插件，向导将中止，请补齐后重新运行。

| 安装结果 | 后续操作 |
| :--- | :--- |
| **已就绪** | 继续[登录看板](#登录看板) |
| **待配置** | 检查域名解析、证书与反向代理后，在同一目录执行 `./install-hub --check`；安装时指定过 `--dir` 的，复查时须带相同参数 |

已部署 Nginx、Caddy 或 Nginx Proxy Manager（NPM）的环境，可在向导中选择对应模式，安装器仅生成接入说明，不改动现有站点。六种部署模式、只读预检与故障恢复详见[主控端安装指南](docs/安装主控端.md)。

> [!NOTE]
> 一键安装目前为测试版：已在预装 Docker 的 Ubuntu 环境中验证 nginx 模式安装及 `--check` 容器健康检查（DNS 与 HTTPS 为模拟环境）；在全新系统上自动安装 Docker 及签发公网证书的流程尚未验证。

### 登录看板

1. 在主控服务器的 root 终端中读取初始密码，请勿在共享屏幕或会被记录的终端中操作。以下为默认安装路径，指定过 `--dir` 时请相应替换。

   ```bash
   cat /opt/secwatch-hub/data/secwatch.db.initial-password
   ```

2. 通过浏览器访问 HTTPS 域名，以用户名 `admin` 登录。
3. 登录后立即修改密码并删除初始密码文件；建议启用两步验证，并离线保存仅显示一次的恢复码。

<a name="接入第一台被控端-agent"></a>

### 接入第一台服务器

被控服务器需具备 Python 3.8+ 与 systemd。

1. 在看板中进入 **节点与系统设置 → 服务器节点**，创建节点。
2. 在被控服务器上执行页面生成的安装命令。
3. 返回看板，确认节点在线、Agent 版本正确且采集器状态正常；如有采集器显示不可用，请根据对应的数据源与权限提示排查。

> [!IMPORTANT]
> 节点密钥仅显示一次，请勿将安装命令粘贴至公开工单或聊天记录。

<details>
<summary><strong>手动安装 Agent 与可选采集参数</strong></summary>

将 [secwatch-agent/](secwatch-agent/) 下的四个文件置于目标服务器的同一目录，并在该目录执行以下命令。将 `sec.example.com` 替换为主控域名、`edge-01` 替换为节点名称，按提示输入节点密钥。

```bash
sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name edge-01
```

| 参数 | 用途 |
| :--- | :--- |
| `--critical-ports tcp/22,tcp/443` | 监控关键监听端口的停止与恢复 |
| `--watch-services`、`--watch-ports` | 追加需观察活跃访客的服务进程或本地端口 |
| `--web-logs`、`--frp-logs` | 指定 Web 或 FRP 日志来源 |
| `--net-iface` | 指定流量统计网卡 |

**活跃访客按监听进程名匹配。** Agent 默认识别 `xray`、`sing-box`、`v2ray`、`frps`、`hysteria`、`hysteria2`、`tuic`、`trojan`、`realm`、`gost`、`snell-server`、`ssserver`、`ss-server`、`go-shadowsocks2`、`trojan-go`、`tuic-server`、`brook`、`anytls-server`、`shadow-tls`、`danted` 和 `3proxy`。

`/etc/secwatch-agent/agent.env` 中的 `SECWATCH_WATCH_SERVICES` 默认留空。需要扩展时，按 `ss -lntup` 显示的进程名填写，例如 `SECWATCH_WATCH_SERVICES="myproxy,custom-proxy"`，重启 Agent 后生效。自定义项与内置名单合并去重。

对于 Docker Bridge 容器，Agent 结合已发布的端口映射与本机 `/proc` 中的套接字归属识别服务。进程匹配且确实监听时，系统诊断显示服务名和 Docker 标记。仅统计容器中可见的持续公网 TCP 连接，无法从转发后的本机地址还原原始访客。UDP 仅识别监听。Host 模式沿用宿主机采集。

诊断与访客列表不展示监听端口。同一节点、服务和来源 IP 的多端口连接合并计数，安全事件仍保留排障所需的端口信息。

默认名单不含 `caddy`、`nginx`、`haproxy` 和 `naive`。若代理和网站使用同一进程的不同端口，建议只用 `--watch-ports` 追加代理专用端口。访客统计依赖系统可见的已建立连接，可能无法完整统计 UDP 访客。停听告警需另配 `--critical-ports`。

默认通过 HTTPS 传输。`--allow-http` 将允许明文传输，节点密钥与上报内容将失去 TLS 保护。

</details>

<a name="看板能回答什么"></a>

## 功能概览

| 能力 | 覆盖内容 |
| :--- | :--- |
| **系统变更审计** | SSH 认证、`sudo` / `su` 提权、账号变更、关键文件与 systemd 定时器变更、可疑进程 |
| **端口监听监控** | 新增监听端口；关键端口连续两轮缺失及恢复记录 |
| **容器异常诊断** | 退出码、`OOMKilled`、重启次数变化与错误分类；特权容器与宿主机根目录挂载检查 |
| **代理服务访客** | Xray、sing-box、v2ray、frps 等服务的活跃连接来源；FRP 日志异常；月流量配额预警 |
| **采集健康度** | 节点心跳、采集器健康状态、权限不足、日志缺失、游标重置与采集缺口，用于区分“无告警”与“未采集” |

<a name="事件调查"></a>

### 事件调查示例

以一条 SSH 登录成功通知为例：仅凭单条记录，难以区分正常运维与密码被猜中。SecWatch 支持以来源 IP 为线索展开调查：

1. **回溯前序事件**：在事件详情中核对时间、主机、账号与认证方式。Hub 结合本批日志顺序与过去 15 分钟的失败记录，将达到关联阈值的登录升级为严重告警。
2. **评估影响范围**：在「跨节点异常 IP 聚合」中选择该 IP，查看其在其他节点的关联事件，支持导出 TXT 或 CSV。
3. **核实与处置**：复制详情页提供的排查命令至对应主机核实，确认后在看板中标记为已处理或忽略，或为指定节点和规则添加白名单。

> 标记已处理仅更新告警记录。SecWatch 不会自动封禁 IP，也不会在节点上执行看板中的命令。

## 手动部署

适用于需要自行管理 Compose 文件与反向代理配置的场景。前置条件：

- 一台已安装 Docker 与 Compose 插件的 Linux 主机（AMD64 / ARM64）
- 一个浏览器与各节点均可访问的 HTTPS 域名
- 具备 Docker 与数据目录管理权限的账号

**1. 准备目录与配置**

在主控服务器上执行：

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

**2. 配置隐私与监听参数**

如不希望向外部服务查询公网 IP 归属地，请在首次启动前于 `.env` 中设置 `SECWATCH_GEOIP_ENABLED=false`。

[配置模板](secwatch-hub/.env.example)默认监听 `0.0.0.0:8780` 并启用安全 Cookie，建议浏览器与 Agent 统一经 HTTPS 访问。

| 部署方式 | 推荐配置 |
| :--- | :--- |
| 同机反向代理（宿主进程） | 设置 `SECWATCH_BIND_ADDR=127.0.0.1`，参考 [Caddy 配置](secwatch-hub/Caddyfile.example) |
| 独立主机反向代理 | 绑定 Hub 的内网或隧道地址，防火墙仅放行反代主机；参考 [Nginx Proxy Manager 配置](secwatch-hub/npm-advanced.conf.example)关闭 SSE 缓冲 |
| 无反向代理直连 | 设置 `SECWATCH_TRUST_PROXY=false` 以忽略转发头；请勿将明文管理端口暴露至公网 |

使用反向代理时，保持 `SECWATCH_TRUST_PROXY=true`，并将 `SECWATCH_TRUSTED_PROXIES` 明确设为 **Hub 实际观测到的反代来源 IP 或网段**（容器网络下可能与宿主机监听地址不同）。

**3. 启动与登录**

```bash
docker compose config --quiet
docker compose pull
docker compose up -d
docker compose ps
```

通过 HTTPS 域名访问看板，默认管理员账号为 `admin`。`SECWATCH_ADMIN_PASS` 仅在首次建库时生效；未设置时，可在主控服务器的私有终端读取自动生成的初始密码：

```bash
sudo cat ./data/secwatch.db.initial-password
```

登录后修改密码并删除初始密码文件，建议启用两步验证并离线保存恢复码。随后按[接入第一台服务器](#接入第一台服务器)添加节点。

### 临时只读体验

管理员进入「节点与系统设置 → 账号安全 → 体验账号管理」，创建带有效期的体验账号。可以手动指定密码或留空自动生成，生成的密码仅显示一次。体验者从同一个看板地址登录，无需调整环境变量或重启服务。

体验账号进入完整只读看板，可查看节点名称、事件详情、今日流量、系统诊断和规则库，也可分析及导出跨节点异常 IP。看板登录成功和失败告警事件不对体验账号展示。节点 IP 隐藏，活跃服务访客 IP 部分打码。事件中的攻击来源 IP、日志和主机信息可能包含敏感内容，请仅向可信人员开放。管理员可随时延期、禁用、启用或删除账号，并查看登录来源与管理记录。到期或禁用后原会话失效，续期不会恢复已失效的会话。

<a name="日常运维"></a>

## 更新与日常运维

**升级顺序：先升级 Hub，确认看板正常后再逐台升级 Agent。** 升级前请备份 `.env` 与完整的 `./data/` 目录；以文件复制方式备份 SQLite 时，须先停止服务再复制整个目录。

主控端命令均在 Compose 目录执行：一键安装默认为 `/opt/secwatch-hub`（或 `--dir` 指定的目录），手动部署为自建的 `secwatch-hub` 目录。

> [!NOTE]
> 一键安装的默认 Compose 项目名为 `secwatch-hub`。若安装时指定了 `--project-name`，或安装目录名与项目名不一致，执行本节及[账号救援](#账号救援)中的 `docker compose` 命令时须附加 `-p <项目名>`，例如 `docker compose -p secwatch-hub ps`。

| 操作 | 主控端 | 被控端 |
| :--- | :--- | :--- |
| 查看状态 | `docker compose ps` | `sudo systemctl status secwatch-agent` |
| 查看日志 | `docker compose logs --tail=100 secwatch-hub` | `sudo journalctl -u secwatch-agent -n 100 --no-pager` |
| 更新 | `docker compose pull && docker compose up -d` | `sudo secwatch-update` |
| 暂停 | `docker compose stop` | `sudo systemctl stop secwatch-agent` |
| 恢复 | `docker compose start` | `sudo systemctl start secwatch-agent` |

**镜像版本**：手动部署的 [Compose 模板](secwatch-hub/docker-compose.yml)默认使用 `ghcr.io/ohbaby30/secwatch-hub:latest`；一键安装使用固定版本标签，升级时须先将安装目录中 `docker-compose.yml` 的镜像标签改为[发布页](https://github.com/ohbaby30/secwatch/releases)对应版本，再执行上表的更新命令。

**状态复查**：一键安装的实例可在 `install-hub` 所在目录执行 `./install-hub --check` 进行只读复查；自定义安装目录时须附加相同的 `--dir`，例如 `./install-hub --check --dir /srv/secwatch-hub`。

> [!WARNING]
> 卸载 Agent 将删除本机配置、离线队列与备份。确认数据不再需要后，方可在安装器所在目录执行 `sudo bash ./install-agent.sh --uninstall`。

### 旧版 Agent 更新与版本回退

以下被控端命令在 root 会话中执行。

- **旧版更新器**　当前 `secwatch-update` 会先检查自身更新。旧版若只支持手动自更新，执行 `secwatch-update --update-self && secwatch-update`。若无此选项，先备份 `/etc/secwatch-agent/agent.env`，再按[接入步骤](#接入第一台服务器)使用新版安装器和原节点参数重装。
- **主控端回退**　在 Compose 目录将 `docker-compose.yml` 的 Hub 镜像改为升级前的确切版本标签。若旧版兼容当前数据库，执行 `docker compose up -d`。若需恢复数据库，先执行 `docker compose down`，另存当前数据，再从升级前备份恢复完整的 `./data/`，核对 `.env` 和目录权限后执行 `docker compose up -d`。恢复备份会回到备份时点。
- **被控端回退**　更新后首次就绪检查失败时，更新器会尝试自动回退。手动回退前确认备份对应目标版本。使用默认状态目录时执行 `install -m 0755 /var/lib/secwatch-agent/secwatch_agent.py.bak /opt/secwatch-agent/secwatch_agent.py && systemctl restart secwatch-agent`。自定义了 `SECWATCH_STATE_DIR` 时从对应目录取备份。

回退后按上表检查服务状态和日志，并在看板确认版本和节点上报。

### 通知与数据保留

- **Telegram**：采用出站长轮询，支持通过 `/status`、`/pending` 查询运行状态与待处理事件。群聊默认仅开放查询，开放处置权限前须配置允许的用户 ID。
- **Webhook**：与 Telegram 独立重试。默认禁止私网地址，可通过 `SECWATCH_ALLOW_PRIVATE_WEBHOOK=1` 开启；回环、链路本地及云元数据等受限地址始终拒绝。
- **数据保留**：高危及严重事件默认保留 30 天，中危 14 天，信息类 7 天。
- **IP 归属地**：默认经 `ipwho.is` 查询公网 IP，结果本地缓存 30 天。已有实例的调整方法见 [GeoIP 隐私与关闭方法](docs/安装主控端.md#geoip-隐私与关闭方法)。

## 账号救援

| 场景 | 处理方式 |
| :--- | :--- |
| 丢失验证器，但保留恢复码 | 在登录页选择「改用恢复码」，输入密码与一次性恢复码，按提示重新绑定验证器并保存新恢复码 |
| 验证器与恢复码均丢失 | 在 Hub 宿主机签发紧急恢复码（命令见下），再按恢复码流程登录 |
| 登录失败次数过多 | 先确认受限范围：用户名、全局与单 IP 限流相互独立，单 IP 锁定须等待到期解除 |

<details>
<summary><strong>宿主机救援命令</strong> · 仅限具备管理权限的运维人员</summary>

在 Hub 的 Compose 目录按需执行，并将 `admin` 替换为实际账号。命令以容器用户 `10001` 运行，避免生成属主为 root 的 SQLite 辅助文件。

**签发一次性紧急恢复码**（立即吊销该账号现有会话，两步验证保持启用）

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli issue-recovery-code --username admin
```

**重置指定用户的失败计数**

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --username admin
```

**重置全局失败计数**

```bash
docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --global
```

两种解锁操作均保留原有审计记录并新增一条 `HUB-900` 事件，不影响单 IP 限流。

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

- **节点采集**：Agent 仅依赖 Python 3.8+ 标准库。常规 systemd 环境下默认限制 `CPUQuota=10%`、`MemoryMax=80M`，安装器会针对 LXC 等环境调整沙箱配置。
- **断网补报**：Agent 内置 5 MiB 本地持久化队列，空间不足时优先保留高危与严重事件；Hub 按事件标识去重，支持 30 天内重投。
- **存储与查询**：Hub 基于 Python 3.11 标准库与 SQLite WAL。跨节点分析使用独立只读连接，并设有并发与时长上限。前端不依赖外部 CDN，支持浅色、深色及跟随系统主题。
- **更新信任模型**：执行更新时，Agent 从 Hub 的鉴权端点拉取文件，经 SHA-256 与语法校验后原子替换；启动就绪检查失败时，更新器将尝试回滚。校验值与文件来自同一 Hub，暂不提供独立的离线签名。

## 安全漏洞

如发现疑似漏洞，请通过[私密报告](https://github.com/ohbaby30/secwatch/security/advisories/new)提交，切勿在公开 Issue 或 PR 中披露细节。详见[安全报告指南](SECURITY.md)。报告漏洞无需签署 CLA。

## 参与贡献

欢迎提交问题报告与改进建议，无需签署协议。外部贡献者提交代码、文档或其他作品前，请先阅读[贡献指南](CONTRIBUTING.md)与[个人贡献者许可协议（CLA 1.1）](CLA.md)。贡献者保留其依法享有的著作权；确认 CLA 后，项目方可在授权范围内再许可，并将贡献用于闭源或收费版本。

## 许可证

Copyright (c) 2026 ohbaby30

本项目采用 **GNU Affero General Public License v3.0 only**（SPDX：`AGPL-3.0-only`）开源，完整协议见 [LICENSE](LICENSE)。已发布的 `v3.0.7` 至 `v3.0.14` 版本继续适用其发布时的 MIT 许可证；更早版本的许可不予推定。

SecWatch 目前以开源项目形式免费提供，个人及企业均可在遵守 AGPL-3.0-only 许可证的前提下使用。项目暂未开放独立的商业授权、闭源集成授权及付费服务；未来如有相关计划，将通过官方仓库另行公布。当前安排不构成永久免费的承诺，也不限制 AGPL-3.0-only 已赋予用户的权利。

[Hub 源码](secwatch-hub/) · [Agent 源码](secwatch-agent/) · [回归测试](tests/) · [构建流程](.github/workflows/docker-publish.yml) · [AGPL-3.0-only 许可证](LICENSE)
