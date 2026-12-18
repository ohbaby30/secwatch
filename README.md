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
  <a href="#事件调查">事件调查</a>　·　
  <a href="#快速部署">快速部署</a>　·　
  <a href="#日常运维">日常运维</a>　·　
  <a href="#账号救援">账号救援</a>　·　
  <a href="#工作原理">工作原理</a>
</p>

SecWatch 是一款为 Debian 和 Ubuntu 服务器设计的自托管安全看板。每台主机上的 Agent 主动上报事件，Hub 在一个容器里完成存储、关联分析和告警推送。你可以从浏览器或 Telegram 处理告警，**无需把服务器的 SSH 密钥交给看板**。

## 事件调查

假设你刚收到一条 SSH 登录成功的通知。单看这条记录，很难判断是同事在维护，还是有人刚刚猜中了密码。打开 SecWatch，可以沿着同一个来源 IP 查下去。

1. **看登录前发生了什么。** 打开事件详情，核对时间、主机、账号和认证方式。Hub 会结合本批日志顺序和过去 15 分钟的失败记录，将达到关联阈值的登录升级为严重告警。
2. **看还有哪些主机受影响。** 在「跨节点异常 IP 聚合」中选择来源 IP，查看其他节点的关联事件。需要交接时，可导出 TXT 或 CSV。
3. **核实后再处理。** 复制详情页的排查命令，到对应主机核实。确认结果后，在看板标记已处理、忽略，或为特定节点和规则添加白名单。

> 标记已处理只会更新告警记录。SecWatch 不会替你封禁 IP，也不会在节点上执行看板里的命令。

### 看板还会告诉你什么

| 你关心的问题 | 可查看的证据 |
| :--- | :--- |
| **谁动过系统？** | SSH 认证、`sudo` / `su` 提权、账号变更、关键文件与 systemd 定时器变化、可疑进程 |
| **服务还在监听吗？** | 新增监听端口、关键端口连续两轮缺失及恢复记录 |
| **容器为什么退出？** | 退出码、`OOMKilled`、重启次数变化和错误分类。另可检查特权容器与宿主机根目录挂载 |
| **谁在连接代理服务？** | Xray、sing-box、v2ray、frps 等服务的活跃连接来源，FRP 日志异常和月流量配额预警 |
| **没有告警，还是没采到？** | 节点心跳、采集器健康状态、权限不足、日志缺失、游标重置与采集缺口 |

## 快速部署

首次安装 Hub 时，选择下面一种方式即可。两种方式都支持 **AMD64 / ARM64**。已有 Hub 请直接看[日常运维](#日常运维)，保留原来的 `.env` 和 `data/`。

### 方式一：一键安装 Hub（测试版）

适合全新的 Debian / Ubuntu 服务器。准备好 Python 3.8+ 和 curl，将域名的 A 记录指向服务器公网 IP。使用 Cloudflare 时选择「仅 DNS」。独立 Caddy 模式需要本机 TCP 80、443 端口空闲且公网可达。

在服务器的空目录中，以 root 身份执行以下命令启动向导。

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x install-hub && ./install-hub
```

输入域名，选择 **独立 Caddy**，核对计划后输入 `yes`。向导会在缺少 Docker 时安装 Docker 和 Compose，启动 Hub 并由 Caddy 自动申请和续期 HTTPS 证书。已有 Docker 但缺少 Compose 插件时，请先补齐插件。

- **已就绪**　按终端提示读取初始密码，使用 HTTPS 域名登录，修改密码后[接入第一台 Agent](#接入第一台被控端-agent)。
- **待配置**　检查域名、证书和反代，回到脚本目录运行 `./install-hub --check`。自定义安装目录时加上原来的 `--dir` 参数。

已有 Nginx、Caddy 或 Nginx Proxy Manager（NPM）时，向导会生成接入说明，保留现有站点配置。详见[六种部署模式、只读预检与故障恢复](docs/安装主控端.md)。

### 方式二：手动安装 Hub（Docker Compose）

准备一台已安装 Docker 和 Compose 插件的 Linux 主机，以及可供浏览器和节点访问的 HTTPS 域名。用有权限管理 Docker 和数据目录的账号在新目录执行。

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

**启动前先确认监听范围。** [配置模板](secwatch-hub/.env.example) 默认绑定 `0.0.0.0:8780`，默认启用安全 Cookie。建议让浏览器和 Agent 统一通过 HTTPS 访问。

| 部署方式 | 建议配置 |
| :--- | :--- |
| 同机宿主进程反代 | 设置 `SECWATCH_BIND_ADDR=127.0.0.1`，参考 [Caddy 配置](secwatch-hub/Caddyfile.example) |
| 另一台主机运行反代 | 绑定 Hub 的内网或隧道地址，防火墙仅放行反代主机。参考 [Nginx Proxy Manager 配置](secwatch-hub/npm-advanced.conf.example) 关闭 SSE 缓冲 |
| 无反代直连 | 设置 `SECWATCH_TRUST_PROXY=false`，忽略转发头。不要将明文管理端口暴露到公网 |

有反代时，保持 `SECWATCH_TRUST_PROXY=true`，将 `SECWATCH_TRUSTED_PROXIES` 明确设为 **Hub 实际看到的反代来源 IP 或网段**。容器网络下该地址可能与宿主机监听地址不同。

#### 启动并登录

```bash
docker compose config --quiet
docker compose pull
docker compose up -d
docker compose ps
```

通过配置好的 HTTPS 域名打开看板。默认管理员为 `admin`，`SECWATCH_ADMIN_PASS` 只在首次建库时生效。若留空，在主控机私有终端读取自动生成的初始密码。

```bash
sudo cat ./data/secwatch.db.initial-password
```

登录后修改密码，清理初始密码文件。建议启用两步验证，并将仅展示一次的恢复码离线保存。

### 接入第一台被控端 Agent

被控端需要 Python 3.8+ 和 systemd。

进入 **节点与系统设置 → 服务器节点**，创建节点。在目标主机执行页面生成的安装命令。节点密钥仅展示一次，请勿把安装命令贴到公开工单或聊天记录中。

回到看板，确认节点在线、Agent 版本正确、采集器状态符合预期。若某项显示不可用，先查看对应的数据源与权限提示。

<details>
<summary><strong>手动安装和可选采集参数</strong></summary>

将 [secwatch-agent/](secwatch-agent/) 下的四个文件放在目标主机的同一目录。替换域名与节点名称，按提示输入节点密钥。

```bash
sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name edge-01
```

| 安装参数 | 用途 |
| :--- | :--- |
| `--critical-ports tcp/22,tcp/443` | 监控关键监听端口的停听与恢复 |
| `--watch-services`、`--watch-ports` | 补充要观察活跃访客的服务进程或本地端口 |
| `--web-logs`、`--frp-logs` | 指定 Web 或 FRP 日志来源 |
| `--net-iface` | 指定流量统计网卡 |

默认使用 HTTPS。安装器的 `--allow-http` 会显式允许明文传输，节点密钥和上报内容将失去 TLS 保护。

</details>

## 日常运维

**升级时先更新 Hub，确认看板可用后，再逐台更新 Agent。** 更新前先备份 `.env` 和完整的 `./data/`。使用文件复制备份 SQLite 时，先停服再复制整个目录。

| 操作 | 主控端 · 在 Compose 目录执行 | 被控端 · 在节点上执行 |
| :--- | :--- | :--- |
| 查看状态 | `docker compose ps` | `sudo systemctl status secwatch-agent` |
| 查看日志 | `docker compose logs --tail=100 secwatch-hub` | `sudo journalctl -u secwatch-agent -n 100 --no-pager` |
| 更新 | `docker compose pull && docker compose up -d` | `sudo secwatch-update` |
| 暂停 | `docker compose stop` | `sudo systemctl stop secwatch-agent` |
| 恢复 | `docker compose start` | `sudo systemctl start secwatch-agent` |

手动安装的 [Compose 模板](secwatch-hub/docker-compose.yml) 默认使用 `ghcr.io/ohbaby30/secwatch-hub:latest`。一键安装默认在 `/opt/secwatch-hub` 使用固定版本的镜像。使用固定版本时，先在安装目录的 `docker-compose.yml` 中选择[正式发布页](https://github.com/ohbaby30/secwatch/releases)对应的镜像标签，再执行上表的更新命令。

**卸载 Agent 会删除本机配置、离线队列和备份。** 确认不再需要这些数据后，才在安装器所在目录执行 `sudo bash ./install-agent.sh --uninstall`。

### 通知与数据保留

- **Telegram** 使用出站长轮询。可用 `/status`、`/pending` 查询状态与待处理事件。群聊默认仅允许查询，开放处理权限前请配置允许的用户 ID。
- **Webhook** 与 Telegram 独立重试。私网地址默认关闭，按需设置 `SECWATCH_ALLOW_PRIVATE_WEBHOOK=1`。回环、链路本地和云元数据等受限目标仍会被拒绝。
- **数据保留** 默认高危及严重事件 30 天、中危 14 天、信息记录 7 天。查询公网 IP 归属地时会访问外部服务，可用 `SECWATCH_GEOIP_ENABLED=false` 关闭。

## 账号救援

| 遇到的情况 | 处理方式 |
| :--- | :--- |
| 丢失验证器，仍有恢复码 | 在登录页选择「改用恢复码」，输入密码和一次性恢复码。按提示重绑验证器，保存新恢复码后进入看板 |
| 验证器和恢复码都丢失 | 在 Hub 宿主机执行下方紧急签发命令，再走恢复码登录流程 |
| 登录失败次数过多 | 先确认受限范围。用户名、全局与单 IP 限流独立生效，单 IP 锁定需等待到期 |

<details>
<summary><strong>宿主机救援命令</strong> · 仅供有管理权限的操作员使用</summary>

在 Hub 的 Compose 目录运行，按实际情况选一条命令。将 `admin` 换成实际账号。使用容器用户 `10001`，避免生成属于 root 的 SQLite 辅助文件。

**签发一次性紧急恢复码**会立即吊销该账号现有会话，两步验证保持开启。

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

两种解锁操作都会保留原有审计记录，新增一条 `HUB-900` 事件，并保留单 IP 限流。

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

- **节点采集** · Agent 使用 Python 3.8+ 标准库。常规 systemd 环境默认设置 `CPUQuota=10%` 与 `MemoryMax=80M`。安装器会针对 LXC 等环境调整沙箱配置。
- **断网补报** · Agent 使用 5 MiB 本地持久化队列，容量紧张时优先保留高危和严重事件。Hub 按事件标识去重，支持 30 天内重投。
- **存储与查询** · Hub 使用 Python 3.11 标准库和 SQLite WAL。跨节点分析通过独立只读连接查询，设置并发和时间上限。前端无需外部 CDN，支持浅色、深色和跟随系统。
- **更新信任** · 执行更新命令时，Agent 从 Hub 的受鉴权端点拉取文件，校验 SHA-256 和语法后原子替换。若启动就绪检查失败，更新器会尝试回退。校验值和文件来自同一 Hub，未提供独立离线签名。

## 许可证

Copyright (c) 2026 ohbaby30

本项目采用 **GNU Affero General Public License v3.0 only**（SPDX：`AGPL-3.0-only`）开源，完整协议见 [LICENSE](LICENSE)。已发布的 `v3.0.7` 至 `v3.0.14` 版本继续适用其发布时的 MIT 许可证；更早版本的许可不予推定。

如需闭源商业集成、免除 AGPL 开源义务或获取商业双许可授权，请通过 [GitHub Issues](https://github.com/ohbaby30/secwatch/issues/new) 联系作者；提交前请勿附带密钥、令牌、密码等敏感信息。

[Hub 源码](secwatch-hub/) · [Agent 源码](secwatch-agent/) · [回归测试](tests/) · [构建流程](.github/workflows/docker-publish.yml) · [AGPL-3.0-only 许可证](LICENSE)
