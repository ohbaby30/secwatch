<p align="center">
  <img src="docs/cover.svg" width="100%" alt="SecWatch · Linux 多机安全看板">
</p>

<p align="center">
  <a href="https://github.com/ohbaby30/secwatch/releases/latest"><img alt="最新正式版" src="https://img.shields.io/github/v/release/ohbaby30/secwatch?label=Release&amp;color=087f8c&amp;style=flat-square"></a>
  <a href="https://github.com/ohbaby30/secwatch/actions/workflows/docker-publish.yml"><img alt="镜像构建状态" src="https://img.shields.io/github/actions/workflow/status/ohbaby30/secwatch/docker-publish.yml?branch=main&amp;label=Build&amp;style=flat-square"></a>
  <a href="https://github.com/ohbaby30/secwatch/pkgs/container/secwatch-hub"><img alt="Linux AMD64 和 ARM64" src="https://img.shields.io/badge/Linux-AMD64%20%2F%20ARM64-2563eb?style=flat-square"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-only 许可证" src="https://img.shields.io/badge/License-AGPL--3.0--only-475569?style=flat-square"></a>
</p>

<p align="center">
  <a href="README.md">English</a>　|　<strong>简体中文</strong>
</p>

<h1 align="center">SecWatch · 多机安全看板</h1>

<p align="center">
  <strong>自托管的 Linux 多机安全事件监控与关联分析平台</strong><br>
  集中采集、关联分析并告警多台服务器的登录、提权、端口与容器事件。
</p>

<p align="center">
  <a href="#功能概览">功能概览</a>　·　
  <a href="#自身安全设计">自身安全</a>　·　
  <a href="#快速开始">快速开始</a>　·　
  <a href="#更新与日常运维">更新与运维</a>　·　
  <a href="docs/手动部署.md">手动部署</a>　·　
  <a href="docs/运维与救援.md">账号救援</a>　·　
  <a href="#工作原理">工作原理</a>
</p>

SecWatch 是面向 Debian / Ubuntu 服务器的自托管安全看板。被控服务器运行轻量 Agent，主动上报安全事件；主控端 Hub 以单容器运行，负责存储、关联分析与告警。告警可在浏览器或 Telegram 中查看与处置，**看板无需持有服务器 SSH 密钥**。

| 组件 | 部署位置 | 职责 |
| :--- | :--- | :--- |
| **主控端 Hub** | 一台运行 Docker 的 Linux 服务器 | 提供看板界面，存储与分析事件，推送告警 |
| **被控端 Agent** | 每台受监控的 Debian / Ubuntu 服务器 | 采集安全事件，经 HTTPS 上报至 Hub |

<a name="看板能回答什么"></a>

## 功能概览

| 能力 | 覆盖内容 |
| :--- | :--- |
| **系统变更审计** | SSH 认证、`sudo` / `su` 提权、账号变更、关键文件与 systemd 定时器变更、可疑进程 |
| **端口监听监控** | 新增监听端口；关键端口连续两轮缺失及恢复记录 |
| **容器异常诊断** | 异常退出、`OOMKilled`、重启次数变化；特权容器与宿主机根目录挂载检查 |
| **代理服务访客** | Xray、sing-box、v2ray、frps 等服务的活跃连接来源；FRP 日志异常；月流量配额预警 |
| **资源用量** | 根分区将满、内存或负载持续过高时告警，恢复后通知 |
| **存储阵列** | 自动识别软 RAID、ZFS、Btrfs，降级、失效或读写错误时告警，恢复后通知；识别到硬件阵列卡时提示无法读取状态 |
| **硬盘健康** | 可选，仅用于能直接访问硬盘的机器：读取 SMART，在自检未通过、出现坏扇区、固态寿命将尽或温度过高时告警 |
| **采集健康度** | 节点心跳、采集器状态、权限不足与日志缺失，用于区分“无告警”与“未采集” |

<a name="事件调查"></a>

发现可疑登录时，可在事件详情中回溯此前的失败记录，用「跨节点异常 IP 聚合」查看同一 IP 在其他节点的活动，再复制排查命令到对应主机核实。SecWatch 只记录处理结果，不会自动封禁 IP，也不会在节点上执行看板中的命令。

## 自身安全设计

监控工具本身不应成为新的入口。SecWatch 从以下几方面降低自身风险：

- **Agent 只上报**：主动连接 Hub，不监听任何端口，也不接收或执行看板下发的命令。
- **不集中保管服务器凭据**：看板无需 SSH 密钥。每个节点使用独立密钥，Hub 只保存其哈希值。
- **登录保护**：管理员密码加盐哈希存储，支持两步验证，并限制连续失败的登录。
- **Hub 容器加固**：以非 root 用户运行，根文件系统只读，移除全部 Linux capabilities，并禁止提权。
- **代码可审查**：Hub 与 Agent 全部开源，Agent 仅依赖 Python 标准库。

> [!IMPORTANT]
> Agent 以 root 权限运行，以便读取系统日志；常规环境下由 systemd 限制为只能写入自身状态目录。更新由你在节点上手动执行，更新器会验证离线签名，Hub 不持有私钥，被入侵后也无法伪造更新。首次安装 Agent 仍须信任 Hub。请妥善保护 Hub：启用 HTTPS 与两步验证，并限制主机访问权限。

<a name="快速部署"></a>

## 快速开始

已部署的用户无需重新安装，请直接参阅[更新与日常运维](#更新与日常运维)。

### 安装主控端

准备一台 Debian / Ubuntu 服务器（AMD64 / ARM64），并确认：

- 具备 root 权限，已安装 `curl` 与 Python 3.8+。
- 域名的 A 记录指向该服务器公网 IP；使用 Cloudflare 时设为「仅 DNS」。
- TCP 80、443 端口空闲，且已在云安全组或防火墙中放行。

以 root 身份进入一个空目录，执行：

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub
```

按向导输入域名，选择 **独立 Caddy** 模式，核对计划后输入 `yes`。向导会按需安装 Docker、启动 Hub 并自动申请 HTTPS 证书。显示「待配置」时，检查域名与证书后执行 `./install-hub --check` 复查。需要英文界面时加 `--lang en`。

> [!NOTE]
> - Hub 默认将登录、访客及事件来源的公网 IP 发送至 `ipwho.is` 查询归属地。如需关闭，将命令末尾改为 `./install-hub --no-geoip`。
> - 一键安装为测试版，已在一次性容器中测过全新系统安装，但真实主机上的公网证书签发尚未实测，详见[验证边界](docs/安装主控端.md#测试与验证边界)。

<a name="手动部署"></a>

已有 Nginx、Caddy 或 Nginx Proxy Manager，或安装遇到问题，请参阅[主控端安装指南](docs/安装主控端.md)。需要自行管理 Compose 与反向代理，请参阅[手动部署](docs/手动部署.md)。

### 登录看板

1. 在主控服务器的私有终端读取初始密码，自定义过安装目录时替换路径：

   ```bash
   cat /opt/secwatch-hub/data/secwatch.db.initial-password
   ```

2. 通过浏览器访问 HTTPS 域名，以用户名 `admin` 登录。
3. 立即修改密码并删除初始密码文件；建议启用两步验证，并离线保存仅显示一次的恢复码。

<a name="接入第一台被控端-agent"></a>

### 接入第一台服务器

被控服务器需具备 Python 3.8+ 与 systemd。

1. 在看板中进入 **节点与系统设置 → 服务器节点**，创建节点。
2. 在被控服务器上执行页面生成的安装命令。
3. 返回看板，确认节点在线且采集器状态正常。

> [!IMPORTANT]
> 节点密钥仅显示一次，请勿将安装命令粘贴至公开工单或聊天记录。

手动安装 Agent、监控关键端口或自定义访客识别，请参阅[手动接入与采集参数](docs/接入被控端.md)。

<a name="日常运维"></a>

## 更新与日常运维

**先升级 Hub，确认看板正常后再逐台升级 Agent。** 升级前须停止 Hub，并备份 `.env`、`docker-compose.yml` 与完整的 `./data/` 目录。

主控端命令在 Compose 目录执行，一键安装默认为 `/opt/secwatch-hub`。

| 操作 | 主控端 | 被控端 |
| :--- | :--- | :--- |
| 查看状态 | `docker compose ps` | `sudo systemctl status secwatch-agent` |
| 查看日志 | `docker compose logs --tail=100 secwatch-hub` | `sudo journalctl -u secwatch-agent -n 100 --no-pager` |
| 更新 | `docker compose pull && docker compose up -d` | `sudo secwatch-update` |
| 暂停 | `docker compose stop` | `sudo systemctl stop secwatch-agent` |
| 恢复 | `docker compose start` | `sudo systemctl start secwatch-agent` |

- **镜像版本**：一键安装使用固定版本标签，更新前须先将 `docker-compose.yml` 中的镜像标签改为[发布页](https://github.com/ohbaby30/secwatch/releases)对应版本；手动部署默认使用 `latest`。
- **项目名**：安装时指定过 `--project-name`，或目录名与项目名不一致时，`docker compose` 须附加 `-p <项目名>`。
- **卸载 Agent**：在安装器所在目录执行 `sudo bash ./install-agent.sh --uninstall`，本机配置、离线队列与备份将一并删除。

<a name="账号救援"></a>

无法登录、版本回退、体验账号与数据保留，请参阅[运维与救援](docs/运维与救援.md)。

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

- **采集**：Agent 在常规环境下默认限制 `CPUQuota=10%`、`MemoryMax=80M`。断网时事件写入 5 MiB 本地队列，恢复后补报，Hub 自动去重。
- **存储**：Hub 使用 SQLite WAL，前端不依赖外部 CDN。
- **更新**：更新器从 Hub 的鉴权端点下载文件，经离线签名、版本与语法校验后替换，启动失败时尝试回滚。

## 安全与贡献

疑似漏洞请通过[私密报告](https://github.com/ohbaby30/secwatch/security/advisories/new)提交，切勿公开披露细节，详见[安全报告指南](SECURITY.zh-CN.md)。

欢迎提交问题与建议。外部贡献者提交代码或文档前，请先阅读[贡献指南](CONTRIBUTING.zh-CN.md)与[贡献者许可协议（CLA 1.1）](CLA.md)。

## 许可证

Copyright (c) 2026 ohbaby30

本项目采用 **GNU Affero General Public License v3.0 only**（SPDX：`AGPL-3.0-only`）开源，完整协议见 [LICENSE](LICENSE)。个人和企业均可在遵守该协议的前提下免费使用。

[Hub 源码](secwatch-hub/) · [Agent 源码](secwatch-agent/) · [回归测试](tests/) · [构建流程](.github/workflows/docker-publish.yml) · [AGPL-3.0-only 许可证](LICENSE)
