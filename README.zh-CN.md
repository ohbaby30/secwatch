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

<h1 align="center">SecWatch</h1>

<p align="center">
  <strong>自托管的 Linux 多机安全监控平台</strong><br>
  入侵检测 · 运行状态监控 · 集中告警与处置
</p>

<p align="center">
  <a href="#核心能力">核心能力</a>　·　
  <a href="#快速开始">快速开始</a>　·　
  <a href="#升级与卸载">升级与卸载</a>　·　
  <a href="#安全设计">安全设计</a>　·　
  <a href="#文档">文档</a>
</p>

SecWatch 由 **Hub 监控器** 与 **Agent 客户端** 组成。Agent 客户端部署于每台服务器，采集安全事件与运行状态，经 HTTPS 上报；Hub 监控器以单容器运行，负责存储、关联分析、告警与看板。Hub 监控器不持有任何服务器的 SSH 凭据。

**系统支持**：Debian / Ubuntu；RHEL 9 / 10 系为测试支持。详见[系统支持](docs/接入被控端.md#系统支持)。

**界面语言**：看板、通知、安装器与文档均提供简体中文和英文。详见[界面语言](docs/运维与救援.md#界面语言)。

## 核心能力

| 类别 | 监控范围 | 推送告警 |
| :--- | :--- | :--- |
| **身份与提权** | SSH 登录、`sudo` / `su`、账号与密码变更、看板登录 | 登录成功、成功提权、账号变更、看板陌生 IP 登录；攻击来源登录成功升级为严重 |
| **关键文件** | 账号与 `sudoers`、SSH 配置与公钥、定时任务、systemd 单元 | 新增、修改、删除 |
| **进程与端口** | 临时目录或已删除程序的进程、反弹 Shell 与挖矿特征、监听端口 | 可疑进程、指定关键端口停止监听 |
| **网络攻击** | Caddy / Nginx 日志、Fail2ban、防火墙拦截 | 注入与路径穿越；其余仅记录 |
| **容器** | Docker 容器状态与权限 | 特权容器、挂载宿主机根目录、异常退出、反复重启 |
| **资源与硬件** | 磁盘、内存、负载、流量、软 RAID / ZFS / Btrfs、SMART | 超过阈值、阵列或硬盘异常 |
| **监控可用性** | 节点心跳与各采集器状态 | 节点失联、采集持续失效 |

- **关联分析**：SSH 登录成功时自动比对来源 IP 在本机及其他节点的失败记录，命中时升级为严重。
- **告警处置**：支持 Telegram 与 Webhook 推送。Telegram 可直接处置告警，状态与看板双向同步。
- **附加监控**：可选展示 Xray、frps 等服务的活跃连接来源。

SecWatch 仅检测与告警，不封禁 IP，也不在节点上执行处置操作。触发条件与阈值见[告警参考](docs/运维与救援.md#告警参考)。

## 快速开始

### 1. 部署 Hub

环境要求：

- Debian / Ubuntu（AMD64 / ARM64），root 权限，`curl` 与 Python 3.8+
- 域名 A 记录指向入口服务器（反向代理所在主机，默认为本机）的公网 IP；使用 Cloudflare 时设为「仅 DNS」
- 入口服务器的 TCP 80、443 已对公网放行；使用独立 Caddy 模式时，这两个端口须未被占用。已有反向代理时，参阅[部署模式](docs/安装主控端.md#部署模式)

以 root 身份在空目录中执行：

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/install-hub -o install-hub && chmod +x ./install-hub && ./install-hub
```

80、443 端口空闲时，选择 **独立 Caddy** 模式。向导将安装所需的 Docker 组件，启动 Hub 并申请 HTTPS 证书。

> [!NOTE]
> - 安装向导为测试版，验证范围见[安装 Hub 监控器](docs/安装主控端.md#验证范围)。
> - Hub 默认将待查询的公网 IP 发送至 `ipwho.is` 以获取归属地。如需关闭，请在命令末尾附加 `--no-geoip`。

自行管理 Compose 时，参阅[手动部署](docs/手动部署.md)。

### 2. 登录看板

读取初始密码，并以用户名 `admin` 登录：

```bash
cat /opt/secwatch-hub/data/secwatch.db.initial-password
```

登录后立即修改密码、删除该文件，并启用两步验证。

### 3. 接入服务器

Agent 客户端需具备 Python 3.8+、systemd、`curl`，以及 OpenSSH 8.1+ 的 `ssh-keygen`（用于更新验签）。

1. 在 **节点与系统设置 → 服务器节点** 中创建节点。
2. 在目标服务器执行页面生成的安装命令。
3. 确认节点在线、采集器状态正常。
4. 在 **告警推送** 中配置 Telegram 或 Webhook，并发送测试消息。

> [!IMPORTANT]
> 安装命令包含节点密钥，仅显示一次，请勿公开。

<a name="更新与日常运维"></a>

## 升级与卸载

先升级 Hub，确认正常后再逐台升级 Agent。升级前请查阅[版本说明](https://github.com/ohbaby30/secwatch/releases)。

**Hub**：以 root 身份停止服务并备份，以下以默认安装目录为例。

```bash
cd /opt/secwatch-hub && docker compose stop && cp -a /opt/secwatch-hub "/opt/secwatch-hub.bak-$(date +%Y%m%d%H%M)"
```

将 `docker-compose.yml` 中的 Hub 镜像标签改为目标版本（使用 `latest` 时无需修改），然后执行：

```bash
docker compose pull && docker compose up -d
```

**Agent**：

```bash
sudo secwatch-update
```

**卸载 Agent**：同时删除本机配置、离线队列与备份。

```bash
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-agent/install-agent.sh | sudo bash -s -- --uninstall
```

启停、日志、版本回退与账号救援见[运维与救援](docs/运维与救援.md)。

## 安全设计

- **单向通信**：Agent 仅主动连接 Hub，不监听端口，不接收远程指令。
- **凭据隔离**：各节点使用独立密钥，Hub 仅保存其哈希值。
- **更新验签**：更新器使用内置公钥验证离线签名。Hub 不持有私钥，无法伪造更新。
- **最小权限**：Hub 以非 root 用户运行，根文件系统只读，并移除全部 Linux capabilities。

> [!IMPORTANT]
> Agent 需以 root 权限读取系统日志。首次安装文件由 Hub 提供，不经签名验证，其可信性取决于 Hub。请为 Hub 启用 HTTPS 与两步验证，并严格限制主机访问。

## 文档

| 文档 | 内容 |
| :--- | :--- |
| [安装 Hub 监控器](docs/安装主控端.md) | 部署模式、预检与复查、故障恢复、参数 |
| [手动部署](docs/手动部署.md) | Docker Compose 与反向代理配置 |
| [接入 Agent 客户端](docs/接入被控端.md) | 系统支持、手动安装、采集参数 |
| [运维与救援](docs/运维与救援.md) | 日常命令、告警参考、版本回退、账号救援 |

## 贡献与许可

漏洞请通过[私密报告](https://github.com/ohbaby30/secwatch/security/advisories/new)提交，参见[安全报告指南](SECURITY.zh-CN.md)。提交代码或文档前，请阅读[贡献指南](CONTRIBUTING.zh-CN.md)与 [CLA](CLA.md)。

Copyright (c) 2026 ohbaby30。本项目以 [AGPL-3.0-only](LICENSE) 许可证发布。
