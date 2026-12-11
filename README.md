# SecWatch — Debian / Ubuntu 多机安全监控看板 (v2.0.0)

轻量、零第三方 Python 依赖的多机集中安全看板：由 1 台主控端 Hub（Docker Compose + 跨机 NPM / 同机 Caddy HTTPS）接收多台 Debian/Ubuntu 服务器的增量安全事件，并在受登录保护的单页 HTML 看板中实时呈现。

## 核心特性

- **低资源占用，无额外系统依赖**：日志增量采集，支持 Debian 13 的 `sshd-session`。journald 与 Docker 日志按行数、字节数和时间限制分轮读取。5 MiB 离线队列按采集顺序上报，Hub 确认后推进队首。非容器主机采用 systemd `CPUQuota=10%` / `MemoryMax=80M` 资源上限。
- **全维风险监测与降噪**：
  - SSH 爆破与登录（`SSH-101`/`102`）、sudo/账号变更（`PRIV-103`/`ACCT-104`）、关键文件防篡改（`FIM-201`，仅上报指纹变更，不采集密钥或密码原文）。
  - 临时目录与反弹 shell 进程（`PROC-301`/`302`，精准过滤包升级产生的系统目录 `(deleted)` 误报）、新增监听端口（`NET-303`）。
  - Fail2ban/UFW（`FW-401`/`402`）、自动探测 Caddy/Nginx 扫描（`WEB-401`/`402`/`403`）、Docker 特权容器/异常退出（`DOCK-501`/`502`）。
  - 自动发现代理与隧道服务（`xray`/`sing-box`/`v2ray`/`frps`/`hysteria`/`tuic`/`trojan`/`realm`/`gost`/`snell-server`）及 `frps`/`frpc` 全渠道日志告警（`FRP-601/602/603`）。
  - **状态型告警去重与自愈归档**：同源持续性告警自动合并抑制重复通知，异常状态恢复后自动复核并归档。
- **Xray / sing-box 活跃访客可见**：复用 `ss` 快照自动识别连接代理服务监听端口的公网客户端 IP 与连接数，新 IP 接入记 `SVC-501`（6 小时冷却），不记录访问目标域名，也不修改现有代理服务配置。
- **跨重启流量统计与月配额告警**：自动识别公网默认路由网卡（排除 Docker / 虚拟网卡），在节点卡片展示实时上下行速率与周期已用流量；支持为每台主机配置月流量上限（GB）、计费方式（双向/出站/入站/取大值）、每月重置日（1–28）与校准值，达 85% / 95% / 100% 自动触发 `TRAF-701` 告警并推送通知。 计费周期按 Hub 的 `TZ` 计算，Compose 默认为 `Asia/Shanghai`。心跳间隔跨越周期边界时，无法拆分的流量增量计入新周期。
- **分级事件流与后台安全加固**：
  - 事件流按「高危待处理（有害）/ 外围扫描与拦截 / 常规行为记录 / 全部事件」分栏，支持按节点筛选联动与三态主题（跟随系统 / 深色 / 浅色）。
  - 默认隐藏服务器公网 IP 与 Webhook URL，支持防爆破登录、历史登录记录、陌生新 IP 登录告警（`HUB-900`）与纯标准库离线二维码两步验证（RFC 6238 TOTP 2FA）。
  - **主/被控端版本同步**：面板直接对比各节点 Agent 版本与 Hub 版本（`最新` / `需升级`）。
- **只读安全边界**：Web 端不提供远程命令执行能力；支持复制排查命令、事件状态流转（待审核/已处理/忽略）、白名单过滤以及 Telegram/Webhook 告警推送。

## 1. 主控端部署（GHCR 预构建镜像 + 跨机 NPM / Caddy 反代）

GitHub Actions 构建 `linux/amd64` 和 `linux/arm64` 镜像。Compose 默认拉取正式发布的 `:latest`：

```bash
mkdir -p secwatch-hub && cd secwatch-hub
umask 077
mkdir -p ./data
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/docker-compose.yml -o docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/.env.example -o .env
chmod 600 .env
chmod 700 ./data
# 编辑 .env：填写 SECWATCH_ADMIN_PASS；若主控机与 NPM 位于同一内网，建议将 SECWATCH_BIND_ADDR 设为内网 IP
chown -R 10001:10001 ./data
docker compose up -d
docker compose logs -f secwatch-hub
```

> 安全提示：若 `SECWATCH_BIND_ADDR=0.0.0.0`，由于 Docker 会绕过宿主机 `ufw`，请务必在云厂商安全组或 `iptables DOCKER-USER` 中限制 `8780` 端口仅放行 NPM 服务器 IP 访问。如需本地源码构建，可克隆仓库并在 `secwatch-hub/` 下执行 `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`。

跨机 NPM 建议通过 WireGuard 或 Tailscale 加密回源。将 `SECWATCH_BIND_ADDR` 设为 Hub 的隧道地址，限制 `8780` 仅允许代理访问，再用该地址配置 NPM 的 Proxy Host。开启 SSL / Force SSL，并在 **Advanced** 粘贴 `npm-advanced.conf.example`，关闭缓冲以支持 SSE。同机容器反代可通过共享 Docker 内网连接 `secwatch-hub:8780`，在 Compose 中移除宿主机的端口映射。同机宿主机上的 Caddy 可参考 `Caddyfile.example`，将 `SECWATCH_BIND_ADDR` 设为 `127.0.0.1`。

## 2. 被控端接入（Debian / Ubuntu）

1. 登录看板，点击右上角 **「节点与系统设置」→「服务器节点」**，输入名称创建节点。
2. 复制看板生成的一键安装命令到目标 Debian/Ubuntu 服务器执行。安装器通过标准输入接收节点长期密钥。看板仅展示一次，请立即保存。
3. 手动安装时，将 `secwatch-agent/` 下 4 个文件上传到同一目录，执行 `sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name node`。在密钥提示出现后输入密钥并回车。

可选参数：
- `--web-logs "/var/log/caddy/access.log,/var/log/nginx/access.log"`：指定自定义 Web 日志路径
- `--watch-services "xray,sing-box,v2ray"` / `--watch-ports "443,8443"`：自定义监控活跃访客的服务名或端口
- `--net-iface "eth0"`：手动指定流量统计主网卡（默认自动识别公网默认路由网卡）
- `--uninstall`：彻底卸载 Agent 服务与相关配置文件

## 3. 日常运维、升级、停用与回退

- **主控端状态**：`docker compose ps`、`docker compose logs --tail=100 secwatch-hub`
- **主控端升级**：在 `secwatch-hub/` 目录执行 `docker compose pull && docker compose up -d`（若为旧版 `git clone` 本地构建部署，先更新 `docker-compose.yml` 后执行相同命令即可无缝切换为拉取 GHCR 镜像，保留 `./.env` 与 `./data/`）
- **主控端停用与回退**：`docker compose down`（保留 `./data/secwatch.db`）；如需回退，将 `docker-compose.yml` 中的镜像标签改为指定版本（如 `:v1.4.3`）后 `docker compose up -d` 即可
- **被控端状态**：`sudo systemctl status secwatch-agent`、`sudo journalctl -u secwatch-agent -n 50 --no-pager`
- **被控端一键升级**：`sudo secwatch-update` 校验 SHA-256 与 Python 语法，备份当前脚本并重启，启动检查失败时恢复旧版。支持自更新的更新器可用 `sudo secwatch-update --update-self` 单独更新。
- **被控端停用 / 卸载**：`sudo systemctl stop secwatch-agent`（仅停用），或 `sudo bash ./install-agent.sh --uninstall`（彻底卸载）

### v1.x → v2.0.0

1. 停止 Hub 后备份 `.env` 与完整的 `./data/`。确认 `.env` 和 `./data` 的权限分别为 `0600` 和 `0700`，数据目录归 UID/GID `10001:10001` 所有。对照新版 `.env.example` 检查 `SECWATCH_TRUSTED_PROXIES`，填入实际受信反代的地址或 CIDR。
2. 将 Compose 镜像标签设为 `:v2.0.0`，执行 `docker compose pull && docker compose up -d`。核对登录、看板和节点心跳。
3. 旧节点先执行 `sudo secwatch-update --update-self`，再执行 `sudo secwatch-update`。若旧更新器不识别 `--update-self`，用 v2 的安装器，提供原节点密钥并保留原监控参数。更新器只替换脚本，既有节点也需用 v2 安装器刷新 systemd unit 和目录权限。安装前备份 `agent.env`，以便核对原参数。
4. 核对看板中的 Agent 版本与最新心跳。Agent 会接续 v1.x 的状态和离线队列。队列达到 5 MiB 时淘汰最旧事件，Hub 已入库但确认丢失时可能重送。回退至 v1.x 前宜先送完积压，旧版可能重读队列中已确认的记录，以及升级后已采集的部分 Docker 日志。

### 镜像标签

- 普通 `main` 构建推送 `:sha-<short>` 和 `:edge`。
- 正式发布使用与 `HUB_VERSION` 一致的 `v*` Git tag，或手动运行工作流并勾选 `release`。工作流先确认固定版本标签，再将该镜像推广为 `:latest`。已有版本只允许同一提交继续推广，其他提交需提升版本号。
