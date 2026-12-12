# SecWatch — Debian / Ubuntu 多机安全监控看板 (Hub / Agent v2.3.0)

轻量、零第三方 Python 依赖的多机集中安全看板：由 1 台主控端 Hub（Docker Compose + 跨机 NPM / 同机 Caddy HTTPS）接收多台 Debian / Ubuntu 服务器的增量安全事件，并在受登录保护的单页 HTML 看板中实时呈现。

## 核心特性

- **低资源占用，无第三方依赖**：日志增量采集（支持 Debian 13 `sshd-session`），按行数、字节数与时间分轮读取；5 MiB 离线队列按序上报，systemd 默认限制 `CPUQuota=10%` / `MemoryMax=80M`。
- 文件完整性监控逐级拒绝符号链接，只对普通文件计算哈希。文件超过 2 MiB 时保留元数据并在日志中标明跳过哈希。
- **智能分层降噪**：真实入侵与主机异常（SSH 登录、提权、关键文件篡改、可疑进程、新增监听端口等）留待人工「待审核」并推送告警；已被拦下的外围扫描（`SSH-101`、`FW-401/402`、`WEB-401/403`）与常规记录入库自动归档；自动过滤 Linux 临时出站 UDP 端口误报，状态型告警自动去重与自愈。
- **代理活跃访客可见**：复用 `ss` 快照自动发现 `xray`/`sing-box`/`v2ray`/`frps`/`hysteria`/`tuic`/`trojan`/`realm`/`gost`/`snell-server` 访客 IP 与连接数（`SVC-501`）及 FRP 日志告警（`FRP-601/602/603`），不记录访问目标域名。
- **跨重启流量统计与月配额告警**：自动识别公网默认路由网卡（排除 Docker / 虚拟网卡），支持每台主机配置月流量上限（GB）、计费方式（双向/出站/入站/取大值）、每月重置日（1–31，小月自动按月末对齐）与校准值，达 85% / 95% / 100% 触发 `TRAF-701` 告警。
- **后台安全加固与只读边界**：默认隐藏公网 IP 与 Webhook URL，支持防爆破登录、陌生 IP 登录告警（`HUB-900`）、离线二维码 TOTP 两步验证、版本同步对比、复制排查命令、白名单与 Telegram / Webhook 推送。
- **Telegram 交互告警**：在推送消息中标记已处理、忽略、复制排查命令，或二次确认后为当前节点和规则加白来源 IP。`/status` 查看节点状态、告警与流量，`/pending` 查看最近待处理的高危告警。

## 1. 主控端部署（Docker Compose）

GitHub Actions 自动构建 `linux/amd64` 与 `linux/arm64` 镜像，Compose 默认拉取 `:latest`：

```bash
mkdir -p secwatch-hub && cd secwatch-hub
umask 077 && mkdir -p ./data
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/docker-compose.yml -o docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/.env.example -o .env
chmod 600 .env && chmod 700 ./data
# 编辑 .env：填写 SECWATCH_ADMIN_PASS；若跨机反代，配置 SECWATCH_TRUSTED_PROXIES 与 SECWATCH_BIND_ADDR
chown -R 10001:10001 ./data
docker compose up -d
```

> 反代与安全提示：跨机 NPM 建议经 WireGuard / Tailscale 回源并粘贴 `npm-advanced.conf.example` 关闭缓冲以支持 SSE；若 `SECWATCH_BIND_ADDR=0.0.0.0`，请在云安全组或 `DOCKER-USER` 限制 `8780` 仅放行反代 IP。同机 Caddy 可参考 `Caddyfile.example` 并将 `SECWATCH_BIND_ADDR` 设为 `127.0.0.1`。如需本地源码构建，可执行 `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`。

在**告警推送**中配置 Telegram Bot Token 和数字 Chat ID。交互默认开启，可在该页关闭并继续接收告警，也可通过 `SECWATCH_TELEGRAM_INTERACTIVE=false` 设置默认值。Hub 通过出站 HTTPS 长轮询接收消息。每个 Bot 由一台 Hub 轮询，且该 Bot 未设置 Telegram webhook。指定私聊时先向 Bot 发 `/start`。群聊默认只允许查询。需处理告警或加白时，在推送设置开启群聊写操作，或设置 `SECWATCH_TELEGRAM_GROUP_ACTIONS=true`。可通过推送设置或 `SECWATCH_TELEGRAM_ALLOWED_USER_IDS` 限制发起查询和按钮操作的 Telegram 用户 ID，多个 ID 用逗号分隔。加白确认须由同一用户在五分钟内完成，Hub 重启后须重新发起。推送设置会显示最近投递结果和长轮询状态。现有 Agent v2.0.1 可直接配合使用。

Hub 对请求头与普通请求体各设 10 秒读取上限，已认证 Agent 上报的请求体可在 120 秒内传送，单次上限 2 MiB。健康检查与 Agent 上报设有预留连接额度。首次补报的高危及严重事件在目标已消失时仍进入待审核，并标注最新扫描结果。

### v2.3.0 升级与行为说明

- **先升级 Hub，再升级 Agent**。新 Hub 继续接收旧 Agent 的 `/api/v1/ingest`。旧事件缺少 `event_uid` 时沿用原有处理方式，无法保证重投去重。新 Agent 只向 `/api/v2/ingest` 上报，旧 Hub 会返回 404。此时心跳和事件均未送达，队列继续保留，直到升级 Hub 或触发容量淘汰。
- **首次启动**若留空 `SECWATCH_ADMIN_PASS`，从宿主机 `./data/secwatch.db.initial-password` 领取生成的密码（默认路径，权限 0600）。改密后删除该文件，不要把它放入备份。已有管理员的数据库不重新生成密码。
- **队列与确认**。首次启动会给旧队列中尚未确认的事件补写稳定标识。5 MiB 用满时先淘汰较早的低优先级记录，再淘汰最早的 high 或 critical 记录。Hub 提交事务后返回批次号和确认总数，含已经接收的重复项。Agent 只在确认匹配时推进队列。每个节点的重投去重承诺为首次入库后 30 天，去重记录至少保存 31 天。超过窗口的旧事件仍会尝试补报，可能重复计入。
- **通知**。事件和受理的通知任务一起提交。Telegram、Webhook 按渠道独立投递，失败后分别等待 10 秒、1 分、5 分、30 分、2 小时、6 小时再试，任务最多等待 24 小时。更换接收地址或凭据会取消原目的地的待发任务。任务结束时清除正文，状态保留 7 天后分批清理。如果渠道已接收但 Hub 在记录成功前中断，恢复后可能重复推送。
- **脱敏**。Agent 在事件写入队列前过滤已知节点密钥、常见口令参数、认证头及连接串凭据，Hub 在接收和发送前复查。历史数据库不会被批量改写。避免把凭据作为无标识的位置参数传给命令。
- **状态分离与采集健康**。`events.status` 专职表示人工审核状态，`presence_state`（`active`/`gone`/`unknown`/`na`）表示风险存在状态；未处理的 `critical`/`high` 告警不因普通留存周期被清理。Agent 上报四态 `collector_health`（`ok`/`partial`/`failed`/`unavailable`），`/proc` 或 FIM 采集受限时不触发误恢复或误删除，日志截断会保留缺口记录。
- **代理连接与前端交互**：`SVC-501` 默认要求连续 2 次扫描存活（可通过 `SECWATCH_SVC_MIN_SCANS` 调整，默认 `2`）才上报，且仅提供只读排查命令；`xray`/`sing-box`/`v2ray` 出站 UDP 临时端口不触发 `NET-303`；看板节点轮换/启停/删除与单事件一键加白均带确认且按当前节点与规则单事务加白；首页统计口径对齐为「近 24 小时更新的安全事件」；节点公网 IP 以 Hub 观测对端或可信反代为准。

## 2. 被控端接入（Debian / Ubuntu）

1. 通过 HTTPS 登录看板，进入 **「节点与系统设置」→「服务器节点」** 创建节点，复制生成的一键安装命令到目标服务器执行（密钥仅展示一次）。
2. 手动安装时上传 `secwatch-agent/` 下 4 个文件至同一目录并执行：`sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name node`。
3. 常用可选参数：`--web-logs`（自定义 Web 日志路径）、`--watch-services` / `--watch-ports`（自定义代理服务或端口）、`--net-iface`（手动指定统计网卡）、`--uninstall`（彻底卸载）。

安装与更新默认使用 HTTPS。手动进行本地测试时，可用 `--allow-http` 或 `SECWATCH_ALLOW_HTTP=1` 显式放行明文 HTTP。

## 3. 日常运维与升级

- **主控端状态**：`docker compose ps`、`docker compose logs --tail=100 secwatch-hub`
- **主控端升级**：`docker compose pull && docker compose up -d`
- **主控端停用与回退**：`docker compose down`（保留 `./data/secwatch.db`）；如需回退，在 `docker-compose.yml` 指定目标版本标签（如 `:vX.Y.Z`）后执行 `docker compose up -d`
- **被控端状态**：`sudo systemctl status secwatch-agent`、`sudo journalctl -u secwatch-agent -n 50 --no-pager`
- **被控端升级**。先部署新版 Hub，再执行 `sudo secwatch-update`（会自动先检查并更新更新器自身，再升级 Agent）。更新器以新版进程完成首轮本地采集和落盘为准。出现「已启动，上报待验证」时，可在看板查看节点版本和最后心跳。
- **被控端停用 / 卸载**。执行 `sudo systemctl stop secwatch-agent` 可保留配置和状态。执行 `sudo bash ./install-agent.sh --uninstall` 会一并清除配置、队列、更新锁和备份。
