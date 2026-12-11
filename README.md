# SecWatch — Debian / Ubuntu 多机安全监控看板 (Hub v2.1.0)

轻量、零第三方 Python 依赖的多机集中安全看板：由 1 台主控端 Hub（Docker Compose + 跨机 NPM / 同机 Caddy HTTPS）接收多台 Debian / Ubuntu 服务器的增量安全事件，并在受登录保护的单页 HTML 看板中实时呈现。

## 核心特性

- **低资源占用，无第三方依赖**：日志增量采集（支持 Debian 13 `sshd-session`），按行数、字节数与时间分轮读取；5 MiB 离线队列按序上报，systemd 默认限制 `CPUQuota=10%` / `MemoryMax=80M`。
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

在**告警推送**中配置 Telegram Bot Token 和数字 Chat ID。交互默认开启，可在该页关闭并继续接收告警，也可通过 `SECWATCH_TELEGRAM_INTERACTIVE=false` 设置默认值。Hub 通过出站 HTTPS 长轮询接收消息。每个 Bot 由一台 Hub 轮询，且该 Bot 未设置 Telegram webhook。指定私聊时先向 Bot 发 `/start`。指定群聊时，群成员均可操作 Hub 告警。Hub 重启后，尚未确认的加白操作需重新发起。现有 Agent v2.0.1 可直接配合使用。

## 2. 被控端接入（Debian / Ubuntu）

1. 登录看板，进入 **「节点与系统设置」→「服务器节点」** 创建节点，复制生成的一键安装命令到目标服务器执行即可（密钥仅展示一次）。
2. 手动安装时上传 `secwatch-agent/` 下 4 个文件至同一目录并执行：`sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name node`。
3. 常用可选参数：`--web-logs`（自定义 Web 日志路径）、`--watch-services` / `--watch-ports`（自定义代理服务或端口）、`--net-iface`（手动指定统计网卡）、`--uninstall`（彻底卸载）。

## 3. 日常运维与升级

- **主控端状态**：`docker compose ps`、`docker compose logs --tail=100 secwatch-hub`
- **主控端升级**：`docker compose pull && docker compose up -d`
- **主控端停用与回退**：`docker compose down`（保留 `./data/secwatch.db`）；如需回退，在 `docker-compose.yml` 指定目标版本标签（如 `:vX.Y.Z`）后执行 `docker compose up -d`
- **被控端状态**：`sudo systemctl status secwatch-agent`、`sudo journalctl -u secwatch-agent -n 50 --no-pager`
- **被控端升级**：`sudo secwatch-update`（更新更新器自身可执行 `sudo secwatch-update --update-self`）
- **被控端停用 / 卸载**：`sudo systemctl stop secwatch-agent` 或 `sudo bash ./install-agent.sh --uninstall`
