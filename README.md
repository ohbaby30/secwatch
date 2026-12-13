# SecWatch — Debian / Ubuntu 多机安全监控看板

轻量、零第三方 Python 依赖的多机集中安全监控看板：由 1 台主控端 Hub（Docker Compose + HTTPS 反代）接收多台 Debian / Ubuntu 服务器的增量安全事件，并在受登录保护的单页 HTML 看板中实时呈现。

## 核心特性

- **低资源占用，无第三方依赖**：Hub 基于 Python 3.11 标准库 + SQLite WAL；Agent 基于 Python 3.8+ 标准库，支持 systemd 沙箱与 LXC，5 MiB 离线队列按序补报，默认限制 `CPUQuota=10%` / `MemoryMax=80M`。
- **智能分层降噪**：高危入侵与主机异常（SSH 登录、提权、FIM 文件防篡改、可疑进程、新增监听端口等）留待「待审核」并推送告警；外围扫描拦截与 `INFO` 常规记录自动归档，支持处理/归档原因追踪与作用域加白；并支持 SSH 爆破后登录关联、Docker 异常退出取证、关键监听端口停听告警与跨节点异常 IP 聚合导出。
- **代理活跃访客与 FRP 可见**：复用 `ss` 快照统计 `xray`/`sing-box`/`v2ray`/`frps`/`hysteria`/`tuic`/`trojan`/`realm`/`gost`/`snell-server` 持续连接与访客 IP（不记录访问目标域名），并自动采集 FRP 鉴权与隧道日志。
- **跨重启流量统计与月配额预警**：自动识别公网默认路由网卡，支持自定义月流量上限（GB）、计费方向与重置日（1–31 日），达 85% / 95% / 100% 触发 `TRAF-701` 告警。
- **后台安全加固与只读边界**：默认隐藏公网 IP 与 Webhook URL，支持防爆破锁定、陌生 IP 登录告警、离线二维码 TOTP 两步验证及一次性恢复码/宿主机救援 CLI、节点防误操作确认与只读排查命令复制。
- **Telegram / Webhook 告警与交互**：支持独立渠道重试推送，可在 Telegram 直接标记已处理、忽略、查看排查命令或二次确认加白，以及 `/status`、`/pending` 只读查询。

## 1. 主控端部署（Docker Compose）

GitHub Actions 自动构建 `linux/amd64` 与 `linux/arm64` 镜像，Compose 默认拉取 `:latest`：

```bash
mkdir -p secwatch-hub && cd secwatch-hub
umask 077 && mkdir -p ./data
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/docker-compose.yml -o docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/ohbaby30/secwatch/main/secwatch-hub/.env.example -o .env
chmod 600 .env && chmod 700 ./data
# 编辑 .env：配置 SECWATCH_ADMIN_PASS（留空则在 ./data/secwatch.db.initial-password 生成初始密码）
# 若跨机反代，配置 SECWATCH_TRUSTED_PROXIES 与 SECWATCH_BIND_ADDR
chown -R 10001:10001 ./data
docker compose up -d
```

> 反代提示：跨机 NPM 建议经 WireGuard / Tailscale 回源并参考 `npm-advanced.conf.example` 关闭缓冲以支持 SSE；同机 Caddy 可参考 `Caddyfile.example` 并将 `SECWATCH_BIND_ADDR` 设为 `127.0.0.1`。Telegram Bot Token 与交互开关可在看板「告警推送」页面直接配置。

## 2. 被控端接入（Debian / Ubuntu）

1. 登录看板进入 **「节点与系统设置」→「服务器节点」** 创建节点，复制一键安装命令到目标服务器执行（密钥仅展示一次）。
2. 手动安装可上传 `secwatch-agent/` 下 4 个文件至同一目录后执行：
   `sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name node`
3. 常用参数：`--web-logs`、`--watch-services`、`--watch-ports`、`--critical-ports`、`--net-iface`、`--allow-http`、`--uninstall`。

## 3. 日常运维

- **主控端**：查看 `docker compose ps` / `docker compose logs --tail=100 secwatch-hub`；升级 `docker compose pull && docker compose up -d`；停用 `docker compose down`（保留 `./data/secwatch.db`）。
- **被控端**：查看 `sudo systemctl status secwatch-agent`；升级 `sudo secwatch-update`；停用 `sudo systemctl stop secwatch-agent`；卸载 `sudo bash ./install-agent.sh --uninstall`。

版本变更与升级说明请查看 [GitHub Releases](https://github.com/ohbaby30/secwatch/releases)。
