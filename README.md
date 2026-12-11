# SecWatch — Debian / Ubuntu 多机安全监控看板 (v1.4.3)

轻量、零第三方 Python 依赖的多机集中安全看板：由 1 台主控端 Hub（Docker Compose + 跨机 NPM / 同机 Caddy HTTPS）接收多台 Debian/Ubuntu 服务器的增量安全事件，并在受登录保护的单页 HTML 看板中实时呈现。

## 核心特性

- **低资源占用，无额外系统依赖**：日志类采用增量游标与偏移量追踪（自动兼容 Debian 13 `sshd-session`），状态类每 30 秒低频读取 `/proc`、`ss` 与 `stat` 指纹，配 2000 行日志洪峰熔断与 systemd `CPUQuota=10%` / `MemoryMax=80M` 资源上限。
- **全维风险监测与降噪**：
  - SSH 爆破与登录（`SSH-101`/`102`）、sudo/账号变更（`PRIV-103`/`ACCT-104`）、关键文件防篡改（`FIM-201`，仅上报指纹变更，不采集密钥或密码原文）。
  - 临时目录与反弹 shell 进程（`PROC-301`/`302`，精准过滤包升级产生的系统目录 `(deleted)` 误报）、新增监听端口（`NET-303`）。
  - Fail2ban/UFW（`FW-401`/`402`）、自动探测 Caddy/Nginx 扫描（`WEB-401`/`402`/`403`）、Docker 特权容器/异常退出（`DOCK-501`/`502`）。
  - 自动发现代理与隧道服务（`xray`/`sing-box`/`v2ray`/`frps`/`hysteria`/`tuic`/`trojan`/`realm`/`gost`/`snell-server`）及 `frps`/`frpc` 全渠道日志告警（`FRP-601/602/603`）。
  - **状态型告警去重与自愈归档**：同源持续性告警自动合并抑制重复通知，异常状态恢复后自动复核并归档。
- **Xray / sing-box 活跃访客可见**：复用 `ss` 快照自动识别连接代理服务监听端口的公网客户端 IP 与连接数，新 IP 接入记 `SVC-501`（6 小时冷却），不记录访问目标域名，也不修改现有代理服务配置。
- **分级事件流与后台安全加固**：
  - 事件流按「高危待处理（有害）/ 外围扫描与拦截 / 常规行为记录 / 全部事件」分栏，支持按节点筛选联动与三态主题（跟随系统 / 深色 / 浅色）。
  - 默认隐藏服务器公网 IP 与 Webhook URL，支持防爆破登录、历史登录记录、陌生新 IP 登录告警（`HUB-900`）与纯标准库离线二维码两步验证（RFC 6238 TOTP 2FA）。
  - **主/被控端版本同步**：面板直接对比各节点 Agent 版本与 Hub 版本（`最新` / `需升级`）。
- **只读安全边界**：Web 端不提供远程命令执行能力；支持复制排查命令、事件状态流转（待审核/已处理/忽略）、白名单过滤以及 Telegram/Webhook 告警推送。

## 1. 主控端部署（Docker Compose + 跨机 NPM / Caddy 反代）

推荐通过 Git 稀疏检出（仅下载 `secwatch-hub/`，不检出 `secwatch-agent/`），也可手动上传 `secwatch-hub/` 目录：

```bash
git clone --filter=blob:none --no-checkout --depth 1 https://github.com/ohbaby30/secwatch.git
cd secwatch
git sparse-checkout set --no-cone '/secwatch-hub/**'
git checkout
cd secwatch-hub
```

进入 `secwatch-hub/` 后初始化配置并启动：

```bash
cp .env.example .env
# 编辑 .env：填写 SECWATCH_ADMIN_PASS；若主控机与 NPM 位于同一内网，建议将 SECWATCH_BIND_ADDR 设为内网 IP
mkdir -p ./data
chown -R 10001:10001 ./data
docker compose up -d --build
docker compose logs -f secwatch-hub
```

> 安全提示：若 `SECWATCH_BIND_ADDR=0.0.0.0`，由于 Docker 会绕过宿主机 `ufw`，请务必在云厂商安全组或 `iptables DOCKER-USER` 中限制 `8780` 端口仅放行 NPM 服务器 IP 访问。

在另一台服务器的 **Nginx Proxy Manager (NPM)** 新建 Proxy Host 指向主控机 `8780` 端口，开启 SSL / Force SSL，并在 **Advanced** 标签页粘贴 `npm-advanced.conf.example` 内容（关闭 `proxy_buffering` 以支持 SSE 实时流）。若使用同机 Caddy 反代，可参考 `Caddyfile.example` 并将 `SECWATCH_BIND_ADDR` 改为 `127.0.0.1`。

## 2. 被控端接入（Debian / Ubuntu）

1. 登录看板，点击右上角 **「节点与系统设置」→「服务器节点」**，输入名称创建节点，复制生成的一键安装命令。
2. 在目标 Debian/Ubuntu 服务器浅克隆仓库到临时目录后安装，完成后清理临时目录（若未安装 `git`，可先执行 `sudo apt update && sudo apt install -y git`，或手动上传 `secwatch-agent/` 下的 4 个文件到同一目录）：

```bash
git clone --depth 1 https://github.com/ohbaby30/secwatch.git /tmp/secwatch
cd /tmp/secwatch/secwatch-agent
sudo bash ./install-agent.sh --hub "https://sec.example.com" --token "<节点Token>" --name "debian-hk-01"
# 运行文件已自动安装至 /opt/secwatch-agent/，完成后可清理临时目录
rm -rf /tmp/secwatch
```

可选参数：
- `--web-logs "/var/log/caddy/access.log,/var/log/nginx/access.log"`：指定自定义 Web 日志路径
- `--watch-services "xray,sing-box,v2ray"` / `--watch-ports "443,8443"`：自定义监控活跃访客的服务名或端口
- `--uninstall`：彻底卸载 Agent 服务与相关配置文件

## 3. 日常运维、升级、停用与回退

- **主控端状态**：`docker compose ps`、`docker compose logs --tail=100 secwatch-hub`
- **主控端升级**：在 `secwatch-hub/` 目录执行 `git pull && docker compose up -d --build`（若已有完整仓库希望改为仅保留 `secwatch-hub/`，可在仓库根目录执行 `git sparse-checkout set --no-cone '/secwatch-hub/**'`，不影响已有 `.env` 与 `./data/`）
- **主控端停用与回退**：`docker compose down`（保留 `./data/secwatch.db`）；如需回退，切回旧版代码后重建启动即可（或停用后用备份恢复 `./data/secwatch.db`）
- **被控端状态**：`sudo systemctl status secwatch-agent`、`sudo journalctl -u secwatch-agent -n 50 --no-pager`
- **被控端一键升级**（主控端更新重建后，已接入节点直接执行即可，**无需 `git pull`**）：`sudo secwatch-update`（受节点 Token 鉴权从主控端拉取新版，自动校验 SHA-256 与 Python 语法后原子替换重启）
- **被控端停用 / 卸载**：`sudo systemctl stop secwatch-agent`（仅停用），或 `sudo bash ./install-agent.sh --uninstall`（彻底卸载）
