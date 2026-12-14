# SecWatch

**轻量、零第三方 Python 依赖、严格只读边界的 Linux 多机安全监控与威胁聚合看板。**

将分散在多台 Debian / Ubuntu 服务器上的入侵信号、关键文件篡改、容器异常退出、监听端口变化与代理服务访客集中汇总至单一受保护的 Web 控制台，替代逐台 SSH 排查日志。

| 维度 | 核心指标 |
| --- | --- |
| **运行时依赖** | **零第三方 Python 依赖**（Hub 基于 Python 3.11 标准库，Agent 基于 Python 3.8+ 标准库） |
| **前端交付** | **零外部 CDN 依赖**的单页原生 HTML / CSS / JS，内置深色 / 浅色 / 跟随系统三态主题 |
| **节点资源预算** | systemd 沙箱 + LXC 兼容模式，默认 `CPUQuota=10%` / `MemoryMax=80M` |
| **存储与可靠性** | 单容器 SQLite WAL；Agent 端 5 MiB 离线持久化队列（高危优先保留）与幂等去重 |
| **安全边界** | **严格只读监控面**——主控端不持有被控机远程执行权限，无自动封禁或远程命令下发 |
| **交付架构** | 官方 `linux/amd64` 与 `linux/arm64` 多架构容器镜像（GitHub Actions 自动构建） |

---

## 一、痛点与架构定位

多机运维者在安全监控上通常面临两难：

- **重型 SIEM 方案**（ELK / Wazuh 等）：部署复杂、依赖栈重、内存占用高，在低配多台 VPS 上维护成本极高。
- **侵入式运维面板**：为方便操作而赋予主控端 SSH 或远程命令执行权限，一旦控制面失守即导致全集群沦陷。

SecWatch 选择第三条路径：**以单容器 Hub + 极轻量 Agent 提供高信噪比的多机安全可视化，同时将控制面严格限定为只读观测与人工审核**——宁可不提供一键远程封禁，也不扩大攻击面。

---

## 二、系统架构与工程保障

```text
┌──────────────────────────┐
│  Debian / Ubuntu 节点群   │   Python 3.8+ 标准库 · systemd 沙箱
│  SecWatch Agent (只读采集)│   5 MiB 离线队列 · SSLContext 复用
└────────────┬─────────────┘
             │ HTTPS + Bearer Token（增量上报 / 幂等回执）
             ▼
┌──────────────────────────────────────────────────────────┐
│  SecWatch Hub (单容器 · Python 3.11 标准库)               │
│  ├─ SQLite WAL 写入层：事务串行、事件去重、通知出箱        │
│  ├─ 只读分析通道：短生命周期 mode=ro 连接 + 超时中断保护   │
│  └─ 托管分发：Agent 脚本 / 安装器 / 传输校验原子升级      │
└────────────┬────────────────────────────────┬────────────┘
             ▼                                ▼
  零 CDN 原生单页看板 (SSE 实时推送)    Telegram 长轮询 / Webhook
```

### 关键工程设计

- **可靠性与断网自愈**：Agent 离线期间将事件写入 5 MiB 本地持久化队列，容量紧张时优先保留高危与严重事件；恢复连接后按序补报，Hub 端基于 `event_uid` 实现幂等去重与 30 天重放窗口防护。
- **可观测性（监控自身）**：内置采集器四态健康模型（正常 / 部分 / 失败 / 不可用），区分超时、权限不足、游标重置、日志熔断与数据源缺失，并记录异常区间与缺口提示。
- **读写隔离的跨节点分析**：跨多台主机的异常 IP 聚合查询使用短生命周期只读 SQLite 连接（`mode=ro`、`PRAGMA query_only=ON`、`busy_timeout=2000`）、3 秒进度中断保护、并发限制与 60 秒缓存，避免阻塞主库写入或 WAL checkpoint。
- **受鉴权分发与原子升级**：被控端升级通过 Hub 受鉴权端点拉取，比对同源响应头 SHA-256（防传输截断，默认信任 Hub 来源，不含独立离线签名校验）、通过语法检查后原子替换，重启后进行本地就绪检查，失败时自动回退。

---

## 三、核心安全能力矩阵

| 能力域 | 具体能力 |
| --- | --- |
| **入侵检测与关联** | SSH 登录与认证异常细分（区分密码失败、公钥失败、无效用户与连接中断）；**同源爆破后登录关联**（结合同批单调顺序快照与 15 分钟历史窗口，命中阈值自动升级为严重告警）；`sudo` / `su` 提权、账号变更、FIM 关键文件防篡改（含 systemd timer）、可疑进程与高危命令行检测。 |
| **网络、容器与代理可见性** | 新增监听端口监控；可选**关键监听端口停听与恢复告警**（连续两轮缺失触发，恢复自动抑制重复新端口告警）；Docker 特权容器与宿主机根目录挂载检测；**结构化容器异常退出取证**（采集退出码、`OOMKilled`、重启增量与受控错误分类，不自动拉取容器日志、不上传原始错误串）；Xray / sing-box / v2ray / frps 等持续连接访客可见（不记录目标域名）；FRP 日志探针与月流量配额预警（85% / 95% / 100%）。 |
| **智能降噪与跨节点分析** | 高危入侵事件留待人工审核，外围扫描拦截与 `INFO` 常规记录自动归档并保留归档原因说明；状态型告警随最新完整扫描自动复核；支持节点与规则作用域白名单、乐观并发批量处理、**跨节点异常 IP 聚合**与 TXT / CSV 导出（CSV 中和电子表格公式注入，覆盖 Unicode 空白、格式字符 `Cf` 与控制字符前导变体）。 |
| **控制面自身安全** | IP、账号与全局双层登录失败限流、陌生新 IP 登录告警、默认隐藏公网 IP 与 Webhook URL；纯标准库离线二维码 TOTP 两步验证；**128-bit 一次性恢复码**与服务端受限重绑会话（拦截全部业务接口，仅放行登出、状态查询与密码验证后的原子重绑）；**宿主机紧急救援 CLI**（签发单次恢复码并吊销旧会话，不关闭 2FA）；详情页只读排查命令置顶，手动处置/封禁参考命令置后并附复核提示（Hub 仅提供复制，不执行远程命令）。 |
| **告警通知与协同** | Telegram Bot 出站长轮询与通用 Webhook 独立渠道重试推送；支持在 Telegram 直接标记已处理、忽略、查看排查命令、二次确认加白及 `/status`、`/pending` 只读查询。 |

---

## 四、快速部署

### 1. 主控端（Docker Compose）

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

> **反代提示**：跨机 NPM 建议经 WireGuard / Tailscale 回源并参考 `npm-advanced.conf.example` 关闭缓冲以支持 SSE；同机 Caddy 可参考 `Caddyfile.example` 并将 `SECWATCH_BIND_ADDR` 设为 `127.0.0.1`。直发端口拓扑下 `X-Forwarded-For` 不可信，靠账号与全局登录失败桶防护；反代拓扑请显式配置 `SECWATCH_TRUSTED_PROXIES`。如需投递至内网 Webhook（默认关闭），可设置 `SECWATCH_ALLOW_PRIVATE_WEBHOOK=1`（仅放行 RFC1918 / ULA，仍严格禁止回环、链路本地、云元数据与 DNS 重绑定）。Telegram Bot Token 与交互开关可在看板「告警推送」页面直接配置。

### 2. 被控端（Debian / Ubuntu）

1. 登录看板进入 **「节点与系统设置」→「服务器节点」** 创建节点，复制一键安装命令到目标服务器执行（节点密钥仅展示一次）。
2. 手动安装可上传 `secwatch-agent/` 下 4 个文件至同一目录后执行：
   `sudo bash ./install-agent.sh --hub https://sec.example.com --token-stdin --name node`
3. 常用参数：`--web-logs`、`--frp-logs`、`--watch-services`、`--watch-ports`、`--critical-ports`、`--net-iface`、`--allow-http`、`--uninstall`。

---

## 五、日常运维与应急救援

- **主控端**：
  - 查看状态 / 日志：`docker compose ps` / `docker compose logs --tail=100 secwatch-hub`
  - 升级：`docker compose pull && docker compose up -d`（升级时建议先更新主控端，再更新被控端）
  - 停用：`docker compose down`（保留 `./data/secwatch.db` 数据卷）
- **被控端**：
  - 查看状态：`sudo systemctl status secwatch-agent`
  - 升级：`sudo secwatch-update`
  - 停用 / 卸载：`sudo systemctl stop secwatch-agent` / `sudo bash ./install-agent.sh --uninstall`
- **账号或全局锁定应急解锁**（在主控端通过容器运行用户 `10001` 执行，避免生成 root 属主 WAL/SHM 文件）：
  - 解锁指定账号：`docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --username <admin>`
  - 重置全局限流：`docker compose exec -u 10001 secwatch-hub python3 -m hub.cli unlock --global`
  - 仅重置失败计数水位，不删除审计日志、不要求 2FA、不影响单 IP 限流，并会记录一条 `HUB-900` 审计事件。
- **2FA 宿主机应急救援**（丢失验证器且无可用恢复码时执行）：
  - `docker compose exec -u 10001 secwatch-hub python3 -m hub.cli issue-recovery-code --username <admin>`
  - 该命令签发 1 个一次性紧急恢复码并吊销该账号所有现有会话，同时保持两步验证处于开启状态。

---

版本变更与升级说明请查看 [GitHub Releases](https://github.com/ohbaby30/secwatch/releases)。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
