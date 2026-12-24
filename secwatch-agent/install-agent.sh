#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/secwatch-agent"
CONF_DIR="/etc/secwatch-agent"
STATE_DIR="/var/lib/secwatch-agent"
SERVICE_FILE="/etc/systemd/system/secwatch-agent.service"
UPDATER_PATH="/usr/local/bin/secwatch-update"
SMART_UNIT="/etc/systemd/system/secwatch-smart"
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

HUB_URL=""
TOKEN="${SECWATCH_TOKEN:-}"
unset SECWATCH_TOKEN
TOKEN_ARG="0"
TOKEN_STDIN="0"
NODE_NAME="$(hostname 2>/dev/null || uname -n)"
WEB_LOGS=""
FRP_LOGS=""
WATCH_SERVICES=""
WATCH_PORTS=""
CRITICAL_PORTS=""
NET_IFACE=""
INSECURE_TLS="0"
ALLOW_HTTP="${SECWATCH_ALLOW_HTTP:-0}"
UNINSTALL="0"

usage() {
  cat <<EOF
用法:
  sudo bash install-agent.sh --hub https://sec.example.com --token-stdin [--name node]
  sudo bash install-agent.sh --uninstall

可选参数:
  --hub <URL>              主控端 Hub 地址 (必填)
  --token-stdin           从标准输入读入节点密钥
  SECWATCH_TOKEN         也可从环境变量传入节点密钥
  --token <TOKEN>          兼容旧用法，密钥会进入进程参数
  --name <NAME>            节点名称 (默认当前 hostname)
  --web-logs <PATHS>       自定义 Caddy/Nginx 日志路径 (逗号分隔)
  --frp-logs <PATHS>       自定义 frps/frpc 日志路径 (逗号分隔)
  --watch-services <LIST>  额外追加监控的服务进程名 (内置已自动识别 xray/sing-box/frps 等)
  --watch-ports <PORTS>    额外监控活跃访客的本地端口 (逗号分隔)
  --critical-ports <LIST>  关键监听端口停听告警列表，如 tcp/22,tcp/443,udp/51820 (默认关闭)
  --net-iface <IFACE>      手动指定流量统计主网卡 (默认自动识别公网默认路由网卡)
  --insecure               允许自签名 HTTPS 证书 (仅测试用途)
  --allow-http             允许明文 HTTP (仅本地测试)
  --uninstall              卸载服务与程序文件
EOF
}

while [[ $# -gt 0 ]]; do
  if [[ "$1" =~ [[:cntrl:]] ]]; then
    echo "安装参数不能包含控制字符。" >&2
    exit 1
  fi
  case "$1" in
    --hub|--token|--name|--web-logs|--frp-logs|--watch-services|--watch-ports|--critical-ports|--net-iface)
      if [[ $# -lt 2 || "$2" =~ [[:cntrl:]] ]]; then
        echo "安装参数缺少值或包含控制字符。" >&2
        exit 1
      fi
      case "$1" in
        --hub) HUB_URL="$2" ;;
        --token) TOKEN="$2"; TOKEN_ARG="1" ;;
        --name) NODE_NAME="$2" ;;
        --web-logs) WEB_LOGS="$2" ;;
        --frp-logs) FRP_LOGS="$2" ;;
        --watch-services) WATCH_SERVICES="$2" ;;
        --watch-ports) WATCH_PORTS="$2" ;;
        --critical-ports) CRITICAL_PORTS="$2" ;;
        --net-iface) NET_IFACE="$2" ;;
      esac
      shift 2 ;;
    --token-stdin) TOKEN_STDIN="1"; shift ;;
    --insecure) INSECURE_TLS="1"; shift 1 ;;
    --allow-http) ALLOW_HTTP="1"; shift ;;
    --uninstall) UNINSTALL="1"; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知安装参数。" >&2; usage; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行此脚本。" >&2
  exit 1
fi

lock_update() {
  if [[ -L "$STATE_DIR" || -L "$STATE_DIR/update.lock" ]]; then
    echo "状态目录与更新锁不能是符号链接。" >&2
    exit 1
  fi
  (umask 077; touch -- "$STATE_DIR/update.lock")
  exec 9>>"$STATE_DIR/update.lock"
  if ! flock -n 9; then
    echo "已有 SecWatch 安装或更新正在运行。" >&2
    exit 1
  fi
}

if [[ "$UNINSTALL" == "1" ]]; then
  if [[ -d "$STATE_DIR" || -L "$STATE_DIR" ]]; then
    lock_update
  fi
  systemctl disable --now secwatch-agent.service 2>/dev/null || true
  systemctl disable --now secwatch-smart.timer 2>/dev/null || true
  systemctl stop secwatch-smart.service 2>/dev/null || true
  rm -f "$SERVICE_FILE" "$UPDATER_PATH" "$UPDATER_PATH.bak" "$SMART_UNIT.service" "$SMART_UNIT.timer"
  rm -rf /run/secwatch-smart
  rm -rf "$INSTALL_DIR" "$CONF_DIR" "$STATE_DIR"
  systemctl daemon-reload
  echo "SecWatch Agent 已卸载。"
  exit 0
fi

if [[ "$TOKEN_STDIN" == "1" ]]; then
  if [[ "$TOKEN_ARG" == "1" ]]; then
    echo "请使用单一密钥输入方式。" >&2
    exit 1
  fi
  if [[ -t 0 ]]; then
    IFS= read -r -s -p "节点长期密钥: " TOKEN || exit 1
    printf '\n' >&2
  else
    if IFS= read -r -d '' TOKEN; then
      echo "密钥不能包含 NUL。" >&2
      exit 1
    fi
    TOKEN="${TOKEN%$'\n'}"
  fi
fi
if [[ "$TOKEN" =~ [[:cntrl:]] || "$NODE_NAME" =~ [[:cntrl:]] ]]; then
  echo "安装参数不能包含控制字符。" >&2
  exit 1
fi

if [[ -z "$HUB_URL" || -z "$TOKEN" ]]; then
  usage
  exit 1
fi
case "$HUB_URL" in
  https://?*) ;;
  http://?*)
    if [[ "$ALLOW_HTTP" != "1" ]]; then
      echo "Hub 必须使用 HTTPS，HTTP 仅供显式开启的本地测试。" >&2
      exit 1
    fi ;;
  *) echo "Hub 地址必须是有效的 HTTPS URL。" >&2; exit 1 ;;
esac

if command -v dnf >/dev/null 2>&1; then
  PKG_INSTALL="dnf install -y"
  SSH_CLIENT="openssh-clients"
else
  PKG_INSTALL="apt-get update && apt-get install -y"
  SSH_CLIENT="openssh-client"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "未检测到 python3，请先安装 python3 (${PKG_INSTALL} python3)。" >&2
  exit 1
fi

TMP_DL_DIR=""
TMP_ENV=""
cleanup_tmp() {
  if [[ -n "$TMP_DL_DIR" && -d "$TMP_DL_DIR" ]]; then
    rm -rf "$TMP_DL_DIR"
  fi
  if [[ -n "$TMP_ENV" && -f "$TMP_ENV" ]]; then
    rm -f "$TMP_ENV"
  fi
}
trap cleanup_tmp EXIT

fetch_from_hub() {
  local endpoint="$1"
  local dest="$2"
  local protocols="=https"
  if [[ "$ALLOW_HTTP" == "1" ]]; then
    protocols="=http,https"
  fi
  local curl_flags=(-q -fsS --proto "$protocols" --connect-timeout 10 --max-time 30)
  if [[ "$INSECURE_TLS" == "1" ]]; then
    curl_flags+=(-k)
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "在线拉取需要 curl，请先安装 curl (${PKG_INSTALL} curl)。" >&2
    exit 1
  fi
  printf 'Authorization: Bearer %s\n' "$TOKEN" |
    curl "${curl_flags[@]}" --header @- -o "$dest" -- "${HUB_URL%/}${endpoint}" || return 1
  if [[ ! -s "$dest" ]]; then
    echo "从 Hub 拉取 ${endpoint} 失败或内容为空。" >&2
    exit 1
  fi
}

resolve_asset() {
  local filename="$1"
  local endpoint="$2"
  if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/${filename}" ]]; then
    echo "${SCRIPT_DIR}/${filename}"
    return 0
  fi
  local dest="${TMP_DL_DIR}/${filename}"
  fetch_from_hub "$endpoint" "$dest" || return 1
  echo "$dest"
}

if [[ -z "$SCRIPT_DIR" || ! -f "$SCRIPT_DIR/secwatch_agent.py" ||
      ! -f "$SCRIPT_DIR/secwatch-update" || ! -f "$SCRIPT_DIR/secwatch-agent.service.tmpl" ]]; then
  TMP_DL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/secwatch-install.XXXXXX")"
fi
AGENT_SRC="$(resolve_asset "secwatch_agent.py" "/api/v1/agent/script")"
UPDATER_SRC="$(resolve_asset "secwatch-update" "/api/v1/agent/updater")"
TMPL_SRC="$(resolve_asset "secwatch-agent.service.tmpl" "/api/v1/agent/service-tmpl")"

python3 - "$AGENT_SRC" <<'PYEOF'
import ast, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    ast.parse(fh.read())
PYEOF

if [[ -L "$CONF_DIR" || -L "$STATE_DIR" ]]; then
  echo "配置与状态目录必须是实际目录。" >&2
  exit 1
fi
install -d -m 0700 -o 0 -g 0 "$CONF_DIR" "$STATE_DIR"
lock_update
mkdir -p "$INSTALL_DIR"
install -m 0755 "$AGENT_SRC" "${INSTALL_DIR}/secwatch_agent.py"
install -m 0755 "$UPDATER_SRC" "$UPDATER_PATH"

write_env() {
  local value="$2"
  value=${value//\\/\\\\}
  value=${value//\"/\\\"}
  printf '%s="%s"\n' "$1" "$value"
}

TMP_ENV="$(umask 077; mktemp "${CONF_DIR}/agent.env.XXXXXX")"
{
  write_env SECWATCH_HUB_URL "$HUB_URL"
  write_env SECWATCH_TOKEN "$TOKEN"
  write_env SECWATCH_NODE_NAME "$NODE_NAME"
  write_env SECWATCH_STATE_DIR "$STATE_DIR"
  write_env SECWATCH_HEARTBEAT_INTERVAL 15
  write_env SECWATCH_SCAN_INTERVAL 30
  write_env SECWATCH_MAX_LINES_PER_TICK 2000
  write_env SECWATCH_WEB_LOGS "$WEB_LOGS"
  write_env SECWATCH_FRP_LOGS "$FRP_LOGS"
  echo '# 仅填写额外的监听进程名，用英文逗号分隔。留空仍会监控内置名单。'
  write_env SECWATCH_WATCH_SERVICES "$WATCH_SERVICES"
  write_env SECWATCH_WATCH_PORTS "$WATCH_PORTS"
  write_env SECWATCH_CRITICAL_PORTS "$CRITICAL_PORTS"
  write_env SECWATCH_NET_IFACE "$NET_IFACE"
  write_env SECWATCH_INSECURE_TLS "$INSECURE_TLS"
  if [[ "$ALLOW_HTTP" == "1" ]]; then
    write_env SECWATCH_ALLOW_HTTP 1
  fi
} > "$TMP_ENV"
mv -f -- "$TMP_ENV" "${CONF_DIR}/agent.env"

# Detect container virtualization (e.g., PVE LXC / OpenVZ) to keep systemd unit compatible
IS_CONTAINER="0"
if command -v systemd-detect-virt >/dev/null 2>&1; then
  if systemd-detect-virt --container --quiet; then
    IS_CONTAINER="1"
  fi
fi

if [[ "$IS_CONTAINER" == "1" ]]; then
  RESOURCE_LIMITS="# Container virtualization detected: cgroup/sandbox directives relaxed"
  SANDBOX_DIRECTIVES="NoNewPrivileges=true"
  echo "[提示] 检测到容器化环境 (LXC/OpenVZ)，已自动兼容降级 systemd 挂载沙箱。"
else
  RESOURCE_LIMITS=$'CPUQuota=10%\nMemoryMax=80M'
  SANDBOX_DIRECTIVES=$'NoNewPrivileges=true\nProtectSystem=strict\nReadWritePaths=/var/lib/secwatch-agent\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nPrivateDevices=yes'
fi

python3 - "$TMPL_SRC" "$SERVICE_FILE" "$RESOURCE_LIMITS" "$SANDBOX_DIRECTIVES" <<'PYEOF'
import sys
tmpl_path, out_path, res_limits, sandbox = sys.argv[1:5]
with open(tmpl_path, "r", encoding="utf-8") as fh:
    content = fh.read()
content = content.replace("__RESOURCE_LIMITS__", res_limits).replace("__SANDBOX_DIRECTIVES__", sandbox)
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(content)
PYEOF

systemctl daemon-reload
if systemctl is-active --quiet secwatch-agent.service; then
  systemctl enable secwatch-agent.service
  systemctl restart secwatch-agent.service
else
  systemctl enable --now secwatch-agent.service
fi
rm -f "$STATE_DIR/update-pending.json"
systemctl status secwatch-agent.service --no-pager -l || true
python3 "$UPDATER_PATH" --sync-disk-health || true
if ! command -v ssh-keygen >/dev/null 2>&1; then
  echo "[提示] 未找到 ssh-keygen，后续更新需要用它验证签名，请执行: ${PKG_INSTALL} ${SSH_CLIENT}"
fi
echo "SecWatch Agent 安装完成并已启动。"
