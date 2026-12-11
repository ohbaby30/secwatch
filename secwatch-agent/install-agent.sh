#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/opt/secwatch-agent"
CONF_DIR="/etc/secwatch-agent"
STATE_DIR="/var/lib/secwatch-agent"
SERVICE_FILE="/etc/systemd/system/secwatch-agent.service"
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

HUB_URL=""
TOKEN=""
NODE_NAME="$(hostname)"
WEB_LOGS=""
FRP_LOGS=""
WATCH_SERVICES=""
WATCH_PORTS=""
NET_IFACE=""
INSECURE_TLS="0"
UNINSTALL="0"

usage() {
  cat <<EOF
用法:
  sudo bash install-agent.sh --hub https://sec.example.com --token <TOKEN> [--name my-vps]
  sudo bash install-agent.sh --uninstall

可选参数:
  --hub <URL>              主控端 Hub 地址 (必填)
  --token <TOKEN>          节点独立 Bearer Token (必填)
  --name <NAME>            节点名称 (默认当前 hostname)
  --web-logs <PATHS>       自定义 Caddy/Nginx 日志路径 (逗号分隔)
  --frp-logs <PATHS>       自定义 frps/frpc 日志路径 (逗号分隔)
  --watch-services <LIST>  额外追加监控的服务进程名 (内置已自动识别 xray/sing-box/frps 等)
  --watch-ports <PORTS>    额外监控活跃访客的本地端口 (逗号分隔)
  --net-iface <IFACE>      手动指定流量统计主网卡 (默认自动识别公网默认路由网卡)
  --insecure               允许自签名 HTTPS 证书 (仅测试用途)
  --uninstall              卸载服务与程序文件
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hub) HUB_URL="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    --name) NODE_NAME="${2:-}"; shift 2 ;;
    --web-logs) WEB_LOGS="${2:-}"; shift 2 ;;
    --frp-logs) FRP_LOGS="${2:-}"; shift 2 ;;
    --watch-services) WATCH_SERVICES="${2:-}"; shift 2 ;;
    --watch-ports) WATCH_PORTS="${2:-}"; shift 2 ;;
    --net-iface) NET_IFACE="${2:-}"; shift 2 ;;
    --insecure) INSECURE_TLS="1"; shift 1 ;;
    --uninstall) UNINSTALL="1"; shift 1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行此脚本。" >&2
  exit 1
fi

if [[ "$UNINSTALL" == "1" ]]; then
  systemctl disable --now secwatch-agent.service 2>/dev/null || true
  rm -f "$SERVICE_FILE" /usr/local/bin/secwatch-update
  rm -rf "$INSTALL_DIR" "$CONF_DIR" "$STATE_DIR"
  systemctl daemon-reload
  echo "SecWatch Agent 已卸载。"
  exit 0
fi

if [[ -z "$HUB_URL" || -z "$TOKEN" ]]; then
  usage
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "未检测到 python3，请先安装 python3 (apt-get update && apt-get install -y python3)。" >&2
  exit 1
fi

TMP_DL_DIR=""
cleanup_tmp() {
  if [[ -n "$TMP_DL_DIR" && -d "$TMP_DL_DIR" ]]; then
    rm -rf "$TMP_DL_DIR"
  fi
}
trap cleanup_tmp EXIT

fetch_from_hub() {
  local endpoint="$1"
  local dest="$2"
  local curl_flags=(-fsSL --connect-timeout 10 --max-time 30)
  if [[ "$INSECURE_TLS" == "1" ]]; then
    curl_flags+=(-k)
  fi
  if ! command -v curl >/dev/null 2>&1; then
    echo "在线拉取需要 curl，请先安装 curl (apt-get update && apt-get install -y curl)。" >&2
    exit 1
  fi
  curl "${curl_flags[@]}" -H "Authorization: Bearer ${TOKEN}" "${HUB_URL%/}${endpoint}" -o "$dest"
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
  if [[ -z "$TMP_DL_DIR" ]]; then
    TMP_DL_DIR="$(mktemp -d /tmp/secwatch-install.XXXXXX)"
  fi
  local dest="${TMP_DL_DIR}/${filename}"
  fetch_from_hub "$endpoint" "$dest"
  echo "$dest"
}

AGENT_SRC="$(resolve_asset "secwatch_agent.py" "/api/v1/agent/script")"
UPDATER_SRC="$(resolve_asset "secwatch-update" "/api/v1/agent/updater")"
TMPL_SRC="$(resolve_asset "secwatch-agent.service.tmpl" "/api/v1/agent/service-tmpl")"

python3 - "$AGENT_SRC" <<'PYEOF'
import ast, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    ast.parse(fh.read())
PYEOF

mkdir -p "$INSTALL_DIR" "$CONF_DIR" "$STATE_DIR"
install -m 0755 "$AGENT_SRC" "${INSTALL_DIR}/secwatch_agent.py"
install -m 0755 "$UPDATER_SRC" /usr/local/bin/secwatch-update

cat > "${CONF_DIR}/agent.env" <<EOF
SECWATCH_HUB_URL=${HUB_URL}
SECWATCH_TOKEN=${TOKEN}
SECWATCH_NODE_NAME=${NODE_NAME}
SECWATCH_STATE_DIR=${STATE_DIR}
SECWATCH_HEARTBEAT_INTERVAL=15
SECWATCH_SCAN_INTERVAL=30
SECWATCH_MAX_LINES_PER_TICK=2000
SECWATCH_WEB_LOGS=${WEB_LOGS}
SECWATCH_FRP_LOGS=${FRP_LOGS}
SECWATCH_WATCH_SERVICES=${WATCH_SERVICES}
SECWATCH_WATCH_PORTS=${WATCH_PORTS}
SECWATCH_NET_IFACE=${NET_IFACE}
EOF
if [[ "$INSECURE_TLS" == "1" ]]; then
  echo "SECWATCH_INSECURE_TLS=1" >> "${CONF_DIR}/agent.env"
fi
chmod 0600 "${CONF_DIR}/agent.env"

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
  SANDBOX_DIRECTIVES=$'NoNewPrivileges=true\nProtectSystem=strict\nReadWritePaths=/var/lib/secwatch-agent'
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
systemctl enable --now secwatch-agent.service
systemctl status secwatch-agent.service --no-pager -l || true
echo "SecWatch Agent 安装完成并已启动。"
