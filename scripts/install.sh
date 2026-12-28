#!/usr/bin/env bash
# ==============================================================================
# BT-WAF: Non-invasive installer for an existing Linux Nginx server
# 1. Copies ngx_http_btwaf_module.so into Nginx's modules directory
# 2. Installs bt-waf-server systemd service (/opt/btwaf)
# 3. Safely backs up nginx.conf and mounts load_module + include (auto-reverts if nginx -t fails!)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
INSTALL_DIR="/opt/btwaf"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] Please run install.sh as root (sudo bash scripts/install.sh)"
  exit 1
fi

NGINX_BIN="${NGINX_BIN:-$(command -v nginx || true)}"
for candidate in /usr/sbin/nginx /usr/local/nginx/sbin/nginx /www/server/nginx/sbin/nginx; do
  if [[ -z "${NGINX_BIN}" && -x "${candidate}" ]]; then
    NGINX_BIN="${candidate}"
  fi
done

if [[ -z "${NGINX_BIN}" ]]; then
  echo "[ERROR] Existing nginx binary not found."
  exit 1
fi

V_OUT="$("${NGINX_BIN}" -V 2>&1)"
NGX_CONF="$(echo "${V_OUT}" | sed -n 's/.*--conf-path=\([^ ]*\).*/\1/p' | head -n1)"
NGX_PREFIX="$(echo "${V_OUT}" | sed -n 's/.*--prefix=\([^ ]*\).*/\1/p' | head -n1)"
MOD_PATH="$(echo "${V_OUT}" | sed -n 's/.*--modules-path=\([^ ]*\).*/\1/p' | head -n1)"

NGX_CONF="${NGX_CONF:-/etc/nginx/nginx.conf}"
NGX_PREFIX="${NGX_PREFIX:-/etc/nginx}"
MOD_PATH="${MOD_PATH:-${NGX_PREFIX}/modules}"

if [[ ! -f "${DIST_DIR}/ngx_http_btwaf_module.so" ]]; then
  echo "[INFO] ngx_http_btwaf_module.so not found in dist/, building now..."
  NGINX_BIN="${NGINX_BIN}" bash "${SCRIPT_DIR}/build_nginx_module.sh"
fi

HOST_ARCH="amd64"
case "$(uname -m)" in
  aarch64|arm64) HOST_ARCH="arm64" ;;
  armv7l|armv6l) HOST_ARCH="arm" ;;
esac

SERVER_BIN="${DIST_DIR}/bt-waf-server-linux-${HOST_ARCH}"
if [[ ! -f "${SERVER_BIN}" && -f "${DIST_DIR}/bt-waf-server" ]]; then
  SERVER_BIN="${DIST_DIR}/bt-waf-server"
fi
if [[ ! -f "${SERVER_BIN}" ]]; then
  echo "[INFO] Go control plane binary not found in dist/, building via scripts/build_go.sh ..."
  bash "${SCRIPT_DIR}/build_go.sh" --arch "${HOST_ARCH}"
  SERVER_BIN="${DIST_DIR}/bt-waf-server-linux-${HOST_ARCH}"
fi
if [[ ! -f "${SERVER_BIN}" ]]; then
  echo "[ERROR] Control plane binary not found at ${SERVER_BIN}. Build it first: bash scripts/build_go.sh"
  exit 1
fi

mkdir -p "${MOD_PATH}" "${INSTALL_DIR}/data/nginx/sites"
cp -f "${DIST_DIR}/ngx_http_btwaf_module.so" "${MOD_PATH}/ngx_http_btwaf_module.so"
cp -f "${SERVER_BIN}" "${INSTALL_DIR}/bt-waf-server"
chmod +x "${INSTALL_DIR}/bt-waf-server"

# Register and start systemd service first so 00_btwaf_core.conf is initialized
cat >/etc/systemd/system/bt-waf.service <<EOF
[Unit]
Description=BT-WAF Control Plane & Visual Gateway Console
After=network.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/bt-waf-server -data ${INSTALL_DIR}/data -listen :9443
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now bt-waf.service
sleep 1

# Non-invasively inject load_module and include into nginx.conf with backup & nginx -t rollback protection
BACKUP_CONF="${NGX_CONF}.btwaf.bak.$(date +%Y%m%d%H%M%S)"
cp -a "${NGX_CONF}" "${BACKUP_CONF}"

SO_FULL="${MOD_PATH}/ngx_http_btwaf_module.so"
INC_GLOB="${INSTALL_DIR}/data/nginx/sites/*.conf"

if ! grep -q "ngx_http_btwaf_module.so" "${NGX_CONF}"; then
  sed -i "1i load_module ${SO_FULL};" "${NGX_CONF}"
fi

if ! grep -q "${INSTALL_DIR}/data/nginx/sites" "${NGX_CONF}"; then
  sed -i "/http[[:space:]]*{/a \    include ${INC_GLOB};" "${NGX_CONF}"
fi

if "${NGINX_BIN}" -t -c "${NGX_CONF}"; then
  "${NGINX_BIN}" -s reload -c "${NGX_CONF}" || true
  echo "======================================================================"
  echo "[SUCCESS] BT-WAF mounted cleanly into existing Nginx!"
  echo "  Panel URL       : http://<server-ip>:9443"
  echo "  Admin Setup     : Open Panel URL to initialize your admin account"
  echo "  Config Backup   : ${BACKUP_CONF}"
  echo "======================================================================"
else
  echo "[ERROR] nginx -t precheck failed! Automatically restoring original ${NGX_CONF}..."
  cp -f "${BACKUP_CONF}" "${NGX_CONF}"
  exit 1
fi
