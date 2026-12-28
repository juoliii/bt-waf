#!/usr/bin/env bash
# ==============================================================================
# BT-WAF: Safe Uninstaller for Linux Nginx & systemd Service
#
# Usage:
#   sudo bash scripts/uninstall.sh              # Uninstall module & service, keep /opt/btwaf/data
#   sudo bash scripts/uninstall.sh --purge      # Uninstall everything AND delete /opt/btwaf/data
#   sudo bash scripts/uninstall.sh --purge -y   # Non-interactive full purge
# ==============================================================================
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/btwaf}"
SERVICE_NAME="bt-waf.service"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}"

PURGE_DATA=0
ASSUME_YES=0
FORCE_UNMOUNT=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -p|--purge)
      PURGE_DATA=1
      shift
      ;;
    -y|--yes)
      ASSUME_YES=1
      shift
      ;;
    -f|--force)
      FORCE_UNMOUNT=1
      shift
      ;;
    -h|--help)
      echo "Usage: sudo bash scripts/uninstall.sh [--purge] [-y|--yes] [--force]"
      echo "  --purge, -p   Also delete ${INSTALL_DIR}/data (rules, logs, uploaded SSL certs, backups)"
      echo "  --yes,   -y   Skip interactive confirmation prompt"
      echo "  --force, -f   Continue uninstalling files even if nginx -t reports warnings"
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1 (use --help for usage)"
      exit 1
      ;;
  esac
done

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[ERROR] Please run uninstall.sh as root (e.g. sudo bash scripts/uninstall.sh)"
  exit 1
fi

if [[ "${ASSUME_YES}" -ne 1 ]]; then
  if [[ "${PURGE_DATA}" -eq 1 ]]; then
    read -r -p "[WARN] This will uninstall BT-WAF AND permanently delete ${INSTALL_DIR}/data (including logs, rules & SSL certs). Continue? [y/N] " ans
  else
    read -r -p "[INFO] Uninstall BT-WAF service and unmount from Nginx (preserving ${INSTALL_DIR}/data)? [y/N] " ans
  fi
  case "${ans}" in
    [yY]|[yY][eE][sS]) ;;
    *)
      echo "[INFO] Uninstall cancelled."
      exit 0
      ;;
  esac
fi

# Helper: find and terminate all running bt-waf-server processes (even if binary/service file was already deleted)
stop_btwaf_processes() {
  local pids=()
  local proc_dir pid comm exe
  for proc_dir in /proc/[0-9]*; do
    [[ -d "${proc_dir}" ]] || continue
    pid="${proc_dir#/proc/}"
    [[ "${pid}" == "$$" ]] && continue
    comm=""
    exe=""
    if [[ -r "${proc_dir}/comm" ]]; then
      comm="$(<"${proc_dir}/comm")" || comm=""
    fi
    if [[ -L "${proc_dir}/exe" ]]; then
      exe="$(readlink "${proc_dir}/exe" 2>/dev/null || true)"
    fi
    if [[ "${comm}" == bt-waf-server* ]] || [[ "${exe}" == */bt-waf-server* ]]; then
      pids+=("${pid}")
    fi
  done

  if [[ "${#pids[@]}" -gt 0 ]]; then
    echo "[INFO] Stopping running bt-waf-server process(es) (PID: ${pids[*]})..."
    kill -TERM "${pids[@]}" 2>/dev/null || true

    local i alive p
    for i in 1 2 3 4 5 6; do
      alive=0
      for p in "${pids[@]}"; do
        if kill -0 "${p}" 2>/dev/null; then
          alive=1
          break
        fi
      done
      [[ "${alive}" -eq 0 ]] && break
      sleep 0.5
    done

    for p in "${pids[@]}"; do
      if kill -0 "${p}" 2>/dev/null; then
        echo "[WARN] Force killing stubborn bt-waf-server PID ${p}..."
        kill -KILL "${p}" 2>/dev/null || true
      fi
    done
  fi
}

# ------------------------------------------------------------------------------
# 1. Locate existing Nginx binary, nginx.conf, and modules directory
# ------------------------------------------------------------------------------
NGINX_BIN="${NGINX_BIN:-$(command -v nginx || true)}"
for candidate in /usr/sbin/nginx /usr/local/nginx/sbin/nginx /www/server/nginx/sbin/nginx; do
  if [[ -z "${NGINX_BIN}" && -x "${candidate}" ]]; then
    NGINX_BIN="${candidate}"
  fi
done

NGX_CONF="/etc/nginx/nginx.conf"
MOD_PATH="/etc/nginx/modules"

if [[ -n "${NGINX_BIN}" && -x "${NGINX_BIN}" ]]; then
  V_OUT="$("${NGINX_BIN}" -V 2>&1)"
  PARSED_CONF="$(sed -n 's/.*--conf-path=\([^ ]*\).*/\1/p' <<<"${V_OUT}")"
  PARSED_PREFIX="$(sed -n 's/.*--prefix=\([^ ]*\).*/\1/p' <<<"${V_OUT}")"
  PARSED_MOD="$(sed -n 's/.*--modules-path=\([^ ]*\).*/\1/p' <<<"${V_OUT}")"

  PARSED_CONF="${PARSED_CONF%%$'\n'*}"
  PARSED_PREFIX="${PARSED_PREFIX%%$'\n'*}"
  PARSED_MOD="${PARSED_MOD%%$'\n'*}"

  NGX_CONF="${PARSED_CONF:-/etc/nginx/nginx.conf}"
  NGX_PREFIX="${PARSED_PREFIX:-/etc/nginx}"
  MOD_PATH="${PARSED_MOD:-${NGX_PREFIX}/modules}"
fi

# ------------------------------------------------------------------------------
# 2. Safely unmount load_module & include from nginx.conf BEFORE deleting .so
# ------------------------------------------------------------------------------
if [[ -f "${NGX_CONF}" ]] && { grep -q "ngx_http_btwaf_module\.so" "${NGX_CONF}" || grep -q "${INSTALL_DIR}/data/nginx/sites" "${NGX_CONF}"; }; then
  PRE_UNINSTALL_BAK="${NGX_CONF}.btwaf.pre_uninstall.$(date +%Y%m%d%H%M%S)"
  cp -a "${NGX_CONF}" "${PRE_UNINSTALL_BAK}"
  echo "[INFO] Backed up current nginx.conf -> ${PRE_UNINSTALL_BAK}"

  sed -i '/ngx_http_btwaf_module\.so/d' "${NGX_CONF}"
  sed -i "\|${INSTALL_DIR}/data/nginx/sites|d" "${NGX_CONF}"

  if [[ -n "${NGINX_BIN}" && -x "${NGINX_BIN}" ]]; then
    echo "[INFO] Verifying Nginx configuration syntax (nginx -t)..."
    if "${NGINX_BIN}" -t -c "${NGX_CONF}"; then
      if pgrep -x nginx >/dev/null 2>&1; then
        "${NGINX_BIN}" -s reload -c "${NGX_CONF}" || true
        echo "[INFO] Nginx smoothly reloaded (ngx_http_btwaf_module unloaded)."
      fi
    else
      if [[ "${FORCE_UNMOUNT}" -ne 1 ]]; then
        echo "[ERROR] nginx -t failed after removing BT-WAF lines (check if custom conf files still reference btwaf directives)."
        echo "[ERROR] Restoring ${NGX_CONF} from ${PRE_UNINSTALL_BAK} to keep Nginx healthy. Pass --force to override."
        cp -f "${PRE_UNINSTALL_BAK}" "${NGX_CONF}"
        exit 1
      else
        echo "[WARN] nginx -t reported errors, continuing due to --force."
      fi
    fi
  fi
fi

# ------------------------------------------------------------------------------
# 3. Stop, disable, and remove bt-waf systemd service + kill orphan processes
#    (Direct systemctl stop avoids SIGPIPE trap from `list-unit-files | grep -q` under pipefail)
# ------------------------------------------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  echo "[INFO] Stopping and disabling ${SERVICE_NAME}..."
  systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
  systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
  systemctl kill --signal=SIGTERM "${SERVICE_NAME}" 2>/dev/null || true

  rm -f "${SERVICE_FILE}" "/lib/systemd/system/${SERVICE_NAME}" "/usr/lib/systemd/system/${SERVICE_NAME}"
  systemctl daemon-reload 2>/dev/null || true
  systemctl reset-failed "${SERVICE_NAME}" 2>/dev/null || true
fi

# Ensure any orphaned or manually-launched bt-waf-server process is terminated
stop_btwaf_processes

# Clean up any leftover socket files
rm -f /var/run/btwaf.sock /tmp/btwaf.sock

# ------------------------------------------------------------------------------
# 4. Remove dynamic module .so and control-plane binary
# ------------------------------------------------------------------------------
SO_TARGET="${MOD_PATH}/ngx_http_btwaf_module.so"
if [[ -f "${SO_TARGET}" ]]; then
  rm -f "${SO_TARGET}"
  echo "[INFO] Removed dynamic module ${SO_TARGET}"
fi

if [[ -f "${INSTALL_DIR}/bt-waf-server" ]]; then
  rm -f "${INSTALL_DIR}/bt-waf-server"
  echo "[INFO] Removed binary ${INSTALL_DIR}/bt-waf-server"
fi

# ------------------------------------------------------------------------------
# 5. Handle data directory (/opt/btwaf/data)
# ------------------------------------------------------------------------------
if [[ "${PURGE_DATA}" -eq 1 ]]; then
  if [[ -d "${INSTALL_DIR}" ]]; then
    rm -rf "${INSTALL_DIR}"
    echo "[INFO] Purged installation & data directory ${INSTALL_DIR}"
  fi
else
  if [[ -d "${INSTALL_DIR}/data" ]]; then
    echo "[INFO] Preserved runtime data, rules, logs & SSL certs in: ${INSTALL_DIR}/data"
    echo "       (Run 'sudo bash scripts/uninstall.sh --purge' to delete data as well)"
  fi
fi

echo "======================================================================"
echo "[SUCCESS] BT-WAF service stopped and cleanly uninstalled."
echo "======================================================================"
