#!/usr/bin/env bash
# ==============================================================================
# BT-WAF: Build ngx_http_btwaf_module.so for an EXISTING Linux Nginx installation
# Does NOT replace or overwrite your existing nginx binary.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
MODULE_SRC="${ROOT_DIR}/nginx-module"
BUILD_WORK="${ROOT_DIR}/.build_nginx_mod"
OUT_DIR="${ROOT_DIR}/dist"

NGINX_BIN="${NGINX_BIN:-$(command -v nginx || true)}"
if [[ -z "${NGINX_BIN}" ]]; then
  for candidate in /usr/sbin/nginx /usr/local/nginx/sbin/nginx /www/server/nginx/sbin/nginx; do
    if [[ -x "${candidate}" ]]; then
      NGINX_BIN="${candidate}"
      break
    fi
  done
fi

if [[ -z "${NGINX_BIN}" || ! -x "${NGINX_BIN}" ]]; then
  echo "[ERROR] Existing nginx binary not found. Set NGINX_BIN=/path/to/nginx and retry."
  exit 1
fi

for cmd in gcc make curl tar; do
  if ! command -v "${cmd}" >/dev/null 2>&1; then
    echo "[ERROR] Missing required build tool: ${cmd}"
    echo "Please install Nginx module build dependencies first, e.g.:"
    echo "  sudo apt update && sudo apt install -y build-essential && sudo apt install -y libpcre3-dev zlib1g-dev libssl-dev"
    exit 1
  fi
done

V_OUT="$("${NGINX_BIN}" -V 2>&1)"
NGX_VER="$(echo "${V_OUT}" | sed -n 's/.*nginx\/\([0-9.]*\).*/\1/p' | head -n1)"

if [[ -z "${NGX_VER}" ]]; then
  echo "[ERROR] Could not parse Nginx version from: ${NGINX_BIN} -V"
  exit 1
fi

echo "[INFO] Detected existing Nginx: ${NGINX_BIN} (version ${NGX_VER})"

mkdir -p "${BUILD_WORK}" "${OUT_DIR}"
cd "${BUILD_WORK}"

TARBALL="nginx-${NGX_VER}.tar.gz"
if [[ ! -f "${TARBALL}" ]]; then
  echo "[INFO] Downloading official nginx-${NGX_VER} source headers..."
  curl -fSL "https://nginx.org/download/${TARBALL}" -o "${TARBALL}"
fi

rm -rf "nginx-${NGX_VER}"
tar -xzf "${TARBALL}"
cd "nginx-${NGX_VER}"

# Extract existing configure arguments (excluding third-party --add-module/--add-dynamic-module paths
# that may not exist on the machine) so NGX_MODULE_SIGNATURE ABI matches the running nginx binary 100%.
RAW_ARGS="$(echo "${V_OUT}" | sed -n 's/^configure arguments: //p' | head -n1)"

CLEAN_ARGS=()
eval "set -- ${RAW_ARGS}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --add-module=*|--add-dynamic-module=*)
      shift
      ;;
    *)
      CLEAN_ARGS+=("$1")
      shift
      ;;
  esac
done

echo "[INFO] Configuring dynamic module build against nginx-${NGX_VER}..."
if ./configure "${CLEAN_ARGS[@]}" --with-compat --add-dynamic-module="${MODULE_SRC}"; then
  echo "[INFO] Exact ABI configure succeeded."
else
  echo "[WARN] Full configure flags require extra dev headers; falling back to --with-compat..."
  ./configure --with-compat --add-dynamic-module="${MODULE_SRC}"
fi

make modules -j"$(nproc || echo 2)"

SO_FILE="objs/ngx_http_btwaf_module.so"
if [[ ! -f "${SO_FILE}" ]]; then
  echo "[ERROR] Dynamic module build failed: ${SO_FILE} not produced."
  exit 1
fi

cp -f "${SO_FILE}" "${OUT_DIR}/ngx_http_btwaf_module.so"
echo "======================================================================"
echo "[SUCCESS] Built dynamic module: ${OUT_DIR}/ngx_http_btwaf_module.so"
echo "To install into your existing Nginx modules directory, run:"
echo "  sudo bash ${SCRIPT_DIR}/install.sh"
echo "======================================================================"
