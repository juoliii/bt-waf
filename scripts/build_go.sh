#!/usr/bin/env bash
# ==============================================================================
# BT-WAF: Build Go Control Plane Single Binary on Linux (CGO_ENABLED=0)
# - Automatically builds Vue 3 frontend into server/webdist (for go:embed) if npm is available
# - Supports --skip-web (only compile Go), --test (run go test), and --arch <amd64|arm64>
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
WEB_DIR="${ROOT_DIR}/web"
SERVER_DIR="${ROOT_DIR}/server"
WEBDIST_DIR="${SERVER_DIR}/webdist"
DIST_DIR="${ROOT_DIR}/dist"

SKIP_WEB=0
RUN_TESTS=0
TARGET_OS="${GOOS:-linux}"
TARGET_ARCH="${GOARCH:-}"

usage() {
  cat <<EOF
Usage: bash scripts/build_go.sh [options]

Options:
  -s, --skip-web       Skip building Vue 3 frontend (web/), compile Go backend directly
  -t, --test           Run Go unit & integration tests before building binary
  -a, --arch <arch>    Target CPU architecture (default: auto-detect, e.g. amd64 / arm64)
  -h, --help           Show this help message

Environment overrides:
  GO_BIN               Path to go executable (default: auto-detect)
  GOPROXY              Go module proxy (default: https://goproxy.cn,direct)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -s|--skip-web)
      SKIP_WEB=1
      shift
      ;;
    -t|--test)
      RUN_TESTS=1
      shift
      ;;
    -a|--arch)
      TARGET_ARCH="${2:-}"
      if [[ -z "${TARGET_ARCH}" ]]; then
        echo "[ERROR] --arch requires a value (e.g. amd64 or arm64)"
        exit 1
      fi
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1"
      usage
      exit 1
      ;;
  esac
done

# 1. Detect target architecture if not specified
if [[ -z "${TARGET_ARCH}" ]]; then
  UNAME_M="$(uname -m)"
  case "${UNAME_M}" in
    x86_64|amd64)
      TARGET_ARCH="amd64"
      ;;
    aarch64|arm64)
      TARGET_ARCH="arm64"
      ;;
    armv7l|armv6l)
      TARGET_ARCH="arm"
      ;;
    *)
      TARGET_ARCH="amd64"
      echo "[WARN] Unrecognized architecture '${UNAME_M}', defaulting GOARCH=amd64"
      ;;
  esac
fi

# 2. Locate Go compiler (including /usr/local/go/bin when not in sudo/non-login PATH)
GO_BIN="${GO_BIN:-$(command -v go || true)}"
if [[ -z "${GO_BIN}" ]]; then
  for candidate in /usr/local/go/bin/go /snap/bin/go "${HOME:-/root}/sdk/go/bin/go"; do
    if [[ -x "${candidate}" ]]; then
      GO_BIN="${candidate}"
      export PATH="$(dirname "${candidate}"):${PATH}"
      break
    fi
  done
fi

if [[ -z "${GO_BIN}" || ! -x "${GO_BIN}" ]]; then
  echo "[ERROR] Go compiler not found! Please install Go 1.22+ first, e.g.:"
  echo "  Ubuntu/Debian : sudo apt update && sudo apt install -y golang-go"
  echo "  Official Go   : https://go.dev/dl/ (extract to /usr/local/go)"
  exit 1
fi

echo "==> Go Toolchain : $("${GO_BIN}" version)"
echo "==> Target       : ${TARGET_OS}/${TARGET_ARCH} (CGO_ENABLED=0)"

# 3. Ensure server/webdist exists for //go:embed all:webdist
mkdir -p "${WEBDIST_DIR}" "${DIST_DIR}"
if [[ ! -f "${WEBDIST_DIR}/.gitkeep" ]]; then
  touch "${WEBDIST_DIR}/.gitkeep"
fi

# 4. Build Vue 3 frontend unless --skip-web is set
if [[ "${SKIP_WEB}" -eq 0 ]]; then
  NPM_BIN="${NPM_BIN:-$(command -v npm || true)}"
  if [[ -z "${NPM_BIN}" && -d "${HOME:-/root}/.nvm/versions/node" ]]; then
    LATEST_NVM_NPM="$(ls -1 "${HOME:-/root}"/.nvm/versions/node/*/bin/npm 2>/dev/null | tail -n1 || true)"
    if [[ -n "${LATEST_NVM_NPM}" && -x "${LATEST_NVM_NPM}" ]]; then
      NPM_BIN="${LATEST_NVM_NPM}"
      export PATH="$(dirname "${NPM_BIN}"):${PATH}"
    fi
  fi

  if [[ -n "${NPM_BIN}" && -x "${NPM_BIN}" ]]; then
    echo "==> [1/2] Building Vue 3 frontend (web -> server/webdist)..."
    pushd "${WEB_DIR}" >/dev/null
    if [[ ! -d "node_modules" ]]; then
      "${NPM_BIN}" install --no-audit --no-fund
    fi
    "${NPM_BIN}" run build
    popd >/dev/null
  elif [[ -f "${WEBDIST_DIR}/index.html" ]]; then
    echo "==> [1/2] npm not installed; reusing existing pre-built server/webdist/index.html"
  else
    echo "[ERROR] server/webdist/index.html not found and npm is not installed!"
    echo "Either install Node.js/npm to compile Vue 3 UI:"
    echo "  sudo apt update && sudo apt install -y nodejs npm"
    echo "Or copy pre-built server/webdist/ to this server, or pass --skip-web for headless build."
    exit 1
  fi
else
  echo "==> [1/2] Skipping Vue 3 frontend build (--skip-web)"
  if [[ ! -f "${WEBDIST_DIR}/index.html" ]]; then
    echo "[WARN] server/webdist/index.html is missing; compiled binary will not serve Web UI pages."
  fi
fi

# 5. Compile pure-Go static binary
export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"

pushd "${SERVER_DIR}" >/dev/null

echo "==> Tidying / downloading Go modules (GOPROXY=${GOPROXY})..."
"${GO_BIN}" mod download

if [[ "${RUN_TESTS}" -eq 1 ]]; then
  echo "==> Running Go unit & integration tests..."
  CGO_ENABLED=0 "${GO_BIN}" test -v ./...
fi

OUT_BIN_ARCH="${DIST_DIR}/bt-waf-server-${TARGET_OS}-${TARGET_ARCH}"
echo "==> [2/2] Compiling Go single binary -> ${OUT_BIN_ARCH} ..."
CGO_ENABLED=0 GOOS="${TARGET_OS}" GOARCH="${TARGET_ARCH}" \
  "${GO_BIN}" build -trimpath -ldflags="-s -w" -o "${OUT_BIN_ARCH}" .

chmod +x "${OUT_BIN_ARCH}"

if [[ "${TARGET_OS}" == "linux" ]]; then
  cp -f "${OUT_BIN_ARCH}" "${DIST_DIR}/bt-waf-server"
  chmod +x "${DIST_DIR}/bt-waf-server"
fi

popd >/dev/null

echo "======================================================================"
echo "[SUCCESS] Go control plane build completed!"
ls -lh "${OUT_BIN_ARCH}"
if [[ -f "${DIST_DIR}/bt-waf-server" ]]; then
  echo "  Generic alias : ${DIST_DIR}/bt-waf-server"
fi
echo "======================================================================"
