#!/usr/bin/env bash
set -euo pipefail

ARCH="${1:-amd64}"
EMBED_WINTUN="${EMBED_WINTUN:-1}"
WINTUN_VER="0.14.1"
WINTUN_URL="https://www.wintun.net/builds/wintun-${WINTUN_VER}.zip"
WINTUN_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p dist

BUILD_TAGS=""
if [[ "$EMBED_WINTUN" == "1" ]]; then
  echo "==> Downloading & verifying official signed Wintun ${WINTUN_VER} (${ARCH})..."
  TMP_ZIP="$(mktemp /tmp/wintun-XXXXXX.zip)"
  trap 'rm -f "$TMP_ZIP"' EXIT
  curl -fsSL "$WINTUN_URL" -o "$TMP_ZIP"
  echo "${WINTUN_SHA256}  ${TMP_ZIP}" | sha256sum -c -
  mkdir -p internal/tunnel/wintun_embed
  unzip -p "$TMP_ZIP" "wintun/bin/${ARCH}/wintun.dll" > internal/tunnel/wintun_embed/wintun.dll
  cp internal/tunnel/wintun_embed/wintun.dll "dist/wintun.dll"
  BUILD_TAGS="-tags embed_wintun"
fi

OUT_EXE="dist/wireguard-portable-windows-${ARCH}.exe"
echo "==> Building ${OUT_EXE} (GOOS=windows GOARCH=${ARCH} CGO_ENABLED=0)..."
GOOS=windows GOARCH="${ARCH}" CGO_ENABLED=0 go build \
  ${BUILD_TAGS} \
  -trimpath \
  -ldflags="-H=windowsgui -s -w" \
  -o "${OUT_EXE}" \
  ./cmd/wireguard-portable

echo "==> Done! Portable binary created:"
ls -lh "${OUT_EXE}"
