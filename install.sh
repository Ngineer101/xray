#!/bin/sh
# Minimalist installer for xray (macOS Apple Silicon & Linux x86_64/arm64).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Ngineer101/xray/main/install.sh | sh
# Options:
#   XRAY_VERSION=v0.1.0   Install a specific release tag (default: latest)
#   XRAY_REPO=owner/repo  Override GitHub repo (default: Ngineer101/xray)
#   sh install.sh --uninstall
set -eu

REPO="${XRAY_REPO:-Ngineer101/xray}"
VERSION="${XRAY_VERSION:-latest}"
BIN_DIR="${HOME}/.local/bin"
SHARE_DIR="${HOME}/.local/share/xray"
ICON_SVG="${HOME}/.local/share/icons/hicolor/scalable/apps/xray.svg"
ICON_PNG="${HOME}/.local/share/icons/hicolor/256x256/apps/xray.png"
DESKTOP_FILE="${HOME}/.local/share/applications/xray.desktop"
MAC_APP="${HOME}/Applications/xray.app"

say() { printf '%s\n' "$*"; }
die() { printf 'xray-install: %s\n' "$*" >&2; exit 1; }

if [ "${1:-}" = "--uninstall" ]; then
  rm -f "${BIN_DIR}/xray" "${DESKTOP_FILE}" "${ICON_SVG}" "${ICON_PNG}"
  rm -rf "${SHARE_DIR}" "${MAC_APP}"
  say "Uninstalled xray."
  exit 0
fi

[ -n "${HOME:-}" ] || die "HOME is not set"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v tar >/dev/null 2>&1 || die "tar is required"

PLATFORM="$(uname -sm)"
case "$PLATFORM" in
  "Darwin arm64")  TARGET="macos-arm64"; OS="macos" ;;
  "Linux x86_64")  TARGET="linux-x86_64"; OS="linux" ;;
  "Linux aarch64") TARGET="linux-arm64"; OS="linux" ;;
  *) die "unsupported platform: ${PLATFORM} (supported: macOS arm64, Linux x86_64, Linux arm64)" ;;
esac

if [ "$VERSION" = "latest" ]; then
  EFF_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" \
    || die "failed to resolve latest release from https://github.com/${REPO}/releases"
  VERSION="${EFF_URL##*/tag/}"
  case "$VERSION" in
    v*) ;;
    *) die "no published GitHub releases found yet for ${REPO} (tag a release first, e.g. git tag v0.1.0 && git push --tags)" ;;
  esac
fi

ARCHIVE="xray-${VERSION}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/xray-install.XXXXXX")"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

say "Downloading xray ${VERSION} (${TARGET})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP}/${ARCHIVE}" || die "failed to download ${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP}/SHA256SUMS.txt" || die "failed to download SHA256SUMS.txt"

(
  cd "$TMP"
  grep "  ${ARCHIVE}\$" SHA256SUMS.txt > expected.sha256 || die "no SHA-256 entry for ${ARCHIVE}"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c expected.sha256 >/dev/null || die "SHA-256 verification failed"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c expected.sha256 >/dev/null || die "SHA-256 verification failed"
  else
    die "neither sha256sum nor shasum found"
  fi
)

mkdir -p "${TMP}/unpack" "${BIN_DIR}" "${SHARE_DIR}"
tar -xzf "${TMP}/${ARCHIVE}" -C "${TMP}/unpack"
[ -f "${TMP}/unpack/xray" ] || die "archive missing xray binary"
chmod +x "${TMP}/unpack/xray"

if [ "$OS" = "linux" ]; then
  rm -rf "${SHARE_DIR}/lib"
  cp "${TMP}/unpack/xray" "${SHARE_DIR}/xray-bin"
  chmod +x "${SHARE_DIR}/xray-bin"
  if [ -d "${TMP}/unpack/lib" ]; then
    cp -R "${TMP}/unpack/lib" "${SHARE_DIR}/lib"
  fi

  cat > "${BIN_DIR}/xray" <<EOF
#!/bin/sh
export LD_LIBRARY_PATH="${SHARE_DIR}/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
exec "${SHARE_DIR}/xray-bin" "\$@"
EOF
  chmod +x "${BIN_DIR}/xray"

  if [ -f "${TMP}/unpack/assets/xray.svg" ]; then
    mkdir -p "$(dirname "$ICON_SVG")"
    cp "${TMP}/unpack/assets/xray.svg" "$ICON_SVG"
  fi
  if [ -f "${TMP}/unpack/assets/xray-256.png" ]; then
    mkdir -p "$(dirname "$ICON_PNG")"
    cp "${TMP}/unpack/assets/xray-256.png" "$ICON_PNG"
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f "${HOME}/.local/share/icons/hicolor" 2>/dev/null || true
  fi

  mkdir -p "$(dirname "$DESKTOP_FILE")"
  cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=xray
Comment=Minimalist resource viewer and task manager
Exec=${BIN_DIR}/xray
Icon=xray
Terminal=false
Categories=System;Monitor;
EOF
  say "Installed xray ${VERSION} to ${BIN_DIR}/xray"
  say "Created desktop launcher at ${DESKTOP_FILE}"
else
  cp "${TMP}/unpack/xray" "${BIN_DIR}/xray"
  chmod +x "${BIN_DIR}/xray"

  mkdir -p "${MAC_APP}/Contents/MacOS" "${MAC_APP}/Contents/Resources"
  ln -sf "${BIN_DIR}/xray" "${MAC_APP}/Contents/MacOS/xray"
  if [ -f "${TMP}/unpack/assets/xray.icns" ]; then
    cp "${TMP}/unpack/assets/xray.icns" "${MAC_APP}/Contents/Resources/xray.icns"
  fi
  cat > "${MAC_APP}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>xray</string>
  <key>CFBundleDisplayName</key><string>xray</string>
  <key>CFBundleIdentifier</key><string>dev.ngineer101.xray</string>
  <key>CFBundleVersion</key><string>${VERSION#v}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION#v}</string>
  <key>CFBundleExecutable</key><string>xray</string>
  <key>CFBundleIconFile</key><string>xray</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
  say "Installed xray ${VERSION} to ${BIN_DIR}/xray"
  say "Created macOS app bundle at ${MAC_APP}"
fi

case ":${PATH:-}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    say ""
    say "Add ~/.local/bin to your PATH to run 'xray' from anywhere:"
    say "  export PATH=\"\$HOME/.local/bin:\$PATH\""
    ;;
esac
