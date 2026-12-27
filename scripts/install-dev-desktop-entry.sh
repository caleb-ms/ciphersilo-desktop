#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ICON_SRC_DIR="${REPO_ROOT}/src-tauri/icons"
ICON_BASE_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/icons/hicolor"
APPS_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
DESKTOP_FILE="${APPS_DIR}/ciphersilo-desktop.desktop"
EXEC_PATH="${REPO_ROOT}/target/debug/ciphersilo-desktop"

ICON_NAMES=("ciphersilo-desktop.png" "com.calebms.ciphersilo.desktop.png")
ICON_SIZES=("32x32" "128x128" "256x256" "512x512")

refresh_caches() {
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${ICON_BASE_DIR}" >/dev/null 2>&1 || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APPS_DIR}" >/dev/null 2>&1 || true
  fi
  if command -v kbuildsycoca6 >/dev/null 2>&1; then
    kbuildsycoca6 >/dev/null 2>&1 || true
  fi
}

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "${DESKTOP_FILE}"
  for size in "${ICON_SIZES[@]}"; do
    for name in "${ICON_NAMES[@]}"; do
      rm -f "${ICON_BASE_DIR}/${size}/apps/${name}"
    done
  done
  refresh_caches
  echo "Removed CipherSilo dev desktop entry and icons."
  exit 0
fi

for size in "${ICON_SIZES[@]}"; do
  src="${ICON_SRC_DIR}/${size}.png"
  if [[ ! -f "${src}" ]]; then
    echo "Missing icon source: ${src}" >&2
    exit 1
  fi
  dest_dir="${ICON_BASE_DIR}/${size}/apps"
  mkdir -p "${dest_dir}"
  for name in "${ICON_NAMES[@]}"; do
    install -m 0644 "${src}" "${dest_dir}/${name}"
  done
done

mkdir -p "${APPS_DIR}"
cat >"${DESKTOP_FILE}" <<EOF
[Desktop Entry]
Name=CipherSilo
Comment=Zero-knowledge encrypted cloud storage
Categories=Utility;Security;
Terminal=false
Type=Application
StartupNotify=true
Icon=ciphersilo-desktop
StartupWMClass=ciphersilo-desktop
Exec=${EXEC_PATH}
EOF
chmod 0644 "${DESKTOP_FILE}"

refresh_caches
echo "Installed CipherSilo dev desktop entry at ${DESKTOP_FILE}"
echo "Exec=${EXEC_PATH}"
