#!/usr/bin/env bash
# One-time per-user setup for the SentrySAML Linux desktop application.
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="${PYTHON:-python3}"
VENV_DIR="${PROJECT_DIR}/.venv"
VENV_PYTHON="${VENV_DIR}/bin/python"

if [[ $# -gt 1 ]]; then
  echo "Usage: $0 [--uninstall]" >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  if [[ "$1" != "--uninstall" ]]; then
    echo "Unknown option: $1" >&2
    echo "Usage: $0 [--uninstall]" >&2
    exit 2
  fi
  # Uninstall deliberately needs neither Python nor a complete source release.
  # Remove only files owned by this installer; retain local inspection history,
  # reference caches, reports, and every unrelated desktop entry.
  if [[ -z "${XDG_DATA_HOME:-}" && -z "${HOME:-}" ]]; then
    echo "HOME or XDG_DATA_HOME must be set so user desktop files can be located safely." >&2
    exit 1
  fi
  DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
  rm -f -- \
    "${DATA_HOME}/applications/sentrysaml.desktop" \
    "${DATA_HOME}/applications/samlprobe.desktop" \
    "${DATA_HOME}/icons/hicolor/256x256/apps/sentrysaml.png" \
    "${DATA_HOME}/icons/hicolor/256x256/apps/samlprobe.png" \
    "${DATA_HOME}/icons/hicolor/scalable/apps/sentrysaml.svg" \
    "${DATA_HOME}/icons/hicolor/scalable/apps/samlprobe.svg"
  if [[ -e "${VENV_DIR}" || -L "${VENV_DIR}" ]]; then
    rm -rf -- "${VENV_DIR}"
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${DATA_HOME}/applications" >/dev/null 2>&1 || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true
  fi
  echo "SentrySAML and its per-user desktop entries were removed."
  echo "Local inspection history, reference caches, and saved reports were retained."
  exit 0
fi

show_os_package_hint() {
  local component="$1"
  local hint=""
  hint="$("${PYTHON_BIN}" "${PROJECT_DIR}/samlprobe/linux_support.py" "--${component}-hint" 2>/dev/null || true)"
  if [[ -n "${hint}" ]]; then
    echo "Suggested OS package command: ${hint}" >&2
  fi
}

if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  echo "Python 3 was not found. Install Python 3.10+ and retry." >&2
  exit 1
fi
if ! "${PYTHON_BIN}" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
  echo "SentrySAML needs Python 3.10 or later." >&2
  exit 1
fi
if ! "${PYTHON_BIN}" -c 'import tkinter, venv, ensurepip' >/dev/null 2>&1; then
  echo "Tkinter, venv, or ensurepip is missing for the selected Python interpreter." >&2
  show_os_package_hint tk
  show_os_package_hint venv
  echo "Use distribution packages for Tcl/Tk and venv; custom Python builds may need rebuilding." >&2
  exit 1
fi

# Validate the complete release before creating a venv or removing a working
# installation. In particular, do not discover a missing icon after pip uninstall.
REQUIRED_FILES=(
  pyproject.toml README.md CHANGELOG.md SECURITY.md LICENSING.md MANIFEST.in build_backend.py
  sentrysaml.sh sentrysaml-gui.sh samlprobe.sh samlprobe-gui.sh
  samlprobe/__init__.py samlprobe/__main__.py samlprobe/_worker.py
  samlprobe/core.py samlprobe/cli.py samlprobe/gui.py samlprobe/gui_entry.py
  samlprobe/history_fs.py samlprobe/linux_support.py samlprobe/local_desktop.py samlprobe/references.py
  samlprobe/sentrysaml.png
  samlprobe/schemas/MANIFEST.txt
  samlprobe/schemas/saml-schema-protocol-2.0.xsd
  samlprobe/schemas/saml-schema-assertion-2.0.xsd
  samlprobe/schemas/xmldsig-core-schema.xsd
  samlprobe/schemas/xenc-schema.xsd
)
for relative in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${PROJECT_DIR}/${relative}" || ! -r "${PROJECT_DIR}/${relative}" ]]; then
    echo "Release preflight failed: required file is missing or unreadable: ${relative}" >&2
    exit 1
  fi
done
for launcher in sentrysaml.sh sentrysaml-gui.sh samlprobe.sh samlprobe-gui.sh; do
  if [[ ! -x "${PROJECT_DIR}/${launcher}" ]]; then
    echo "Release preflight failed: launcher is not executable: ${launcher}" >&2
    exit 1
  fi
done

if [[ ! -x "${VENV_PYTHON}" ]]; then
  echo "[SentrySAML] Creating a project-local virtual environment..."
  if ! "${PYTHON_BIN}" -m venv "${VENV_DIR}"; then
    echo "Could not create the virtual environment for ${PYTHON_BIN}." >&2
    show_os_package_hint venv
    exit 1
  fi
fi
if ! "${VENV_PYTHON}" -m pip --version >/dev/null 2>&1; then
  echo "The project virtual environment has no working pip; repair ${VENV_DIR} and retry." >&2
  exit 1
fi

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sentrysaml-wheel.XXXXXX")"
trap 'rm -rf -- "${BUILD_DIR}"' EXIT
# Build first. A missing build dependency or invalid release leaves any existing
# installation untouched. Dependency resolution may contact the package index.
if ! "${VENV_PYTHON}" -m pip wheel --no-deps --wheel-dir "${BUILD_DIR}" "${PROJECT_DIR}"; then
  echo "Could not build the SentrySAML wheel; the existing installation was not removed." >&2
  exit 1
fi
shopt -s nullglob
WHEELS=("${BUILD_DIR}"/sentrysaml-*.whl)
shopt -u nullglob
if [[ ${#WHEELS[@]} -ne 1 ]]; then
  echo "Wheel preflight failed: expected exactly one SentrySAML wheel." >&2
  exit 1
fi
WHEEL="${WHEELS[0]}"

INSTALL_OPTIONS=()
if "${VENV_PYTHON}" -c 'import tkinter, lxml.etree, xmlsec, cryptography' >/dev/null 2>&1; then
  INSTALL_OPTIONS=(--no-deps)
fi
# Both historical distribution names own the same module namespace. Remove them
# only after a replacement wheel has been built successfully.
"${VENV_PYTHON}" -m pip uninstall -y samlprobe sentrysaml >/dev/null 2>&1 || true
if ! "${VENV_PYTHON}" -m pip install --upgrade "${INSTALL_OPTIONS[@]}" "${WHEEL}"; then
  echo "Installation from the prebuilt wheel failed. Retry with ${WHEEL} after checking dependencies." >&2
  exit 1
fi
if [[ ! -x "${VENV_DIR}/bin/sentrysaml-gui" || ! -x "${VENV_DIR}/bin/sentrysaml" ]]; then
  echo "The sentrysaml CLI/GUI commands were not created by installation." >&2
  exit 1
fi
if ! "${VENV_PYTHON}" -c 'import tkinter, lxml.etree, xmlsec, cryptography, samlprobe' >/dev/null 2>&1; then
  echo "Installed-package preflight failed; run the installer again after checking dependencies." >&2
  exit 1
fi

DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
APPLICATIONS_DIR="${DATA_HOME}/applications"
ICON_DIR="${DATA_HOME}/icons/hicolor/scalable/apps"
ICON_PNG_DIR="${DATA_HOME}/icons/hicolor/256x256/apps"
mkdir -p "${APPLICATIONS_DIR}" "${ICON_PNG_DIR}"
# Remove stale aliases/vector icons from older bundles; this release ships the
# authentic supplied PNG only and does not fabricate a missing SVG asset.
rm -f "${APPLICATIONS_DIR}/samlprobe.desktop" "${ICON_DIR}/samlprobe.svg" "${ICON_DIR}/sentrysaml.svg" "${ICON_PNG_DIR}/samlprobe.png"
cp "${PROJECT_DIR}/samlprobe/sentrysaml.png" "${ICON_PNG_DIR}/sentrysaml.png"
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "${DATA_HOME}/icons/hicolor" >/dev/null 2>&1 || true
fi

"${PYTHON_BIN}" - "${PROJECT_DIR}/sentrysaml-gui.sh" "${PROJECT_DIR}" "${APPLICATIONS_DIR}/sentrysaml.desktop" <<'PY'
from pathlib import Path
import sys

launcher, project, destination = sys.argv[1:]

def escape_exec(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")

def escape_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t").replace("\r", "\\r")

content = "\n".join((
    "[Desktop Entry]",
    "Version=1.0",
    "Type=Application",
    "Name=SentrySAML",
    "GenericName=Defensive SAML Inspector",
    "Comment=Inspect local SAML responses safely",
    f'Exec="{escape_exec(launcher)}"',
    f'TryExec={escape_string(launcher)}',
    f'Path={escape_string(project)}',
    "Icon=sentrysaml",
    "Terminal=false",
    "StartupNotify=true",
    "Categories=Utility;",
    "Keywords=SAML;XML;Security;Inspection;",
    "",
))
path = Path(destination)
path.write_text(content, encoding="utf-8")
path.chmod(0o644)
PY

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "${APPLICATIONS_DIR}" >/dev/null 2>&1 || true
fi
if command -v desktop-file-validate >/dev/null 2>&1; then
  desktop-file-validate "${APPLICATIONS_DIR}/sentrysaml.desktop"
fi

echo "SentrySAML is installed for this user. Launch it from the Applications menu by searching for SentrySAML."
echo "The app analyses SAML files locally; online reference checks are manual and never upload those files."
