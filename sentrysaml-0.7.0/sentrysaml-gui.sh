#!/usr/bin/env bash
# Launch the installed SentrySAML desktop UI without opening a terminal window.
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
VENV_PYTHON="${VENV_DIR}/bin/python"
ENTRYPOINT="${VENV_DIR}/bin/sentrysaml-gui"

if [[ ! -x "${VENV_PYTHON}" || ! -x "${ENTRYPOINT}" ]]; then
  echo "SentrySAML GUI is not installed yet. Run install-linux.sh once from the project folder." >&2
  exit 1
fi

if ! "${VENV_PYTHON}" -c 'import tkinter, lxml.etree, xmlsec, cryptography, samlprobe' >/dev/null 2>&1; then
  echo "SentrySAML GUI dependencies are incomplete. Run install-linux.sh from the project folder." >&2
  exit 1
fi

exec "${ENTRYPOINT}" "$@"
