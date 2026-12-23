#!/usr/bin/env bash
# Launch the already-installed SentrySAML CLI; never install on first use.
set -euo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${PROJECT_DIR}/.venv"
VENV_PYTHON="${VENV_DIR}/bin/python"
ENTRYPOINT="${VENV_DIR}/bin/sentrysaml"

if [[ ! -x "${VENV_PYTHON}" || ! -x "${ENTRYPOINT}" ]]; then
  echo "SentrySAML CLI is not installed yet. Run ${PROJECT_DIR}/install-linux.sh once." >&2
  exit 1
fi

if ! "${VENV_PYTHON}" -c 'import lxml.etree, xmlsec, cryptography, samlprobe' >/dev/null 2>&1; then
  echo "SentrySAML's installed dependencies are incomplete. Run ${PROJECT_DIR}/install-linux.sh to repair the installation." >&2
  exit 1
fi

if [[ $# -eq 0 ]]; then
  set -- --help
fi

exec "${ENTRYPOINT}" "$@"
