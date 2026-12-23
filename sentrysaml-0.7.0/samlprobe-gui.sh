#!/usr/bin/env bash
# Legacy launcher alias; use sentrysaml-gui.sh for the SentrySAML desktop UI.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/sentrysaml-gui.sh" "$@"
