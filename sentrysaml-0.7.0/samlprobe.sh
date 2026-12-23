#!/usr/bin/env bash
# Legacy launcher alias; use sentrysaml.sh for the SentrySAML CLI.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec "${SCRIPT_DIR}/sentrysaml.sh" "$@"
