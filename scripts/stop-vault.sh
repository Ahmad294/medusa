#!/bin/bash
# Stops the Vault dev server started by start-vault.sh.
set -euo pipefail

echo "Stopping Vault container"
SCRIPT_SOURCE=$(dirname "${BASH_SOURCE[0]}")
# Same per-user certificate folder as start-vault.sh; compose needs it set.
export MEDUSA_VAULT_DIR="${MEDUSA_VAULT_DIR:-${XDG_RUNTIME_DIR:-$HOME/.cache}/medusa-vault/certs}"
(cd "$SCRIPT_SOURCE" && docker compose -f docker-compose-tls.yml down)
