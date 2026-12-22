#!/bin/bash
# Starts a local Vault dev server with TLS for testing Medusa.
# Development only: Vault runs in dev mode with a root token.
set -euo pipefail

# Files created by this script (certificates, tokens) are private.
umask 077

SCRIPT_SOURCE=$(dirname "${BASH_SOURCE[0]}")
VAULT_IMAGE=hashicorp/vault:1.18.5

# Per-user working directory. Never a shared path such as /tmp, where another
# local user could plant a symlink that the root containers below would follow.
BASE_DIR="${XDG_RUNTIME_DIR:-$HOME/.cache}"
DATA_DIR="$BASE_DIR/medusa-vault"
# Certificate and key for the Vault container, which runs as uid 100.
# docker-compose-tls.yml mounts this directory.
export MEDUSA_VAULT_DIR="$DATA_DIR/certs"
# Copy of the CA certificate that stays readable by you.
CA_CERT="$DATA_DIR/vault-ca.crt"

file_owner() {
  stat -c %u "$1" 2>/dev/null || stat -f %u "$1"
}

# Refuses a path that is a symlink or that belongs to another user.
require_own_dir() {
  if [ -L "$1" ]; then
    echo "Refusing to use $1: it is a symlink" >&2
    exit 1
  fi
  if [ "$(file_owner "$1")" != "$(id -u)" ]; then
    echo "Refusing to use $1: it is not owned by $(id -un)" >&2
    exit 1
  fi
}

for dir in "$BASE_DIR" "$DATA_DIR"; do
  if [ ! -e "$dir" ] && [ ! -L "$dir" ]; then
    mkdir -p "$dir"
  fi
  require_own_dir "$dir"
done
chmod 700 "$DATA_DIR"

# Random root token for every run. A VAULT_TOKEN already set in the shell is
# ignored on purpose: it could be a token for a real Vault server.
VAULT_TOKEN=$(openssl rand -hex 16)
export VAULT_TOKEN
# Vault is only published on the loopback interface.
export VAULT_ADDR="https://127.0.0.1:8201"

# Remove the certificates of a previous run. They belong to the Vault
# container user, so delete them from a container that mounts only DATA_DIR.
if [ -L "$MEDUSA_VAULT_DIR" ]; then
  echo "Refusing to use $MEDUSA_VAULT_DIR: it is a symlink" >&2
  exit 1
fi
if [ -e "$MEDUSA_VAULT_DIR" ]; then
  echo "Removing old certificate folder"
  docker run --rm -v "$DATA_DIR:/cleanup" alpine:3 rm -rf /cleanup/certs
fi
echo "Creating folder for certificates"
mkdir "$MEDUSA_VAULT_DIR"

# Self-signed certificate valid for the loopback address, so clients can
# verify it with --ca-cert instead of disabling verification.
openssl req -new -newkey rsa:4096 -days 30 -nodes -x509 \
    -subj "/CN=vault.local" \
    -addext "subjectAltName=DNS:localhost,DNS:vault.local,IP:127.0.0.1" \
    -keyout "$MEDUSA_VAULT_DIR/vault.local.key" -out "$MEDUSA_VAULT_DIR/vault.local.crt"
cp "$MEDUSA_VAULT_DIR/vault.local.crt" "$CA_CERT"
# A certificate is public. The vault CLI container below reads it as uid 100.
chmod 644 "$CA_CERT"

# The Vault container runs as uid 100. Only the certificate folder is mounted.
docker run --rm -v "$MEDUSA_VAULT_DIR:/certs" alpine:3 chown -R 100:1000 /certs

# Start the Vault container
(cd "$SCRIPT_SOURCE" && docker compose -f docker-compose-tls.yml up -d)

# Wait for Vault to start
sleep 5

docker run --rm --network=container:vault --cap-add IPC_LOCK \
  -v "$CA_CERT:/ca.crt:ro" -e VAULT_ADDR=https://127.0.0.1:8201 -e VAULT_CACERT=/ca.crt \
  "$VAULT_IMAGE" vault status

# .env for docker compose style tooling; owner-only because of umask 077.
echo "Generating .env file"
printf 'VAULT_ADDR=%s\nVAULT_CACERT=%s\nVAULT_TOKEN=%s\n' "$VAULT_ADDR" "$CA_CERT" "$VAULT_TOKEN" > .env
chmod 600 .env

mkdir -p "$HOME/.medusa"
require_own_dir "$HOME/.medusa"
chmod 700 "$HOME/.medusa"
if [ -f "$HOME/.medusa/config.yaml" ]; then
  backup="$HOME/.medusa/config.yaml.bak.$(date +%Y%m%d%H%M%S)"
  echo "Backing up existing Medusa config file to $backup"
  cp -p "$HOME/.medusa/config.yaml" "$backup"
fi

echo "Generating Medusa config file"
printf 'VAULT_ADDR: %s\nVAULT_TOKEN: %s\nVAULT_CACERT: %s\n' "$VAULT_ADDR" "$VAULT_TOKEN" "$CA_CERT" > "$HOME/.medusa/config.yaml"
chmod 600 "$HOME/.medusa/config.yaml"

echo "
Vault is running at $VAULT_ADDR (loopback only).
~/.medusa/config.yaml points Medusa at it and at the CA certificate
$CA_CERT, so no further settings are needed.
The root token is stored in ~/.medusa/config.yaml and .env (both mode 600).
"
