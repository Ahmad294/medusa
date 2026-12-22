#!/bin/bash
# Starts a local Vault dev server with TLS for testing Medusa.
# Development only: Vault runs in dev mode with a root token.
set -euo pipefail

# Files created by this script (certificates, tokens) are private.
umask 077

SCRIPT_SOURCE=$(dirname "${BASH_SOURCE[0]}")
export VAULT_VOLUME=/tmp/vault/data/vault-volume
# Random root token per run instead of a well-known value.
export VAULT_TOKEN="${VAULT_TOKEN:-$(openssl rand -hex 16)}"
# Vault is only published on the loopback interface.
export VAULT_ADDR="https://127.0.0.1:8201"
CA_CERT="$VAULT_VOLUME/vault.local.crt"

# Remove certificates from a previous run. They are owned by the Vault
# container user, so delete them from a container that only mounts /tmp/vault.
if [ -d "$VAULT_VOLUME" ]; then
  echo "Removing old certificate folder"
  docker run --rm -v /tmp/vault:/cleanup alpine:3 sh -c 'rm -rf /cleanup/data'
fi
echo "Creating folder for certificates"
mkdir -p "$VAULT_VOLUME"

# Self-signed certificate valid for the loopback address, so clients can
# verify it with --ca-cert instead of disabling verification.
openssl req -new -newkey rsa:4096 -days 30 -nodes -x509 \
    -subj "/CN=vault.local" \
    -addext "subjectAltName=DNS:localhost,DNS:vault.local,IP:127.0.0.1" \
    -keyout "$VAULT_VOLUME/vault.local.key" -out "$CA_CERT"

# The Vault container runs as uid 100.
docker run --rm -v "$VAULT_VOLUME:/certs" alpine:3 chown -R 100:1000 /certs

# Start the Vault container
(cd "$SCRIPT_SOURCE" && docker compose -f docker-compose-tls.yml up -d)

# Wait for Vault to start
sleep 5

docker run --rm --network=container:vault --cap-add IPC_LOCK \
  -v "$CA_CERT:/ca.crt:ro" -e VAULT_ADDR=https://127.0.0.1:8201 -e VAULT_CACERT=/ca.crt \
  hashicorp/vault:1.18.5 vault status

# .env for docker compose style tooling; owner-only because of umask 077.
echo "Generating .env file"
printf 'VAULT_ADDR=%s\nVAULT_CACERT=%s\nVAULT_TOKEN=%s\n' "$VAULT_ADDR" "$CA_CERT" "$VAULT_TOKEN" > .env
chmod 600 .env

mkdir -p ~/.medusa
chmod 700 ~/.medusa
if [ -f "$HOME/.medusa/config.yaml" ]; then
  echo "Backing up existing Medusa config file"
  cp -p ~/.medusa/config.yaml ~/.medusa/config.yaml_backup
fi

echo "Generating Medusa config file"
printf 'VAULT_ADDR: %s\nVAULT_TOKEN: %s\n' "$VAULT_ADDR" "$VAULT_TOKEN" > ~/.medusa/config.yaml
chmod 600 ~/.medusa/config.yaml

echo "
Vault is running at $VAULT_ADDR (loopback only).
Point Medusa at the generated CA certificate:
  export VAULT_CACERT=$CA_CERT
The root token is stored in ~/.medusa/config.yaml and .env (both mode 600).
"
