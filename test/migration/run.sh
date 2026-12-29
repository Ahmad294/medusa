#!/usr/bin/env bash
# Runs the end-to-end migration test: export from HashiCorp Vault, import
# into OpenBao, compare both sides. See test/migration/README.md.
#
# By default it starts throwaway dev servers in Docker (published on
# 127.0.0.1 only) and removes them afterwards. To test against servers you
# already run, set MIG_SRC_ADDR, MIG_SRC_TOKEN, MIG_DST_ADDR and
# MIG_DST_TOKEN; nothing is started then. Optional: MIG_SRC_CACERT and
# MIG_DST_CACERT (CA certificate files for servers with a private CA) and
# MIG_ALLOW_INSECURE_HTTP=1 (plain HTTP to a server not on loopback).
set -euo pipefail

# Pinned by digest (multi-arch index), so a re-pushed tag cannot change
# what the test runs against.
VAULT_IMAGE="${VAULT_IMAGE:-hashicorp/vault:1.18.5@sha256:750bb37c1638fa194ab37053a81618c61bb0491ddec6fccac87c07a8e6cd8166}"
OPENBAO_IMAGE="${OPENBAO_IMAGE:-openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908}"
PREFIX="${MIG_PREFIX:-medusa-mig}"
SRC_PORT="${MIG_SRC_PORT:-18200}"
DST_PORT="${MIG_DST_PORT:-18300}"

repo="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo"

work="$(mktemp -d)"
created=()
cleanup() {
	for c in "${created[@]+"${created[@]}"}"; do
		docker rm -f "$c" >/dev/null 2>&1 || true
	done
	rm -rf -- "$work"
}
trap cleanup EXIT

wait_healthy() {
	local name="$1" addr="$2" cacert="$3"
	local tls=()
	if [ -n "$cacert" ]; then
		tls=(--cacert "$cacert")
	fi
	for _ in $(seq 1 60); do
		if curl -fsS "${tls[@]+"${tls[@]}"}" -o /dev/null "$addr/v1/sys/health"; then
			return 0
		fi
		sleep 1
	done
	echo "$name at $addr did not become healthy" >&2
	exit 1
}

if [ -z "${MIG_SRC_ADDR:-}" ] && [ -z "${MIG_DST_ADDR:-}" ]; then
	MIG_SRC_TOKEN="$(openssl rand -hex 16 | tr -d '\r\n')"
	MIG_DST_TOKEN="$(openssl rand -hex 16 | tr -d '\r\n')"
	MIG_SRC_ADDR="http://127.0.0.1:$SRC_PORT"
	MIG_DST_ADDR="http://127.0.0.1:$DST_PORT"

	# Both servers share one network namespace, the one of the Vault
	# container, which publishes both ports on the host's loopback only.
	# The dev root tokens are random and die with the containers.
	created+=("$PREFIX-vault")
	docker run -d --name "$PREFIX-vault" --cap-add IPC_LOCK \
		-p "127.0.0.1:$SRC_PORT:8200" -p "127.0.0.1:$DST_PORT:8300" \
		-e VAULT_DEV_ROOT_TOKEN_ID="$MIG_SRC_TOKEN" \
		"$VAULT_IMAGE" server -dev -dev-listen-address=0.0.0.0:8200 >/dev/null
	created+=("$PREFIX-openbao")
	docker run -d --name "$PREFIX-openbao" --network "container:$PREFIX-vault" \
		-e BAO_DEV_ROOT_TOKEN_ID="$MIG_DST_TOKEN" \
		"$OPENBAO_IMAGE" server -dev -dev-listen-address=0.0.0.0:8300 >/dev/null
elif [ -z "${MIG_SRC_ADDR:-}" ] || [ -z "${MIG_DST_ADDR:-}" ] ||
	[ -z "${MIG_SRC_TOKEN:-}" ] || [ -z "${MIG_DST_TOKEN:-}" ]; then
	echo "set all of MIG_SRC_ADDR, MIG_SRC_TOKEN, MIG_DST_ADDR and MIG_DST_TOKEN, or none" >&2
	exit 2
fi

wait_healthy source "$MIG_SRC_ADDR" "${MIG_SRC_CACERT:-}"
wait_healthy target "$MIG_DST_ADDR" "${MIG_DST_CACERT:-}"

bin="$work/medusa$(go env GOEXE)"
go build -trimpath -o "$bin" .

MEDUSA_BIN="$bin" MIG_SRC_ADDR="$MIG_SRC_ADDR" MIG_SRC_TOKEN="$MIG_SRC_TOKEN" \
	MIG_DST_ADDR="$MIG_DST_ADDR" MIG_DST_TOKEN="$MIG_DST_TOKEN" \
	MIG_SRC_CACERT="${MIG_SRC_CACERT:-}" MIG_DST_CACERT="${MIG_DST_CACERT:-}" \
	MIG_ALLOW_INSECURE_HTTP="${MIG_ALLOW_INSECURE_HTTP:-}" \
	go test -tags migration -count=1 -v ./test/migration "$@"
