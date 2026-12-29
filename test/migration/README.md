# Migration test

An end-to-end test of what Medusa is used for: exporting secrets from
HashiCorp Vault and importing them into OpenBao. It seeds a Vault 1.18.5
source with edge cases, runs the real `medusa` binary to export and import
each one into an OpenBao 2.7.4 target, then compares both sides: paths,
keys, values and JSON types. After each round trip it also runs
`medusa verify` with the export file against both servers, which must
report a match, and the `verify-detects-drift` case changes the target to
check that verify reports every difference without printing a value.

## Running it

```sh
test/migration/run.sh
```

The script needs Docker, Go, curl and openssl. It starts both servers as
throwaway dev containers, published on `127.0.0.1` only and with random
root tokens, builds Medusa, runs the test and removes the containers. Pass
`go test` flags after the script name, for example
`test/migration/run.sh -run 'TestMigration/tree'`.

To test against servers you already run, set `MIG_SRC_ADDR`,
`MIG_SRC_TOKEN`, `MIG_DST_ADDR` and `MIG_DST_TOKEN`. The script then starts
nothing. The test enables `kv1` (v1) and `team/kv` (v2) mounts on both sides
if they are missing, and writes only below a random `medusa-mig-<id>/`
prefix. Never point it at production servers.

Optional settings for servers you already run:

- `MIG_SRC_CACERT` and `MIG_DST_CACERT`: a CA certificate file for a server
  whose TLS certificate comes from a private CA. The test passes it to
  every Medusa run against that server with `--ca-cert`, and uses it for
  its own checks.
- `MIG_ALLOW_INSECURE_HTTP=1`: passes `--allow-insecure-http` to every
  Medusa run, for plain-HTTP servers that are not on loopback. Use it only
  on a trusted network: the token is sent unencrypted.

`MIG_PREFIX`, `MIG_SRC_PORT`, `MIG_DST_PORT`, `VAULT_IMAGE` and
`OPENBAO_IMAGE` change the container names, ports and images. The default
images are pinned by digest.

Secrets are compared key by key, so each wrong key is its own problem. Every
Medusa run is also checked for printing a secret value: exports go to a
file, so any seeded value (4 or more characters) on stdout or stderr fails
the case, whatever its known bugs.

The test only builds with `-tags migration`, so `go test ./...` does not run
it. CI runs it in the "Migration" job of `.github/workflows/go.yml`.

## Reading the result

Every case is run once per export format (yaml and json) unless it is
format independent. The summary at the end lists each run:

- `PASS`: the migration is correct.
- `KNOWN BUG (finding N, PR x)`: a bug that main still has. The case states
  the correct behaviour, and the run is expected to fail, with the documented
  symptoms only.
- `FAIL`: a regression, a known bug failing in a new way, or a known bug
  that no longer reproduces.

## Known bugs

A case marked with `knownBug` must keep failing, and every problem it
reports must match one of its `symptoms`. So:

- a fix makes the case pass, which fails the test until the PR that fixes it
  removes the marker;
- a new problem hidden behind a known bug still fails the test.

A PR that fixes a finding removes the marker in the same PR. Changing a
marker's symptoms needs a reason in the PR description.

All findings below are fixed, so no case is marked at the moment. The
mechanism stays for bugs found later.

The findings are numbered as in the phase 2 plan:

| Finding | Problem on main | Fixed by |
|---|---|---|
| 1 | KV v1/v2 is not detected: a kv1 mount without `-m kv1` exports nothing, and imports land below `data/` while reporting success | PR 3 (fixed) |
| 2 | Empty secrets are dropped | PR 4 (fixed) |
| 3 | Soft-deleted secrets are left out without being reported | PR 4 (fixed) |
| 4 | A folder disappears when a same-named secret has a key with the folder's name | PR 4 (fixed) |
| 5 | KV v1: YAML export turns integers beyond the int64 range into floats | PR 4 (fixed) |
| 6 | `null` becomes `""` | PR 4 (fixed) |
| 7 | A key named `json-object` breaks the import or replaces the whole secret | PR 4 (fixed) |
| 8 | KV v2 metadata (custom_metadata, max_versions, delete_version_after) is lost | PR 7 (fixed) |
| 9 | One unreadable secret aborts the export without naming all unreadable paths | PR 2 (fixed) |
| 10 | A single secret cannot be exported | PR 3 (fixed) |
| 11 | Import overwrites existing secrets in the target | PR 6 (fixed) |
| 12 | Errors go to stdout, followed by the usage text | PR 2 (fixed) |

KV v2 in Vault 1.18 itself rounds integers above 2^53 when it stores them,
so they cannot be migrated exactly from any KV v2 source. The `big-int-kv2`
case checks that Medusa carries the stored value over unchanged.
