![medusa logo](https://raw.githubusercontent.com/jonasvinther/medusa/main/assets/logo/medusa-icon-240.png#gh-light-mode-only)
![medusa logo](https://raw.githubusercontent.com/jonasvinther/medusa/main/assets/logo/medusa-icon-240-white.png#gh-dark-mode-only)


# Medusa

[![GoDoc](https://godoc.org/github.com/jonasvinther/medusa?status.svg)](https://godoc.org/github.com/jonasvinther/medusa)
[![Go Report Card](https://goreportcard.com/badge/github.com/jonasvinther/medusa)](https://goreportcard.com/report/github.com/jonasvinther/medusa)
[![Build status](https://github.com/Ahmad294/medusa/actions/workflows/go.yml/badge.svg)](https://github.com/Ahmad294/medusa/actions/workflows/go.yml)
[![CodeQL](https://github.com/Ahmad294/medusa/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/Ahmad294/medusa/actions/workflows/codeql-analysis.yml)

## Table of Contents

- [About](#about)
- [Security](#security)
- [Supported versions](#supported-versions)
- [How to use](#how-to-use)
  * [Setting up Medusa](#setting-up-medusa)
  * [Importing secrets](#importing-secrets)
  * [Exporting secrets](#exporting-secrets)
  * [Verifying secrets](#verifying-secrets)
  * [Deleting secrets](#deleting-secrets)
  * [Decrypt secrets](#decrypt-secrets)
  * [Encrypt secrets](#encrypt-secrets)
  * [Kubernetes examples](docs/examples/kubernetes/cronjob/)
  * [Docker examples](docs/examples/docker/)
- [Secure secret management outside Vault](#secure-secret-management-outside-vault)
- [Help](#help)
- [How to contribute](docs/CONTRIBUTING.md)

## About
Medusa is a CLI tool for exporting secrets from HashiCorp Vault or OpenBao KV mounts (v1 and v2) to a JSON or YAML file, importing them into another server, and verifying that the result matches.
It is used to migrate secrets from HashiCorp Vault to OpenBao, keeping each secret's current value and its KV v2 metadata.

Medusa asks the server which mount a path belongs to and whether it is KV v1 or v2, so `--engine-type` is not needed. If you pass it, it must match the mount, otherwise Medusa stops before reading or writing anything. If the server cannot tell Medusa the mount (for example because the token has no access to the path), Medusa stops with an error rather than guessing.

## Security
Medusa handles Vault tokens and plaintext secrets. It is secure by default:

- **TLS is verified.** Use `--ca-cert` (or `VAULT_CACERT`) for a private CA. `--insecure` / `VAULT_SKIP_VERIFY` still exist but print a warning on every run.
- **No plaintext HTTP to remote servers.** `http://` is only accepted for `localhost`/`127.0.0.1`, unless `--allow-insecure-http` is given.
- **Keep the token off the command line.** Use `VAULT_TOKEN`, `--token-file` or Kubernetes authentication. `--token` works but warns: it is visible in the process list and shell history. Tokens obtained through Kubernetes login are revoked when Medusa exits.
- **Files are private.** Exports and decrypted files are written with owner-only permissions (`0600`). On Windows, write them to a folder whose ACL only allows you.
- **Encrypted exports are signed.** The recipient verifies who produced the file before importing it. RSA keys must be at least 3072 bits.
- **Import files are validated.** Paths containing `.` or `..` segments are rejected before anything is written.

See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## Supported versions
Medusa works with HashiCorp Vault and OpenBao. It is tested with HashiCorp Vault 1.18 and OpenBao 2.7, including an end-to-end migration from one to the other (see [test/migration/README.md](test/migration/README.md)). Earlier versions may work but are not tested. Migrating KV v2 custom metadata needs Vault 1.9 or later.

## How to use
In this section you can read about how to configure and use Medusa.
You can also watch the [Medusa 101 introduction video](https://youtu.be/ynoe3fs_YHg) to get a quick introduction on how to use Medusa for importing and exporting secrets in HashiCorp Vault.

### Setting up Medusa
#### Environment variables (recommended)
```
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_CACERT=/path/to/ca.pem
export VAULT_TOKEN=<token>
```

`VAULT_CAPATH`, `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY`, `VAULT_TLS_SERVER_NAME` and `VAULT_NAMESPACE` are supported as well.

#### Token file
```
umask 077
vault token create -policy=medusa-read -ttl=1h -field=token > ~/.medusa/token
./medusa export secret/A --token-file ~/.medusa/token
```
Medusa warns if the token file is readable by other users.

#### Config file
Medusa reads `~/.medusa/config.yaml` when settings are not given as flags or environment variables:
```
VAULT_ADDR: https://vault.example.com:8200
VAULT_CACERT: /path/to/ca.pem
VAULT_TOKEN: <token>
```
If the file contains a token, restrict it with `chmod 600 ~/.medusa/config.yaml`. Medusa warns otherwise.

#### Parameters
> Get help with `./medusa -h`

```
  -a, --address string                     Address of the Vault server
      --allow-insecure-http                Allow plain http:// to a remote Vault server (unsafe: the token is sent unencrypted)
      --ca-cert string                     PEM-encoded CA certificate file used to verify the Vault server (or VAULT_CACERT)
      --ca-path string                     Directory of PEM-encoded CA certificates used to verify the Vault server (or VAULT_CAPATH)
      --client-cert string                 PEM-encoded client certificate for TLS authentication (or VAULT_CLIENT_CERT)
      --client-key string                  PEM-encoded private key for the client certificate (or VAULT_CLIENT_KEY)
  -k, --insecure                           Disable TLS certificate verification (unsafe: allows interception of the token and secrets; use --ca-cert instead)
      --kubernetes                         Authenticate using the Kubernetes JWT token
      --kubernetes-auth-path string        Authentication mount point within Vault for Kubernetes
  -n, --namespace string                   Namespace within the Vault server (Enterprise only)
  -r, --role string                        Vault role for Kubernetes JWT authentication
      --tls-server-name string             Server name to verify in the Vault certificate (or VAULT_TLS_SERVER_NAME)
  -t, --token string                       Vault authentication token (discouraged: visible in the process list; use --token-file or VAULT_TOKEN)
      --token-file string                  Read the Vault authentication token from this file
```

Use them like this:
```
./medusa import secret ./test/data/import-example-1.yaml --address="https://vault.example.com:8200" --ca-cert=ca.pem --token-file=token
./medusa export secret/A --address="https://vault.example.com:8200" --ca-cert=ca.pem --token-file=token --format="json"
```

#### Least-privilege tokens
Give Medusa a short-lived token that can only do what the command needs. For an export of `secret/A` (kv2):
```hcl
path "secret/metadata/A/*"           { capabilities = ["list", "read"] }
path "secret/data/A/*"               { capabilities = ["read"] }
path "sys/internal/ui/mounts/secret/*" { capabilities = ["read"] }
```
`read` on `secret/metadata/` is needed to export each secret's KV v2 metadata; without it the export fails instead of leaving the metadata out. `verify` needs the same as an export.

An import additionally needs `create` and `update` on `secret/data/<target>/*`, and `read` on `secret/metadata/<target>/*` to check which secrets already exist (this reads metadata only, never values; on KV v1 it is `read` on the secret paths). With `--if-exists=overwrite` the check is skipped and the read is not needed. Writing metadata needs `create` and `update` on `secret/metadata/<target>/*`: for secrets that have metadata, and for every secret with `--if-exists=overwrite`, which also resets metadata; a delete needs `list` and `delete` on `secret/metadata/<target>/*`.

### Importing secrets
> Get help with `./medusa import -h`

Import a yaml file into a Vault instance

Usage:
  medusa import [vault path] ['file' to import | '-' read from stdin] [flags]

```
  Flags:
      --allow-legacy-unsigned   Accept legacy unsigned encrypted files, whose origin cannot be verified (unsafe)
  -d, --decrypt                 Decrypt the Vault data before importing
      --dry-run                 Show what the import would do without writing anything
  -m, --engine-type string      KV version of the mount [kv1|kv2]. Detected from the server; if given, it must match
  -h, --help                    help for import
      --if-exists string        What to do when a secret already exists on the server [fail|skip|overwrite]. fail writes nothing if any exists (default "fail")
      --max-age duration        Refuse encrypted files created longer ago than this, e.g. 24h (0: no limit)
  -p, --private-key string      Your RSA private key used to decrypt (PEM)
      --verify-key string       Signer's RSA public key used to verify the encrypted file (PEM)
```

Example:
```bash
# Read from file
./medusa import secret ./test/data/import-example-1.yaml
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/B/C/D]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/B/C/D/Db]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/B/E]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/F/G]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/Xa/Z]

# Import below a folder
./medusa import secret/folder ./test/data/import-example-1.yaml

# Read from stdin
cat ./test/data/import-example-1.yaml | ./medusa import secret -
```

Import files are validated before anything is written: a path that contains an empty, `.` or `..` segment rejects the whole file.

#### Secrets that already exist
Before writing anything, import checks whether any secret in the file already exists on the server. By default it then writes nothing and lists those paths, never their values:

```
./medusa import secret ./test/data/import-example-1.yaml
Error: refusing to import, nothing was written: 5 secret(s) already exist on the server:
  secret/A/B/C/D
  secret/A/B/C/D/Db
  secret/A/B/E
  secret/A/F/G
  secret/A/Xa/Z
Use --if-exists=skip to keep them and import the others, or --if-exists=overwrite to replace them
```

- `--if-exists=skip` leaves the existing secrets as they are and writes the others.
- `--if-exists=overwrite` replaces them with the values from the file.
- A KV v2 secret whose latest version is deleted still exists: writing it would add a version on top of its history, so it counts as existing.
- On KV v2, writes that must not replace anything use check-and-set, so the server also refuses to replace a secret that someone creates between the check and the write. KV v1 has no such guard. In fail mode, a secret that someone else creates between the check and the write is not replaced: that one secret fails, the others are still written, and the import exits non-zero and names it.
- `--if-exists=overwrite` also works on targets that require check-and-set (`cas_required`); it then needs `read` on `<mount>/metadata` to find each secret's current version.

`--dry-run` shows what the import would do, with any `--if-exists` mode, and writes nothing:

```
./medusa import secret ./test/data/import-example-1.yaml --dry-run --if-exists=skip
SKIP       secret/A/B/C/D
SKIP       secret/A/B/C/D/Db
SKIP       secret/A/B/E
SKIP       secret/A/F/G
SKIP       secret/A/Xa/Z
Dry run, nothing was written: 0 to create, 0 to overwrite, 5 to leave unchanged
```

Medusa imports files in the current export format (see [Export file format](#export-file-format)) and the nested files written by earlier versions, such as the examples in `test/data`. In nested files, a `json-object` key holds a whole secret as a JSON string; in the current format every key is imported as it is.

### Exporting secrets
> Get help with `./medusa export -h` and yaml is the default output format
Medusa export will take a [vault path] with [flags]

```
  Flags:
      --display-keys-only    Display only keys of secrets but not their values
  -e, --encrypt              Encrypt the exported Vault data
  -m, --engine-type string   KV version of the mount [kv1|kv2]. Detected from the server; if given, it must match
  -f, --format string        Specify the export format [yaml|json] (default "yaml")
  -h, --help                 help for export
  -o, --output string        Write to file instead of stdout
  -p, --public-key string    Recipient's RSA public key (PEM, at least 3072 bits)
  -s, --signing-key string   Your RSA private key used to sign the encrypted file (PEM, at least 3072 bits)
```

The path can be a folder or a single secret. If the token cannot read some secrets or folders, the export reads everything else, then fails with a list of every path it could not read and writes nothing. A partial export is never produced. Errors go to stderr, so stdout carries only exported data.

Example:

```
./medusa export secret/A --format="yaml"
medusa_export: 2
root: A
secrets:
  - path: A/B/C/D
    data:
      Da: Yaml value
  - path: A/B/C/D/Db
    data:
      DBa: value 1
      DBb: value 2
  - path: A/B/E
    data:
      Ea: value 1
      Eb: value 2
  - path: A/F/G
    data:
      Ga: value1
  - path: A/Xa/Z
    data:
      Za: value 1
      Zb: value 2
```

#### Export file format
An export lists every secret with its full path below the mount, and `root` records the path that was exported. Importing the file at the mount (`./medusa import secret export.yaml`) recreates the same paths; importing it below a folder (`./medusa import secret/copy export.yaml`) recreates them under that folder.

- Values keep their exact JSON types: numbers keep all their digits, `null` stays `null`, nested objects and lists stay nested, and strings that look like numbers or booleans stay strings.
- Empty secrets are exported, and a secret can have the same name as a folder.
- A KV v2 secret whose latest version is deleted or destroyed has no readable value. It is not exported, but listed under `skipped` with the reason, and reported on stderr by both export and import.
- Reading is strict: unknown fields, duplicate paths or keys, YAML aliases, a second YAML document and files from a newer Medusa are refused, so nothing in a file is silently ignored.
- `root`, the exported path, must be a valid path, and every secret the file lists (also under `skipped`) must be at or below it.
- Numbers written by hand must be plain decimal (`17`, `-0.5`, `1e3`). Other YAML forms such as `017`, `0x1F` or `1_000` are refused; quote them to keep them as text.
- Importing into a KV v1 mount refuses secrets with a top-level key named `path`, and writes nothing: OpenBao's KV v1 replaces that key with the secret's path.

A KV v2 secret whose settings or custom metadata differ from the defaults also carries them under `metadata`:

```
./medusa export secret/payments
medusa_export: 2
root: payments
secrets:
  - path: payments/api
    data:
      key: abc
  - path: payments/db
    data:
      password: hunter2
      user: app
    metadata:
      max_versions: 5
      cas_required: false
      delete_version_after: 720h0m0s
      custom_metadata:
        owner: payments-team
```

Import writes each secret's value, then its metadata. With `--if-exists=overwrite` it also resets the metadata of secrets that have none in the file, so a replaced secret matches the file completely, and a secret that requires check-and-set (`cas_required`) is replaced at its current version. Files from earlier Medusa versions (legacy files) say nothing about metadata, so it is left unchanged. Overwriting on a target that requires check-and-set needs `read` on `<mount>/metadata` to find each secret's current version. Only the current value and the metadata are migrated, not older versions. A file with metadata cannot be imported into a KV v1 mount, which cannot store it: the import is refused before anything is written. `--display-keys-only` hides custom metadata values as well.

`--output` files are created with owner-only permissions. Prefer `--encrypt` whenever the export leaves the machine.

### Verifying secrets
> Get help with `./medusa verify -h`
Medusa verify will take a [vault path] and an export file, the same as import, and check that the server holds exactly the secrets in the file. It reads the server and writes nothing.

```
  Flags:
      --allow-legacy-unsigned   Accept legacy unsigned encrypted files, whose origin cannot be verified (unsafe)
  -d, --decrypt                 Decrypt the export file before verifying
  -m, --engine-type string      KV version of the mount [kv1|kv2]. Detected from the server; if given, it must match
  -h, --help                    help for verify
      --max-age duration        Refuse encrypted files created longer ago than this, e.g. 24h (0: no limit)
  -p, --private-key string      Your RSA private key used to decrypt (PEM)
      --verify-key string       Signer's RSA public key used to verify the encrypted file (PEM)
```

A secret is reported as:
- `MISSING` when the file has it and the server does not;
- `DIFFERENT` when the server has other data, with the names of the keys that differ;
- `EXTRA` when the server has a secret below the exported path that the file does not, or a secret the export left out because it was deleted at the source.

Only paths and key names are printed, never values. The exit code is non-zero if anything is reported, so verify can gate a script.

To check a migration, run verify against the target after the import, and against the source to check that nothing changed there since the export:

```
./medusa export secret/A -o export.yaml          # source
./medusa import secret export.yaml               # target
./medusa verify secret export.yaml               # target
5 secret(s) checked: 5 matched, 0 missing, 0 different, 0 extra
```

When something does not match:

```
./medusa verify secret export.yaml
DIFFERENT  secret/A/B/E  (keys: Ea)
MISSING    secret/A/F/G
EXTRA      secret/A/Xa/New
5 secret(s) checked: 3 matched, 1 missing, 1 different, 1 extra
Error: verification failed: 3 problem(s); the server does not match export.yaml
```

An encrypted export needs `--decrypt` (with `--private-key` and `--verify-key`) for verify, as for import; without it the file is refused.

Values are compared exactly; numbers are compared by value, so `1.0` and `1` match. KV v2 metadata is compared too, and a difference names the fields, such as `(metadata: max_versions)`. Files written by earlier Medusa versions do not record the exported path, so for them only the secrets in the file are checked and extra secrets on the server are not looked for.

### Deleting secrets
> Get help with `./medusa delete -h`
Medusa delete will take a [vault path] with [flags]

```
  Flags:
  -y, --auto-approve         Skip interactive approval of plan before deletion
  -m, --engine-type string   KV version of the mount [kv1|kv2]. Detected from the server; if given, it must match
  -h, --help                 help for delete
```

Example:
```
./medusa delete secret/production
Deleting secret [secret/production/users/cart/database]
Deleting secret [secret/production/users/cart/database/users/readuser]
Deleting secret [secret/production/users/cart/database/users/writeuser]
Deleting secret [secret/production/users/user/database]
Deleting secret [secret/production/users/user/database/users/readuser]
? Do you want to delete the 25 secrets listed above? Only 'y' will be accepted to approve.? [y/N] y
The secrets has now been deleted


./medusa delete secret/staging --auto-approve
Deleting secret [secret/staging/users/cart/database]
Deleting secret [secret/staging/users/cart/database/users/readuser]
Deleting secret [secret/staging/users/cart/database/users/writeuser]
Deleting secret [secret/staging/users/user/database]
Deleting secret [secret/staging/users/user/database/users/readuser]
The secrets has now been deleted
```

Delete removes all versions and metadata of each secret (kv2) and cannot be undone.

### Decrypt secrets
> Get help with `./medusa decrypt -h`
Medusa decrypt will take a [FILE path] with [flags]

```
  Flags:
      --allow-legacy-unsigned   Accept legacy unsigned encrypted files, whose origin cannot be verified (unsafe)
      --max-age duration        Refuse encrypted files created longer ago than this, e.g. 24h (0: no limit)
  -o, --output string           Write the plaintext to a file with owner-only permissions instead of stdout
  -p, --private-key string      Your RSA private key used to decrypt (PEM)
      --verify-key string       Signer's RSA public key used to verify the encrypted file (PEM)
```

Example:
```
# Write to stdout
./medusa decrypt encrypted-export.json --private-key private-key.pem --verify-key signing-public-key.pem
medusa_export: 2
root: payments
secrets:
  - path: payments/api
    data:
      key: abc
  - path: payments/db
    data:
      password: hunter2
      user: app

# Write to a private file
./medusa decrypt encrypted-export.json --private-key private-key.pem --verify-key signing-public-key.pem --output plaintext-export.yaml
```

`decrypt` prints the signer's key fingerprint, the creation time and the source on stderr after verifying the signature.

### Encrypt secrets
> Get help with `./medusa encrypt -h`
Medusa encrypt will take a [FILE path] with [flags]

```
  Flags:
  -o, --output string        Write to file instead of stdout
  -p, --public-key string    Recipient's RSA public key (PEM, at least 3072 bits)
  -s, --signing-key string   Your RSA private key used to sign the encrypted file (PEM, at least 3072 bits)
```

Example:
```
./medusa encrypt plaintext-export.yaml --public-key public-key.pem --signing-key signing-key.pem --output encrypted-export.json
```

## Secure secret management outside Vault
Medusa will help you securely manage your secrets outside Vault.
This could for instance be as a backup of your Vault data or while your secrets are being transported between Vault instances.

### How the encryption works
Encrypted files (format version 2) use only FIPS 140-3 approved algorithms:

- The secrets are encrypted with **AES-256-GCM** using a fresh random key for every export.
- The AES key is encrypted for the recipient with **RSA-OAEP (SHA-256)**. Only the holder of the recipient's private key can decrypt the file.
- The file is signed with the sender's key using **RSA-PSS (SHA-256)**. The importer verifies the signature with `--verify-key` before decrypting, so a file that was modified, or created by anyone else, is rejected.
- All header fields are authenticated, and key fingerprints in the header give clear errors when the wrong key is used.
- The signed header records when the file was created and where the data came from (the Vault address and path, or the file name for `medusa encrypt`). `decrypt`, `import --decrypt` and `verify --decrypt` print both after verifying the signature.
- `--max-age` refuses files created longer ago than the given duration, for example `--max-age 24h`. An old export is still validly signed, so without this limit someone who can supply files could replay an outdated one and roll secrets back. The limit is off by default; set it in automated imports. A creation time in the future only prints a warning, as clocks can differ. Legacy files (version 1) record no creation time, so `--max-age` cannot check them; they are only accepted with `--allow-legacy-unsigned`.

Files written by upstream Medusa (unsigned, version 1) can still be decrypted with `--allow-legacy-unsigned`, which prints a warning.

### Key generation
Two key pairs are involved: the **recipient** key pair (who may decrypt) and the **signing** key pair (who produced the file). Both must be RSA with at least 3072 bits.

``` bash
umask 077
# Recipient: keep private-key.pem secret, give public-key.pem to the exporter
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out private-key.pem
openssl rsa -in private-key.pem -pubout -out public-key.pem

# Exporter: keep signing-key.pem secret, give signing-public-key.pem to the importer
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out signing-key.pem
openssl rsa -in signing-key.pem -pubout -out signing-public-key.pem
```

Exchange the public keys over a channel that guarantees their authenticity, and compare their fingerprints out of band.

### Exporting and encrypting Vault secrets
``` bash
./medusa export kv --encrypt --public-key="public-key.pem" --signing-key="signing-key.pem" --output="encrypted-vault-secrets.json"
```

### Importing and decrypting Vault secrets
``` bash
./medusa import kv encrypted-vault-secrets.json --decrypt --private-key="private-key.pem" --verify-key="signing-public-key.pem"
```

### FIPS 140-3
Medusa uses only FIPS-approved algorithms. To run them in Go's validated FIPS 140-3 cryptographic module, build with `GOFIPS140=latest` (or a specific module version) and run with `GODEBUG=fips140=on`. Check the current CMVP certificate status of the Go Cryptographic Module before relying on it for compliance.

## Help
To test out `medusa` on your laptop, `scripts/start-vault.sh` starts a local Vault dev server with TLS on `127.0.0.1` and writes `~/.medusa/config.yaml` with its address, CA certificate and a random root token. An existing config file is backed up first.

To check a full migration from HashiCorp Vault to OpenBao, `test/migration/run.sh` runs the end-to-end migration test against throwaway dev servers. See [test/migration/README.md](test/migration/README.md).

```
Usage:
  medusa [command]

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  decrypt     Verify and decrypt an encrypted Vault export file into plaintext in stdout or an output file
  delete      Recursively delete all secrets below the given path
  encrypt     Encrypt and sign a Vault export file onto stdout or to an output file
  export      Export Vault secrets as yaml
  help        Help about any command
  import      Import a yaml file into a Vault instance
  verify      Check that the secrets on the server match an export file
  version     Print the version number of Medusa

Use "medusa [command] --help" for more information about a command.
```
