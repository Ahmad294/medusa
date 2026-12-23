# Security policy

## Reporting a vulnerability
Do not open a public issue. Report vulnerabilities privately through GitHub's private vulnerability reporting on this repository (**Security** tab, **Report a vulnerability**).

## Supported versions
Only the latest release and the `main` branch receive security fixes.

## Threat model
Medusa copies secrets between Vault (or OpenBao) instances and files. It protects:

| Asset | Threat | Protection |
|---|---|---|
| Vault token | Disclosure through the process list, shell history, logs or other local users | `VAULT_TOKEN`, `--token-file` or Kubernetes login; warning on `--token`; permission warnings for token and config files; Kubernetes login tokens revoked on exit |
| Vault token and secrets in transit | Interception or server impersonation | TLS verified by default, private CA via `--ca-cert`, TLS 1.2 minimum, plaintext HTTP refused for remote servers, warnings when verification is disabled |
| Exported secrets on disk | Reading by other local users | Output files created `0600` through an atomic temp-file rename that does not follow symlinks |
| Exported secrets in transit or backup | Disclosure, modification, forgery | AES-256-GCM + RSA-OAEP-SHA256 encryption, RSA-PSS-SHA256 signature verified before decryption, authenticated header, 3072-bit minimum keys |
| Target Vault | Crafted import file writing outside the target path, or injecting request fields | `.`/`..`/empty path segments rejected before any write; nested JSON parsed, never concatenated into requests |
| Terminal and logs | Secret values in error messages | Secret data never logged; parse errors redacted; `--display-keys-only` masks every value |
| Release artifacts | Tampered binaries or images | Pinned toolchain and actions, checksums, keyless cosign signatures, SBOMs, build provenance attestations |

### Trust assumptions
- The machine running Medusa, and its administrator, are trusted.
- The Vault servers Medusa talks to are trusted for the data they return. A malicious source server could return arbitrary secrets, but cannot make Medusa act on a different server.
- Whoever holds the signing private key is trusted to produce import files. Exchange public keys over an authenticated channel.

### Known limitations
- Plaintext output to stdout is by design. Redirect it carefully or use `--output` / `--encrypt`.
- Go cannot reliably wipe secrets from memory; they live in the process until it exits.
- Some error paths still exit the process directly (`log.Fatal`). On those paths a Kubernetes login token is not revoked and remains valid until its TTL expires. Use short token TTLs on the Vault role.
- On Windows, file permission bits are not enforced. Protect output directories with ACLs.
- Files written by upstream Medusa (format version 1) are unsigned. They are only accepted with `--allow-legacy-unsigned`.
- `delete` permanently removes all versions and metadata of kv2 secrets.
- Batch tokens cannot be revoked. If the Kubernetes auth role issues batch tokens, the token Medusa obtains stays valid until its TTL expires, even after the job ends. Set `token_type=service` on the role.

## Verifying a release
Replace `<owner>` with the GitHub owner of this repository.

Binaries:
```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/<owner>/medusa/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
gh attestation verify medusa_<version>_linux_amd64.tar.gz --repo <owner>/medusa
```

Container image (always deploy by digest):
```bash
cosign verify ghcr.io/<owner>/medusa@sha256:<digest> \
  --certificate-identity-regexp '^https://github\.com/<owner>/medusa/\.github/workflows/release-docker\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/<owner>/medusa@sha256:<digest> --repo <owner>/medusa
```
