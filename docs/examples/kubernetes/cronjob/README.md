# Kubernetes cronjob example
In this example we will deploy `Medusa` in Kubernetes via a `cronjob` that takes an hourly, encrypted and signed backup of a path in Vault.

The example follows these security practices:
- Medusa authenticates with the pod's service account through Vault's Kubernetes auth method. No Vault token is stored in the cluster, and the token Medusa obtains is revoked when the job ends.
- The Vault server certificate is verified against your CA. TLS verification is never disabled.
- The backup is encrypted for a recipient key and signed, so it is useless to anyone who copies it from the volume.
- The container runs as a non-root user with a read-only root filesystem, no capabilities, no privilege escalation and the default seccomp profile.

## Prepare Vault
Allow the job to read the path it backs up, and nothing else:
```bash
vault policy write medusa-backup - <<'POLICY'
path "secret/metadata/A/*"             { capabilities = ["list", "read"] }
path "secret/data/A/*"                 { capabilities = ["read"] }
path "sys/internal/ui/mounts/secret/*" { capabilities = ["read"] }
POLICY

vault write auth/kubernetes/role/medusa-backup \
    bound_service_account_names=medusa \
    bound_service_account_namespaces=<namespace> \
    token_policies=medusa-backup \
    token_type=service \
    token_ttl=10m
```

`read` on `secret/metadata/` is needed so that each secret's KV v2 metadata is included in the backup; without it the export fails rather than leaving the metadata out.

`token_type=service` matters: Medusa revokes its token when the job ends, but batch tokens cannot be revoked and stay valid until their TTL expires.

## Prepare keys
Generate the key pairs as described in the [README](../../../README.md#key-generation). The cluster only needs the **recipient's public key** and the **signing private key**. The recipient's private key stays offline with whoever restores backups.

```bash
kubectl create configmap medusa-trust \
    --from-file=ca.crt=./vault-ca.pem \
    --from-file=recipient.pub=./public-key.pem

kubectl create secret generic medusa-signing-key \
    --from-file=signing.key=./signing-key.pem
```

Restrict who can read the `medusa-signing-key` Secret with RBAC, and enable encryption at rest for Secrets in your cluster.

## Configure and deploy
Edit `configmap.yaml` with your Vault address, the path to back up and the Vault role. In `cronjob.yaml`, set the image to your own build pinned by digest.

```bash
kubectl apply -f configmap.yaml
kubectl apply -f serviceaccount.yaml
kubectl apply -f pvc.yaml
kubectl apply -f cronjob.yaml
```

A Cronjob is created and can be verified with
```
kubectl get cronjobs
NAME     SCHEDULE    SUSPEND   ACTIVE   LAST SCHEDULE   AGE
medusa   0 * * * *   False     0        32s             4h19m
```

Each run writes `/backup/backup.json` on the persistent volume, replacing the previous backup. Use a StorageClass with encryption at rest, and snapshots if you need history.

If your Kubernetes auth mount point is not `kubernetes`, for example because one Vault serves several clusters, add `--kubernetes-auth-path=<mount>` to the arguments.

## Restore
On a trusted machine that holds the recipient's private key:
```bash
./medusa import secret backup.json --decrypt \
    --private-key private-key.pem --verify-key signing-public-key.pem
```

Import into the mount (`secret`), not into the exported path: the export lists every secret with its full path below the mount, so importing into `secret/A` would recreate everything under `secret/A/A/...`.

If some of the secrets still exist, the import refuses to write anything and lists them. Run it with `--dry-run` first to see what would be created and replaced, then add `--if-exists=overwrite` to replace them (or `--if-exists=skip` to keep them). Afterwards, `medusa verify secret backup.json --decrypt --private-key private-key.pem --verify-key signing-public-key.pem` checks that Vault matches the backup.

## Cleanup
```bash
kubectl delete -f cronjob.yaml
kubectl delete -f pvc.yaml
kubectl delete -f serviceaccount.yaml
kubectl delete -f configmap.yaml
kubectl delete configmap medusa-trust
kubectl delete secret medusa-signing-key
```
