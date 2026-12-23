# Medusa quick guide

## Setting up Medusa
Configure Medusa with environment variables, so the token never appears on the command line:
```
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_CACERT=/path/to/ca.pem
export VAULT_TOKEN=<token>
```

The same keys can be stored in `~/.medusa/config.yaml` (restrict it with `chmod 600`), or the token can be read from a file with `--token-file`. See the [README](../README.md#setting-up-medusa) for all options and the [security notes](../README.md#security).

## Importing data
> Get help with `./medusa import -h`
Medusa import will take a [vault path] with [flags]
Example:
```
./medusa import secret ./test/data/import-example-1.yaml
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/B/C/D]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/B/C/D/Db]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/B/E]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/F/G]
Secret successfully written to Vault [https://vault.example.com:8200] using path [A/Xa/Z]

./medusa import secret/folder ./test/data/import-example-1.yaml
Secret successfully written to Vault [https://vault.example.com:8200] using path [folder/A/B/C/D]
Secret successfully written to Vault [https://vault.example.com:8200] using path [folder/A/B/C/D/Db]
Secret successfully written to Vault [https://vault.example.com:8200] using path [folder/A/B/E]
Secret successfully written to Vault [https://vault.example.com:8200] using path [folder/A/F/G]
Secret successfully written to Vault [https://vault.example.com:8200] using path [folder/A/Xa/Z]
```

If a secret in the file already exists on the server, import writes nothing and lists it. Add `--dry-run` to see what would happen, and `--if-exists=skip` or `--if-exists=overwrite` to choose. See [Secrets that already exist](../README.md#secrets-that-already-exist).

## Exporting data
> Get help with `./medusa export -h` and yaml is the default output format
Medusa export will take a [vault path] with [flags]. The path can be a folder or a single secret.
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

If you want to get the output in a Json format, simply add `--format="json"` like this
```
./medusa export secret/A/F --format="json"
{
  "medusa_export": 2,
  "root": "A/F",
  "secrets": [
    {
      "path": "A/F/G",
      "data": {
        "Ga": "value1"
      }
    }
  ]
}
```

Every secret is listed with its full path below the mount, so importing the file at the mount recreates the same paths. See [Export file format](../README.md#export-file-format).

## Verifying a migration
After importing, check the target with the same path and file:

```
./medusa verify secret export.yaml
5 secret(s) checked: 5 matched, 0 missing, 0 different, 0 extra
```

Verify compares values and KV v2 metadata. See [Verifying secrets](../README.md#verifying-secrets).

KV v2 secrets keep their settings and custom metadata (`max_versions`, `cas_required`, `delete_version_after`, `custom_metadata`) through export and import. Only the current value is migrated, not older versions. See [Export file format](../README.md#export-file-format).
