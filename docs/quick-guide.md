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
Secret successfully written to Vault instance on path [/A/B/E]
Secret successfully written to Vault instance on path [/A/Xa/Z]
Secret successfully written to Vault instance on path [/A/F/G]
Secret successfully written to Vault instance on path [/A/B/C/D]
Secret successfully written to Vault instance on path [/A/B/C/D/Db]



./medusa import secret/folder ./test/data/import-example-1.yaml
Secret successfully written to Vault instance on path [folder/A/F/G]
Secret successfully written to Vault instance on path [folder/A/B/C/D]
Secret successfully written to Vault instance on path [folder/A/B/C/D/Db]
Secret successfully written to Vault instance on path [folder/A/B/E]
Secret successfully written to Vault instance on path [folder/A/Xa/Z]

```

## Exporting data
> Get help with `./medusa export -h` and yaml is the default output format
Medusa import will take a [vault path] with [flags]
Example:

```
./medusa export secret --format="yaml"
A:
  B:
    C:
      D:
        Db:
          DBa: value 1
          DBb: value 2
    E:
      Ea: value 1
      Eb: value 2
  F:
    G:
      Ga: value1
  Xa:
    Z:
      Za: value 1
      Zb: value 2
folder:
  A:
    B:
      C:
        D:
          Db:
            DBa: value 1
            DBb: value 2
      E:
        Ea: value 1
        Eb: value 2
    F:
      G:
        Ga: value1
    Xa:
      Z:
        Za: value 1
        Zb: value 2
```

If you want to get the output in a Json format, simply add `format="json"` like this
```
./medusa export secret --format="json"
{
  "A": {
    "B": {
      "C": {
        "D": {
          "Db": {
            "DBa": "value 1",
            "DBb": "value 2"
          }
        }
      },
      "E": {
        "Ea": "value 1",
        "Eb": "value 2"
      }
    },
    "F": {
      "G": {
        "Ga": "value1"
      }
    },
    "Xa": {
      "Z": {
        "Za": "value 1",
        "Zb": "value 2"
      }
    }
  },
  "folder": {
    "A": {
      "B": {
        "C": {
          "D": {
            "Db": {
              "DBa": "value 1",
              "DBb": "value 2"
            }
          }
        },
        "E": {
          "Ea": "value 1",
          "Eb": "value 2"
        }
      },
      "F": {
        "G": {
          "Ga": "value1"
        }
      },
      "Xa": {
        "Z": {
          "Za": "value 1",
          "Zb": "value 2"
        }
      }
    }
  }
}
```
