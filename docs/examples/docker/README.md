# Using Docker to run Medusa

We will here show one way of using `medusa` with Docker, hiding a lot of the details and making your medusa commands shorter and faster to type.

First, define a function and export it. This could be done in your environment so that it is always available.

```
function medusa(){
  docker run --rm \
    -v "$(pwd)":/work \
    -v "$VAULT_CACERT":/etc/medusa/ca.pem:ro \
    -w /work \
    --user "$(id -u):$(id -g)" \
    --read-only --cap-drop ALL --security-opt no-new-privileges \
    -e VAULT_ADDR \
    -e VAULT_TOKEN \
    -e VAULT_CACERT=/etc/medusa/ca.pem \
    ghcr.io/your-org/medusa:<version>@sha256:<digest> "$@"
}
export -f medusa
```

`-e VAULT_TOKEN` without a value passes the variable from your shell, so the token does not appear in `docker inspect` output or the process list. Pin the image by digest so the exact build you reviewed is the one that runs.

Now export the `VAULT_ADDR`, `VAULT_CACERT` and `VAULT_TOKEN` variables:

```
export VAULT_ADDR=https://vault.example.com:8200
export VAULT_CACERT=/path/to/ca.pem
export VAULT_TOKEN=<token>
```

And now you are ready to run medusa like this

```
medusa import secret ./test/data/import-example-1.yaml
```

```
medusa export secret/A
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

To write to a file in the current directory, encrypted and signed:

```
medusa export secret/A --encrypt --public-key public-key.pem --signing-key signing-key.pem -o backup.json
```
