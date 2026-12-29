# openbao-plugin-secrets-backblaze

OpenBao secrets engine that issues short-lived Backblaze B2 application keys.

This is a fork of [Boostport/vault-plugin-secrets-backblazeb2](https://github.com/Boostport/vault-plugin-secrets-backblazeb2),
which grew out of Thomas L. Kula's engine. It keeps the upstream history and the [BSD 3-Clause licence](LICENSE).

## Installation

Build the plugin and copy it into the plugin directory of OpenBao:

```sh
CGO_ENABLED=0 go build -trimpath -o openbao-plugin-secrets-backblaze ./cmd/vault-plugin-secrets-backblazeb2
```

Register it by its SHA-256 and mount it. The maximum lease time of the mount limits the life of every key:

```sh
bao plugin register -sha256="$(sha256sum openbao-plugin-secrets-backblaze | cut -d' ' -f1)" \
  secret openbao-plugin-secrets-backblaze
bao secrets enable -path=backblaze -default-lease-ttl=1h -max-lease-ttl=24h openbao-plugin-secrets-backblaze
```

## Usage

Configure the engine with an application key that has `writeKeys`, `listKeys` and `deleteKeys`. The master key of the
account can only be renewed by hand, so `config/rotate-root` needs an application key.

```sh
bao write backblaze/config application_key_id=<id> application_key=-
bao write -force backblaze/config/rotate-root
bao write backblaze/roles/reader capabilities=listFiles,readFiles bucket_name=example-bucket name_prefix=reports/
bao read backblaze/creds/reader
```

| Path | Operations | Result |
| --- | --- | --- |
| `config` | read, write, delete | The key of the engine; reading shows the key id, never the key |
| `config/rotate-root` | write | Replaces the key of the engine and deletes the old one |
| `roles` | list | Names of the roles |
| `roles/<name>` | read, write, delete | What a key may do and how long it lives |
| `creds/<name>` | read | A new application key as a lease; the end of the lease deletes the key |

| Role field | Meaning |
| --- | --- |
| `capabilities` | Backblaze capabilities, separated by commas; required |
| `bucket_name` | Limits the key to one bucket |
| `name_prefix` | Limits the key to file names with this prefix; needs `bucket_name` |
| `key_name_prefix` | Start of the key's name, `vault-` by default |
| `ttl`, `max_ttl` | Lease times, below the maximum of the mount |

A role can hold any capability, `writeKeys` included. Give the right to write `config` and `roles/*` to administrators
only, and give everybody else `creds/<name>`.

Do not set `B2_LOG_LEVEL` for the plugin: from level 2 the Backblaze client logs whole requests and answers.
