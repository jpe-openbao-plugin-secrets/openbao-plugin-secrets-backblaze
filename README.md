# openbao-plugin-secrets-backblaze

OpenBao secrets engine that issues short-lived Backblaze B2 application keys.

[![CI][ci-badge]][ci]
[![License](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENSE)

This is a fork of [Boostport/vault-plugin-secrets-backblazeb2](https://github.com/Boostport/vault-plugin-secrets-backblazeb2),
which grew out of Thomas L. Kula's engine. It starts from upstream v0.2.0
(`877c649`) and keeps the [BSD 3-Clause licence](LICENSE).

## Installation

Each release holds the plugin for Linux, macOS and Windows, a list of SHA-256 checksums signed by the release workflow, and an SBOM per file. Check the
signature and then the file:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-backblaze/.github/workflows/release.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com checksums.txt
sha256sum --ignore-missing -c checksums.txt
```

Or build it. Either way, copy it into the plugin directory of OpenBao:

```sh
CGO_ENABLED=0 go build -trimpath -o openbao-plugin-secrets-backblaze ./secrets/backblaze/cmd
```

Register it by its SHA-256 and mount it. The maximum lease time of the mount limits the life of every key:

```sh
bao plugin register -sha256="$(sha256sum openbao-plugin-secrets-backblaze | cut -d' ' -f1)" \
  secret openbao-plugin-secrets-backblaze
bao secrets enable -path=backblaze -default-lease-ttl=1h -max-lease-ttl=24h openbao-plugin-secrets-backblaze
```

### Upgrade

Read the release notes, and check the signature and the file as for an installation. Then give the new program its own file name
in the plugin directory, register it with its version, and point the mount at that version:

```sh
version="v<version>"
install -m 0755 openbao-plugin-secrets-backblaze "<plugin directory>/openbao-plugin-secrets-backblaze-$version"
bao plugin register -sha256="$(sha256sum openbao-plugin-secrets-backblaze | cut -d' ' -f1)" \
  -command="openbao-plugin-secrets-backblaze-$version" -version="$version" secret openbao-plugin-secrets-backblaze
bao secrets tune -plugin-version="$version" backblaze
bao plugin reload -plugin openbao-plugin-secrets-backblaze
bao secrets list -detailed
```

`-version` has to be the version that the program reports, or OpenBao refuses the registration. The mount changes to the new
program with the reload, and the list then shows the same version twice. The configuration, the roles and the leases stay.

With several OpenBao nodes, copy the program to the plugin directory of every node before you register it, and run the reload on
every node. See the OpenBao guide [Upgrading plugins](https://openbao.org/docs/guides/upgrade/plugins/).

## Usage

Configure the engine with an application key that has `writeKeys`, `listKeys` and `deleteKeys`, and `listBuckets` too when a
role uses `bucket_name`. `config/rotate-root` gives the new key the same rights and the same end date. It refuses the master
key of the account and a key that is limited to a bucket or a prefix; renew those by hand.

```sh
bao write backblaze/config application_key_id=<id> application_key=-
bao write -force backblaze/config/rotate-root
bao write backblaze/roles/reader capabilities=listFiles,readFiles bucket_name=example-bucket name_prefix=reports/
bao read backblaze/creds/reader
```

| Path | Operations | Result |
| --- | --- | --- |
| `config` | read, create, update, delete | The active key id, any pending deletion id, and `address` and `ca_cert` when set; never the key |
| `config/rotate-root` | write | Replaces the engine key and finishes any pending old-key deletion first |
| `roles` | list | Names of the roles |
| `roles/<name>` | read, create, update, delete | What a key may do and how long it lives |
| `creds/<name>` | read | A new application key as a lease; the end of the lease deletes the key |

| Role field | Meaning |
| --- | --- |
| `capabilities` | Backblaze capabilities, separated by commas; required |
| `bucket_name` | Limits the key to one bucket; leave it out for all buckets, a blank name is refused |
| `name_prefix` | Limits the key to file names with this prefix; needs `bucket_name`, a blank prefix is refused |
| `key_name_prefix` | Start of the key's name, `vault-` by default |
| `ttl`, `max_ttl` | Lease times, below the maximum of the mount |

A field with an unknown name is refused. `max_ttl` applies to new leases and renewals, but Backblaze key expiry stays fixed.

See [API paths and examples](docs/api.md) and [provider permissions](docs/permissions.md) for the complete interface and
the management key's required capabilities.

`writeKeys` [grants full access to the Backblaze B2 account](https://www.backblaze.com/docs/cloud-storage-application-key-capabilities).
So the engine's key, and every key of a role with `writeKeys`, is as strong as the account.

Backblaze gets an expiry with every key: the maximum lease time of the mount, or `max_ttl` when that is shorter. So a key
ends there even when OpenBao cannot delete it. A lease whose key is already gone ends without an error.

`config/rotate-root` verifies the new key before storing it, keeps the old key id until deletion succeeds, and
finishes a pending deletion before the next rotation.

End all leases before `config` moves to another account; revocation through a different account returns an error, and
each key still ends at its Backblaze expiry.

Leave `B2_LOG_LEVEL` unset for the plugin: from level 2 the Backblaze client logs its requests and answers, with keys redacted.

### Policy of a caller

A caller needs `read` on the one role it uses, and nothing else of this engine:

```hcl
path "backblaze/creds/reader" {
  capabilities = ["read"]
}
```

Give the right to write `config` and `roles/*` to administrators only. The `default` policy of OpenBao already
lets a caller renew its own lease.

## Contributing

Run `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`. The tests use a local stand-in for Backblaze and
need no account. `nix develop` gives Go, the linter and `bao`; with `BAO_TEST_BINARY=bao` the tests also run the engine on
three OpenBao nodes. The engine is not tested against Backblaze itself. Keep the difference from upstream small, so its newer versions are easy to take over.

## License

[BSD 3-Clause](LICENSE), copyright Thomas L. Kula and contributors.

More documentation: <https://docs.jacobpevans.com>

[ci]: https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-backblaze/actions/workflows/ci-gate.yml
[ci-badge]: https://github.com/jpe-openbao-plugin-secrets/openbao-plugin-secrets-backblaze/actions/workflows/ci-gate.yml/badge.svg
