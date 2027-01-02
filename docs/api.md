# API

The examples use the mount name `backblaze`. Example values are made up.

## `config`

Methods: `read`, `create`, `update`, `delete`.

Fields for `create` and `update`:

- `application_key_id` (string, required on `create`)
- `application_key` (string, required on `create`)
- `address` (string, optional): base URL of the B2 API, if not the public one; an `https://` URL without user, query, fragment, percent sign or dot segment
- `ca_cert` (string, optional): PEM certificates, and nothing else, to trust for the API instead of the system's

An `update` keeps the value of a field that is left out. A change of `address` or `ca_cert` needs `application_key` in
the same request. The engine ends leases with the key stored here, so end them before you delete the configuration; without it a
key lives until its expiry at Backblaze.

Read returns `application_key_id`, and `address` and `ca_cert` when they are set. The application key is never returned by a
config read.

```sh
bao write backblaze/config application_key_id=example-key-id application_key=-
bao read backblaze/config
bao delete backblaze/config
```

Example read answer:

```text
application_key_id  example-key-id
```

## `config/rotate-root`

Method: `update`. There are no input fields. The configured key must be an account-wide application key with the
capabilities listed in [permissions](permissions.md).

```sh
bao write -force backblaze/config/rotate-root
```

Example answer: no data is returned.

## `roles/`

Method: `list`.

Fields:

- `after` (string): name after which the list starts
- `limit` (integer): maximum number of names; all names when omitted or not above zero

```sh
bao list -format=json 'backblaze/roles/?after=reader&limit=10'
```

Example answer:

```json
["writer"]
```

## `roles/<role>`

Methods: `read`, `create`, `update`, `delete`.

Fields for `create` and `update`:

- `capabilities` (comma-separated strings, required on `create`): Backblaze capabilities for keys issued by this role
- `key_name_prefix` (string, default `vault-`): prefix for generated key names
- `bucket_name` (string, optional): restrict the key to one bucket
- `name_prefix` (string, optional): restrict file names; requires `bucket_name`
- `ttl` (duration in seconds, optional): default lease duration
- `max_ttl` (duration in seconds, optional): maximum lease duration

An `update` keeps the value of a field that is left out. Read returns the saved role fields. The role name is part of the path.

```sh
bao write backblaze/roles/reader capabilities=listFiles,readFiles bucket_name=example-bucket name_prefix=reports/
bao read backblaze/roles/reader
bao delete backblaze/roles/reader
```

Example read answer:

```text
capabilities     [listFiles readFiles]
bucket_name      example-bucket
key_name_prefix  vault-
name_prefix      reports/
ttl              0
max_ttl          0
```

## `creds/<role>`

Method: `read`. The role name is part of the path; there are no input fields. The response contains a newly issued
application key and its lease. The lease revokes the key when it ends.

```sh
bao read backblaze/creds/reader
```

Example answer with made-up values:

```text
Key                  Value
---                  -----
application_key_id   example-issued-id
application_key      example-issued-secret
lease_duration       3600
renewable            false
```
