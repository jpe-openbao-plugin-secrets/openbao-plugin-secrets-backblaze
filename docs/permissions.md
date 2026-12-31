# Provider permissions

The engine's management login needs these Backblaze B2 application key capabilities:

- `listKeys` to look up and revoke issued keys and to inspect the configured key during rotation
- `writeKeys` to issue role keys and a rotation successor
- `deleteKeys` to revoke keys and finish rotation
- `listBuckets` when any role uses `bucket_name`, so the engine can resolve the bucket name to its provider identifier

Backblaze documents the individual capabilities and states that `writeKeys` grants full account access in its
[application key capabilities reference](https://www.backblaze.com/docs/cloud-storage-application-key-capabilities).
The reference does not describe a combined minimum for this engine; the set above follows the provider calls this
engine makes. A provider preset for this engine is **NOT VERIFIED**.
