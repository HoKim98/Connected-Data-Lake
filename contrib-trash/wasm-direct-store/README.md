# wasm-direct-store

Records, leases and host mirrors on the content-addressed `Filesystem` of
`wasm-direct-fs`. The crate is a `no_std` + `alloc` library over
`wasm-direct-core` host operations; the same source builds for PolyASM targets
and, with `std`, for the host.

## Volume

`Volume::new(root, data)` pairs the Filesystem rooted at `root` with the host
data path `data` it stands for:

| Path                | Filesystem name  | Reads                           | Writes                              |
| ------------------- | ---------------- | ------------------------------- | ----------------------------------- |
| `data/x/y`          | `x/y`            | the Filesystem file             | the Filesystem file                 |
| `/etc/x` (absolute) | `host/etc/x`     | import the host file, then read | write, then export to the host path |
| `x/y` (relative)    | `repository/x/y` | import the host file, then read | write, then export to the host path |

`read`, `read_range`, `read_json`, `metadata`, `list`, `write_atomic`,
`remove` and `rename` take paths in this form; `name(path)` answers the
Filesystem name and `filesystem()` the Filesystem itself.

## Store

`Store::new(volume, root)` keeps one JSON record per file at
`<root>/collections/<collection>/<id>`, with the fields `id`, `collection`,
`revision`, `updatedAt` (epoch milliseconds) and `data`.

- `put(collection, id, expected_revision, data)` writes revision
  `expected_revision + 1` while the stored revision equals
  `expected_revision` (0 for an absent record); `remove` takes the same
  revision guard. Both publish through `write_if` / `delete_if` on the object
  key they read, so concurrent writers serialize on the Filesystem row.
- `get`, `metadata` (the envelope alone; records past `WHOLE` bytes answer
  from their first or last `HEAD` bytes), `ids`, `record_ids(after, limit)`,
  `records(offset, limit)`, `records_metadata`, `all` and
  `batch(ids, width, visit)` read records, `width` reads in flight.
- Collection and record keys hold 1 to 160 bytes of ASCII letters, digits,
  `_`, `-` and `.`, other than `.`, `..` and `.index` (`check_key`).

## Lock

`Lock::acquire(volume, path)` writes the lease file `locks/<name(path)>`
holding `{"token", "expires"}` through `write_if`; a lease lapses `LEASE`
(`lock.rs`) after its write, so the lease of an owner that stops frees itself. `try_acquire`
answers `ResourceBusy` at once while another owner holds the lease;
`release` removes the lease while its token still stands in it.

## Content keys

`sha256(bytes)` answers the lowercase hex SHA-256 the Filesystem names its
objects by. `ContentKey` (`update` per piece, `finish`) is the Filesystem's own
running sum and answers the 32 key bytes, and `hex` writes any bytes as
lowercase hex.

## Build

```sh
cargo check -p wasm-direct-store --features std
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p wasm-direct-store \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```
