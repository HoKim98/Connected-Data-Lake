# wasm-direct-console

The console items of Connected Data Lake, built on wasm-direct-core.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It holds the account items that the console guest
`crates/wasm-direct-webui` serves, written in the form and the style of
wasm-direct-core.

## What it does

| Mod               | Struct           | Role                                                                             |
| ----------------- | ---------------- | -------------------------------------------------------------------------------- |
| `arch`            | `Arch`           | The processor architecture of a machine: `aarch64` or `x86_64`                   |
| `assets`          | `Assets`         | The file names of the image volumes: page, symbols, install script, releases     |
| `command_state`   | `CommandState`   | The state of one relayed command: queued, running, then succeeded or failed      |
| `config`          | `Config`         | The settings file: origins, local controller base, downloads, release manifest   |
| `controller`      | `Controller`     | The record of one controller: identity, last report, stop, snapshot, telemetry   |
| `controller_info` | `ControllerInfo` | The identity of a controller: its UUID, its machine, its system and architecture |
| `disk`            | `Disk`           | One disk of a telemetry sample: its name, the directory it stands at, its bytes  |
| `document`        | `Document`       | The document of one account: the record of each controller under its UUID        |
| `mount`           | `Mount`          | One mount of a snapshot: its UUID, resource, directory inside it, target, state  |
| `mount_state`     | `MountState`     | The state of one mount: mounted at its target or unmounted from that target      |
| `platform`        | `Platform`       | The operating system of a machine: `linux`, `macos` or `windows`                 |
| `provider`        | `Provider`       | A third-party account management system of OpenID Connect: its issuer and client |
| `sample`          | `Sample`         | The telemetry sample of a machine: its cores, memory, disks and desktop sessions |
| `snapshot_ref`    | `SnapshotRef`    | The name of one resource snapshot of a controller: its revision and capture time |
| `storage`         | `Storage<'a>`    | The JSON files of a root: each read with the key of its bytes, each write on it  |
| `tenant`          | `Tenant`         | The directory name of an account: 64 lowercase hexadecimal digits of its subject |
| `user`            | `User`           | The account of a signed-in user: its issuer, email, name, subject and short name |

## Why it stands as a crate

The console guest and the controller share these items: the controller
registers itself to the account of the signed-in user, and the console guest
keeps the rows of that account under its tenant directory. One crate gives
both sides one form of the account.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                                    | Where                                   |
| ------------------------------------------------------------------------ | --------------------------------------- |
| `serde::BytesSerialize::to_json_bytes`, feature `serde-json`             | the JSON forms of the row structs       |
| `serde::BytesDeserialize::parse_json_bytes`, feature `serde-json`        | the claims of `User`                    |
| `digest::SHA256` through `digest`, feature `ring`                        | the directory name of `Tenant`          |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on`             | the mod-local cases on the eDMA runtime |

## Principles kept

- One struct per mod; every other item stays private to its mod.
- `#![no_std]` with `alloc` and `core` alone.
- The dependencies: wasm-direct-core with the features `alloc`, `ring` and
  `serde-json`, the rebuilt `wasm-direct-fs` for its `Hex`, and `serde` for
  the derives of the JSON form that the console guest serializes. JSON goes
  through the codec of wasm-direct-core, with zero JSON crates of its own.
- Zero Mutex, RwLock or spin: `cargo tree -p wasm-direct-console -e normal`
  lists zero spin on x86_64 Linux and on x86_64 Windows.
- The crate holds zero tasks, timers or loops, so a node at rest spends zero
  CPU on it.
- A `교시` comment carries the order of each implementation; the style of
  wasm-direct-core in every line; rustfmt and clippy clean.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                                    | Answer        |
| ------------------------------------------------------------------------ | ------------- |
| rustfmt                                                                  | clean         |
| clippy `-D warnings`, x86_64-unknown-linux-gnu                           | clean         |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc`   | clean         |
| mod-local cases, x86_64-unknown-linux-gnu, io_uring eDMA kind            | 16 passed     |
| spin in the normal dependency tree, x86_64 Linux and x86_64 Windows      | 0 and 0       |

## Review

- `provider`: a form without its `issuer` or its `client` answers the error
  of the JSON codec, and fields outside the two stay outside the provider.
  The form writes `client` ahead of `issuer`, the order of the fields; the
  console reads the endpoints of the provider from the
  `/.well-known/openid-configuration` of its issuer. The precedent is the
  serde form of wasm-direct-core `epipe/builtins/grep.rs:21`.
- `user`: a claim set without its issuer or its subject answers the error of
  the JSON codec, and the optional claims stand empty when absent. Claims
  outside the five fields stay outside the account. The `iss` claim of OpenID
  Connect fills the issuer, the account management system the account stands
  linked to (the linkage the user settings tab shows), and the
  `preferred_username` claim fills the short name; the JSON form writes them
  as `issuer` and `username`, and a claim set holding both names of one field
  answers the duplicate field error of the codec.
- `storage`: a name with zero rows answers zero values and zero keys. The key
  of a read is the SHA-256 of the bytes of that read, the same key the writer
  of wasm-direct-fs gives the row, so a write on that key lands once the row
  stands unchanged; a stale key and zero keys on a standing row answer
  `ResourceBusy`. JSON of another shape answers the error of the codec, and a
  name outside the defined set answers `InvalidInput`. Every write goes
  through the one owner work of the store of the root; reads take zero queue
  slots.
- `tenant`: every subject identifier, the empty one, a dot pair and a run of
  slashes included, answers 64 lowercase hexadecimal digits, a single defined
  segment of the file store.
- `snapshot_ref`: the revision spans every `u64` and the capture instant every
  `i64`, the extreme values included, and both round trip byte for byte. A
  name without either field, a snake case field name, a negative revision or a
  fractional instant answers the error of the JSON codec; fields outside the
  two stay outside the name. The JSON codec reads a two element array as the
  two fields in their order, and an array of any other length answers its
  error.
- `command_state`: the four states write and read as the lowercase names
  `failed`, `queued`, `running` and `succeeded`, and `is_terminal` answers
  true for `failed` and `succeeded` alone. A capitalized name, any other name,
  the empty name, a number, `null` and the map form answer the error of the
  JSON codec. The state set holds zero cancel state: the controller holds
  every permission, so a command always reaches its controller.
- `disk`: the byte counts span every `u64`, and a name or a directory in any
  script, a Windows drive root with its backslash included, round trips byte
  for byte. The disk stands as the controller reports it: free bytes above
  the total bytes and empty names read as given. A missing field, a negative
  count, a snake case field name or a number in place of a directory answers
  the error of the JSON codec; fields outside the four stay outside the disk.
- `sample`: the core and session counts span every `u32`, the memory bytes
  every `u64` and the instant every `i64`, and a sample round trips byte for
  byte with its disks in their order. A sample with zero disks reads as
  given. A missing field, a count beyond its range, a negative count, a disk
  row of another shape and `null` answer the error of the JSON codec; fields
  outside the five stay outside the sample.
- `platform`: the three systems write and read as `linux`, `macos` and
  `windows`, the keys the dashboard names them by. A capitalized name, another
  name of a system such as `darwin` or `macOS`, the empty name, a number and
  `null` answer the error of the JSON codec.
- `arch`: the two architectures write and read as `aarch64` and `x86_64`, the
  `target_arch` names of Rust. Another name of an architecture such as `arm64`,
  `x64` or `x86-64`, a capitalized name, the empty name and `null` answer the
  error of the JSON codec.
- `controller_info`: the UUID of the controller, the identity of its machine
  and the name of the machine read as the controller gives them, the empty
  text included, and the identity round trips byte for byte. A missing field,
  a system or an architecture outside `Platform` and `Arch`, and a number in
  place of a text answer the error of the JSON codec; fields outside the five
  stay outside the identity. The identity holds zero default value, since
  `Platform` and `Arch` name only the systems and architectures a controller
  runs on.
- `mount_state`: the two states write and read as the lowercase names
  `mounted` and `unmounted`, the name the dashboard filters the mounts by. A
  capitalized name, any other name such as `mounting`, the empty name, a
  number, a boolean, `null` and the map form answer the error of the JSON
  codec.
- `mount`: the UUID of the mount and of its resource, the directory inside the
  resource and the target read as the controller gives them, and a mount round
  trips byte for byte. The empty directory names the root of the resource, a
  directory in any script reads as given, and the target stands as a Windows
  drive such as `D:` or a directory such as `/run/user/<uid>/...`. A missing
  state, a state outside `MountState`, `null` in place of a directory, a
  number in place of a UUID and an empty array answer the error of the JSON
  codec; fields outside the five, such as a read-only flag, stay outside the
  mount, since the controller holds every permission and every mount takes
  reads and writes.
- `controller`: the identity, the report instant in seconds, the stop flag,
  the snapshot name and the telemetry sample read as the controller reports
  them, and a record round trips byte for byte. A record before its first
  sample reads with `null` or with zero telemetry field, and stands with zero
  sample. A missing identity, report instant or snapshot name, a snake case
  field name, a number in place of the stop flag and a sample of another shape
  answer the error of the JSON codec. Fields outside the five, such as a
  label, a revoked flag or a list of past snapshots, stay outside the record:
  the controller holds every permission, and the dashboard reads the newest
  snapshot alone.
- `document`: the records stand under the UUIDs of their controllers in byte
  order, whatever order the JSON form gives, and an account with zero
  controllers reads and writes as `{"controllers":{}}`. A form without the
  map, an array or `null` in place of the map and a record of another shape
  answer the error of the JSON codec; fields outside the map stay outside the
  document.
- `assets`: the console deployment and the release deployment of the cluster
  both read: the console form gives the page and the icon symbols and stands
  with an empty installation script and winget row, the release form gives
  the installation script and the winget row and stands with an empty page and
  symbols. Every name round trips byte for byte. A form without the asset
  directory or the release store, `null` in place of a name, a number in place
  of a directory and an empty array answer the error of the JSON codec;
  fields outside the six, such as the dashboard templates, stay outside.
- `config`: the settings files of both deployments of the cluster read as
  mounted: the release form stands with empty anonymous link and relay
  origins and zero downloads. Every field round trips byte for byte. A form
  without the file names, the console origin or the release manifest, a
  download given as a number and a snake case field name answer the error of
  the JSON codec. Fields outside the seven, such as a fixed issuer and client,
  an authentication proxy, a data directory or mount drivers, stay outside:
  sign-in comes through the account systems of anonymous links, and the
  console holds zero state of its own.
