# wasm-direct-fs

The file store of Connected Data Lake, built on wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It offers one facility, the file store of a node,
written in the form and the style of wasm-direct-core, and it asks for review
toward wasm-direct-core on that ground. The design book in `spec` is its
ground.

## What it does

The file store keeps every file of a node under one root directory:

- `<root>/table/<bucket>/<segment>/.../<bucket>/<last segment>.parquet` holds
  the row file of each file: its name, its object key, its size, its first and
  last write instants, and its contents up to the Carried Contents Limit of
  4,096 bytes.
- `<root>/objects/<first two digits>/<object key>` holds the contents of each
  larger file under the SHA-256 of the contents in 64 lowercase hexadecimal
  digits.
- Every write lands as a staged file first and takes its published name
  through a single rename.

Each mod exposes one struct:

| Mod           | Struct           | Role                                                                                     |
| ------------- | ---------------- | ---------------------------------------------------------------------------------------- |
| `name`        | `Name<'a>`       | A defined name: up to 4,096 bytes of segments of 1 to 240 bytes joined by a slash        |
| `bucket`      | `Bucket`         | The bucket directory of a segment: bits 04:00 of its FNV-1a value, one of 32 names       |
| `deleter`     | `Deleter<'a>`    | The Delete command: the file and the table directory of a name                           |
| `hex`         | `Hex`            | The lowercase hexadecimal text of bytes                                                  |
| `row_path`    | `RowPath`        | The table directory, the row file and the staged row file of a name                      |
| `object_path` | `ObjectPath<'a>` | The object file and the staged object file of an object key                              |
| `renamer`     | `Renamer<'a>`    | The Rename command: the table directory and the file of a name to a destination name     |
| `row`         | `Row<'a>`        | The Row File Format: a single row group with a single row in Parquet bytes, both ways    |
| `filesystem`  | `Filesystem<'a>` | The Read command: the whole contents of a file                                           |
| `writer`      | `Writer<'a>`     | The Write command: a group commit of a single file                                       |
| `stat`        | `Stat`           | The Metadata command: the object key, the size, the first and the last write instants    |
| `store`       | `Store`          | The owner of the mutating commands of a root: Write on a condition key, Delete, Rename   |
| `listing`     | `Listing`        | The List command: the files and the child directories of a directory in byte order       |

## Why it stands as a crate

The file store is a general facility: every guest and host crate that keeps
files on a node reaches it, among them `contrib/wasm-direct-store`,
`contrib/polydoom`, `contrib/wasm-direct-python`, `contrib/modec`,
`services/db/sql`, `crates/wasm-direct-webui` and the examples
`placement-cost`, `placement-cost-parquet`, `operators`, `python`,
`retention-copy`, `lakehouse-q6` and `pico`. One crate gives all of them one
layout and one set of commands. The thirteen mods describe the layout of this
one store, so they stay mods of this crate.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                                             | Where                                                                    |
| --------------------------------------------------------------------------------- | ------------------------------------------------------------------------ |
| `fs::read`: the whole file in one eDMA read                                       | `Filesystem::read`, `Stat::of`, the first write instant of `Writer`      |
| `fs::File::create`, `write_all`, `flush`, `close`                                 | the staged object and the staged row of `Writer::write`                  |
| `builtins::fs::rename`                                                            | each publication, the move of a deleted or a renamed entry               |
| `builtins::fs_stream::listdir` under `futures::future::try_join_all`              | the 32 bucket reads of `Listing::of`, the removals of `Deleter::delete`  |
| `builtins::fs::unlink`, `builtins::fs::rmdir`, `path::PathBuf::join`              | the row file and the moved directory of `Deleter::delete`                |
| `builtins::fs::statx`                                                             | the directory of `Listing::of` and of `Renamer::rename`                  |
| `builtins::fs::mkdir`, recursive, in the mode of `fs::File::create`               | the bucket directory of a renamed directory                              |
| `builtins::pipe::pipe2`, `pipe::TypedTx::send`, `pipe::TypedRx::next`, `close`    | the command queue and the reply pipe of each command of `Store`          |
| `builtins::clock::fill_random`                                                    | the batch token of each write                                            |
| `builtins::clock::wall_clock_now`                                                 | the last write instant of each write                                     |
| `digest::SHA256`                                                                  | the object key                                                           |
| `path::PathBuf`, `error::ErrorKind`, `result::Result`, `primitive::U64Primitive`  | every signature and every answer                                         |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on`                      | the mod-local cases on the shipped eDMA default runtime                  |

## Principles kept

- One struct per mod; every other item stays private to its mod.
- `#![no_std]` with `alloc` and `core` alone. The `std` feature stays a dummy
  with zero role, so every consumer resolves unchanged.
- Zero Mutex, RwLock or spin: `cargo tree -p wasm-direct-fs -e normal` lists
  zero spin on x86_64 Linux and on x86_64 Windows.
- wasm-direct-core is the one dependency, with the features `alloc`,
  `builtins-clock`, `builtins-fs` and `ring`. The cases take
  `foreign-lang-items`, `runtime` and the eDMA kind of the target
  (`edma-io-uring` on Linux, `edma-windows` on Windows), the kinds that the
  shipped `runtime` feature names.
- Every I/O goes through wasm-direct-core eDMA. The one owner work of a root
  waits on the eDMA read of its command queue, and the crate holds zero
  timers, so a node at rest spends zero CPU on it.
- Every literal sits in the `consts.rs` of its mod; `cfg_select!` picks the
  path-syntax bytes of the Windows volume; a `교시` comment carries the order of
  each implementation.
- The style of wasm-direct-core: use blocks in the order alloc, core,
  externals, crate, super, self, each group sorted; rustfmt and clippy clean.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                                    | Answer        |
| ------------------------------------------------------------------------ | ------------- |
| rustfmt                                                                  | clean         |
| clippy `-D warnings`, x86_64-unknown-linux-gnu                           | clean         |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc`   | clean         |
| mod-local cases, x86_64-unknown-linux-gnu, io_uring eDMA kind            | 23 passed     |
| spin in the normal dependency tree, x86_64 Linux and x86_64 Windows      | 0 and 0       |

## Review

Each mod passed a review of every principle and of every exceptional input
before its freeze:

- `name`: the name of zero bytes stands for the top directory. A name over
  4,096 bytes, a segment of zero bytes or over 240 bytes, a single dot, two
  dots, or a zero byte answers `InvalidInput`.
- `bucket` and `hex`: each answers every input.
- `row_path`: the top directory answers `InvalidInput` for its row file and
  its staged row file. On Windows a segment holding `:` or `\` answers
  `InvalidInput`.
- `object_path`: a key other than 64 lowercase hexadecimal digits answers
  `InvalidInput`.
- `row`: bytes outside the Row File Format answer `InvalidData`. The encoding
  matches the stored `table/8/manifest.json.parquet` byte for byte.
- `filesystem`: an absent file answers `NotFound`. An object shorter than the
  size of its row answers `UnexpectedEof`, and a longer one gets cut to that
  size.
- `writer`: an absent standing row gives the first write instant the value of
  the last one; every other read error reaches the caller as it stands.
- `stat`: an absent file answers `NotFound`, and a name outside the defined
  set or the top directory answers `InvalidInput`.
- `listing`: staged files and the dot entries stay outside the entries. A
  directory whose every bucket directory stands absent answers the error of
  its `statx`.
- `deleter`: an absent row file and an absent directory answer `NotFound`
  together, and either one alone completes the command. The top directory
  and a name outside the defined set answer `InvalidInput`. The moved
  directory takes a staged name in the parent table directory, beside the 32
  bucket directories and outside every List answer, so an interrupted command
  leaves it outside the listings as well.
- `renamer`: the top directory and a name outside the defined set answer
  `InvalidInput` on either side, and a name with zero rows and zero
  directories answers `NotFound`. A rename onto the same name moves the row
  in place and publishes it again. A destination directory holding entries,
  a destination inside the moved directory and a move across devices answer
  the error of the rename itself.
- `store`: one owner work runs every Write, Delete and Rename of a root in
  arrival order, so two writes on the same condition key publish one row and
  the second answers `ResourceBusy`. A standing row of another key, a
  condition key on a name with zero rows, and zero condition keys on a name
  with a row answer `ResourceBusy`. Every error of a command reaches its
  caller through the reply pipe of that command. A full queue of 64 commands
  holds the next send in its eDMA pipe write. Each command crosses the pipe
  by its bytes in a single write under 4,096 bytes. A caller whose work ends
  before its answer leaves a closed reader; that send ends with its error
  through the tracing facade, and the owner runs the next command. The owner
  work ends with success once every store of the queue ends, and with the
  error of the read for every other read error.
