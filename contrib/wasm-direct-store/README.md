# wasm-direct-store

The Default Root of the file store of Connected Data Lake, built on
wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It gives a process that names zero roots the root of
its file store, written in the form and the style of wasm-direct-core, and it
asks for review toward wasm-direct-core on that ground. The Root Attachment
command and the Automated Discovery of the Default Root of the wasm-direct-fs
book in `contrib/wasm-direct-fs/spec` are its ground.

## What it does

Each mod exposes one struct:

| Mod             | Struct         | Role                                                                                                   |
| --------------- | -------------- | ------------------------------------------------------------------------------------------------------ |
| `attached_root` | `AttachedRoot` | The Attached Root setting of a process through Clap: the Root setting, else the Default Root          |
| `default_root`  | `DefaultRoot`  | The directory of the file store in the cache directory of the user, attached as a caller-held `Store` |

`AttachedRoot` implements the `Args` and `FromArgMatches` traits of the Clap
that wasm-direct-core re-exports, so a Clap command of the caller takes it
through `#[command(flatten)]`. It adds three global settings: `--store-root`
(`WASM_DIRECT_STORE_ROOT`), `--cache-home` (`XDG_CACHE_HOME`, `LOCALAPPDATA`
on Windows) and `--home` (`HOME`, `USERPROFILE` on Windows).
`AttachedRoot::root` answers the Root setting, else the Default Root of the
Cache Home and Home settings through `DefaultRoot::new`, and zero roots once
every setting stands empty or absent. The caller hands that root as a
parameter to each part of its process that reaches the store
(`wasm_direct_fs::store::Store::new`, `wasm_direct_fs::filesystem::Filesystem::new`,
`wasm_direct_fs::row_path::RowPath::new`), so one root serves the whole
process with zero process-wide state.

`DefaultRoot::new(cache_home, home)` answers `<cache home>/wasm-direct-fs`
from the Cache Home setting, else `<home>/.cache/wasm-direct-fs` from the Home
setting, and zero roots once both settings stand empty or absent. The caller
takes both settings through the `env` fields of its Clap struct.
`DefaultRoot::attach` creates the directory with each parent directory and
answers the `wasm_direct_fs::store::Store` of the root with the owner work of
its queue. The text of the root reads through `Deref<Target = str>`, so the
direct reads of `wasm_direct_fs::filesystem::Filesystem` take it as it stands.

## Why it stands as a crate

Every compiler, offload runtime and gateway of a node that names zero roots
reaches its files through the same Default Root, so two processes of one user
share one root. The book's store handle holds that attachment for the whole
process; here the caller holds the `Store` for the life of its process, and
the owner work of the store orders every mutating command of the root. The
attachment therefore lives in its owner, with zero process-wide state.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                     | Where                                                  |
| --------------------------------------------------------- | ------------------------------------------------------ |
| `builtins::fs::mkdir` with `fs::DIR_MODE`, recursive       | the directory of the root and its parents, one eDMA call |
| `path::PathBuf::try_from`                                  | the path of the root                                   |
| `builtins::pipe::pipe2` and `TypedRx::next`, through `Store` | the owner work of the attached root                  |
| `RuntimeBuilder::try_default`, `build_local`, `block_on`   | the cases, on the eDMA default runtime as it ships     |
| `builtins::fs::rmdir`                                      | the removal of the case directories                    |
| `clap::{Arg, ArgMatches, Args, Command, FromArgMatches}`, the core re-export | the three global settings of `AttachedRoot` |

## Principles kept

- Idle CPU near zero: the owner work of the store waits on an eDMA read of its
  pipe, and the scheduler gives it zero CPU while zero commands arrive.
- `#![no_std]` with `alloc` and `core` alone; zero locks, atomics and statics;
  the attachment lives in the store the caller holds.
- Dependencies: `wasm-direct-core` with the features `alloc`,
  `builtins-fs` and `clap-derive`, and the rebuilt `wasm-direct-fs`.
  `clap-derive` carries the core re-export of Clap with its `env` feature and
  leaves core `std` off; the derive output names `::std`, so `AttachedRoot`
  takes the builder form of Clap. The cases add
  `foreign-lang-items`, `runtime` and the eDMA kind of the target:
  `edma-io-uring` on Linux, `edma-windows` on Windows. `cargo tree -e normal`
  lists zero `spin` on Linux, Windows and macOS.
- Each mod exposes one struct; every literal stands in the `consts.rs` of its
  mod; every implementation carries its 교시 comment with the order text; every
  setting arrives through the Clap struct of the caller.
- The style of wasm-direct-core: one use block in the order alloc, core,
  external crates, crate, super, self; rustfmt with the repository
  configuration; clippy with `-D warnings`.

## Case run

| Stage                                                       | Result   |
| ----------------------------------------------------------- | -------- |
| `rustfmt --edition 2024 --check`                             | 0        |
| `cargo clippy -p wasm-direct-store -- -D warnings`, Linux    | 0        |
| the lib cases of `wasm-direct-store`, Linux io_uring         | 2 passed |
| `cargo clippy -p wasm-direct-store -- -D warnings`, Windows  | 0        |
| `cargo clippy -p wasm-direct-store -- -D warnings`, macOS    | 0        |
| the lib cases of `wasm-direct-store`, DataPond-VM Windows     | 2 passed |
| `cargo tree -p wasm-direct-store -e normal`, `spin` lines    | 0, 0, 0  |

## Review

`attached_root`, case `roots_of_settings`, after the Clap builders of
wasm-direct-core (`edma/mod.rs:132-143` and `thread/pool.rs:45-77`: each
setting with its environment value, its long name and `global = true`,
flattened into the command of the caller) on the re-export of `lib.rs:75-76`:

- The Root setting names the root, before or after a subcommand of the
  caller.
- An empty Root setting yields to the Default Root of the Cache Home setting,
  then of the Home setting.
- Empty settings on every side answer zero roots.
- A setting without its value, and an argument outside the three, end the
  parse with the answer of Clap.

`default_root`, case `roots_of_settings`:

- A Cache Home setting names the root, with or without a Home setting.
- An empty Cache Home setting yields to the Home setting, as the XDG Base
  Directory rule reads an empty setting.
- Empty or absent settings on both sides answer zero roots.
- The first attachment creates the root and both parents in one eDMA mkdir.
- A second attachment on the standing directory answers its store again.
- Dropping the store ends the owner work with a clean answer.
- An error of the mkdir or of the pipe of the store reaches the caller as it
  stands, and the caller answers zero store handles on it.
