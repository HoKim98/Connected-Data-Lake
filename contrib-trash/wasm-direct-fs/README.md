# wasm-direct-fs

A content-addressed filesystem for wasm-direct guests. The crate is a
`no_std` + `alloc` library whose every host operation goes through
`wasm-direct-core` (`fs`, `fs_stream`, `pipe`, `clock`, `time`); the same
source builds for PolyASM targets and, with `std`, for the host. Its central
type is `Filesystem`, rooted at one host directory; `Stat`, `Columns`,
`ColumnExtent` and `Physical` describe what its lookups answer.

## Layout

```
<root>/
├── table/    one Parquet row per user file, mirroring the user namespace;
│             a row carries contents up to 4 KiB itself
├── objects/  every distinct larger content once, named by its SHA-256
└── stats/    a Parquet record of every command
```

### table

- The row of `a/b/c.json` is the file `table/<a>/a/<b>/b/<c>/c.json.parquet`.
- `<x>` is the one-character bucket (`0-9a-v`) of a name segment: the low five
  bits of its FNV-1a value. Each table directory holds at most the 32 bucket
  directories, so one directory listing fits one `readdir` buffer, and a
  listing reads the 32 buckets side by side.
- Row schema (all columns required, PLAIN, uncompressed, one row group):

| Column      | Parquet type                  | Content                                                   |
| ----------- | ----------------------------- | --------------------------------------------------------- |
| `name`      | BYTE_ARRAY (STRING)           | user file name                                            |
| `algorithm` | BYTE_ARRAY (STRING)           | object key algorithm, `sha256`                            |
| `object`    | BYTE_ARRAY (STRING)           | object key, 64 hex digits                                 |
| `size`      | INT64                         | bytes                                                     |
| `created`   | INT64 (TIMESTAMP millis, UTC) | first write                                               |
| `modified`  | INT64 (TIMESTAMP millis, UTC) | latest write                                              |
| `contents`  | BYTE_ARRAY                    | the file's bytes, in a row of a file up to `INLINE` bytes |

- A file of up to `INLINE` = 4096 bytes keeps its bytes in the seventh
  column of its row; a larger file's row holds the first six columns and
  names its object under `objects/`. Either row names the SHA-256 of the
  bytes in `object`, so `metadata` and `stat` answer the same key for the
  same bytes. A write of carried contents stages one file, the row, and
  spends one fsync; a read of them reads the row alone.
- `INLINE` comes from a sweep of 1 to 16 KiB files carried in their rows
  with a 4096-byte first row read (`benchmarks/fs-inline-*`, medians of ten
  runs): a carried put costs 181–211 µs at every size against 308–351 µs
  for an object-backed put, and a carried read 12.8–19.2 µs against
  18.6–21.2 µs; a lookup of a carried name costs 16.4–16.6 µs up to 3 KiB,
  18.1 µs at 4–6 KiB (a second read), 19.6 µs at 8 KiB and 21.1–22.6 µs at
  12–16 KiB against 15.9–16.2 µs for an object-backed name. Lookups outnumber
  writes, so the rows carry up to 4 KiB and the first row read takes 8192
  bytes: a lookup of a carried 1 or 4 KiB name costs 17.7 µs against 17.0 µs
  object-backed (1.030 [1.006, 1.054]), one read each.

- Name segments hold 1 to 240 bytes other than `.`, `..` and NUL.
- A write in progress lives in a `.<token>.tmp` file, which listings skip.
- A row lookup opens the row file, reads it with one 8192-byte `pread` (a
  second one only when the first fills its span) and closes the descriptor:
  zero `statx` calls. The fixed row reader (`Row::read_fixed`,
  `parquet::row`) then walks the six or seven page headers from byte 4 in
  schema order and takes each value in place: a `u32` length and its bytes
  for text and contents, eight little-endian bytes for an integer. It
  requires the footer right behind the last page and `PAR1` at the end,
  keeps the `algorithm` and 64-hex-digit `object` checks and a `contents`
  length equal to `size`, leaves the `name` column unread because the table
  path names the file, and copies the contents out only for a read that
  serves them. Any other layout goes to the full decoder
  (`parquet::decode`).

### objects

- An object lives at `objects/<first two key digits>/<key>`; its file name is
  the SHA-256 of its bytes, and a published object stays immutable. Files
  above `INLINE` bytes keep their bytes here.
- The key runs the SHA-256 compression function through
  `marker::<Accelerator, arch::Host, _>(sha2::compress256)` (`key.rs`), one
  call per run of whole 64-byte blocks (a 1 MiB part is one call). A runtime
  that admits the callee against the PolyASM interpreter serves the call with
  the host `sha2` (SHA extensions); every other runtime runs the guest body.
  Both give the same key.
- A write whose object stands with the same size inside the `STALE` window
  (`object.rs`) reuses it; an older copy gets published again, which renews
  its modification time. Up to 64 KiB the look at the standing copy
  (`statx`) runs beside the staged write, and a fresh copy removes the
  staged file; a larger object looks first.
- `collect` removes objects outside every row's reference set once their age
  passes `RETAIN` (`object.rs`), each under its shard lock.
- Reads take the object size from the table row: one `open`, one `pread`
  per 1 MiB part and one `close`, with zero `statx` calls
  (`object::read_known`, `object::read_into`). A whole read reserves the
  row's size once, so every part lands in place.
- `object_key(path)` answers the key a host path of `objects/` names,
  `is_row(path)` whether a host path is a table row, and, with `std`,
  `object_path(key)` the host path of a published object: the file a loader
  maps or `dlopen`s and a runtime classifies guest reads by.

### stats

- Files live at `stats/date=YYYY-MM-DD/<HHMMSS>-<micros>-<token>.parquet`
  (UTC, Hive partitions); each file holds many command rows and stays
  immutable after its one publish.
- Row schema: `at` (TIMESTAMP micros), `command`, `name`, `destination`,
  `offset`, `length`, `elapsed` (micros), `outcome` (`ok` or the error kind),
  `object`.
- The buffered rows live column by column: numbers in vectors, texts in one
  packed buffer per column (`parquet::Packed`), and each outcome as an error
  kind that becomes text when its batch goes out. The encoder reads the
  packed buffers in place.
- Two batches take turns: each starts with room for 256 rows (64 bytes of
  name and of object key per row), and a published batch comes back cleared
  as the spare of the next turn. A buffered row lands in room the batch
  holds, so the heap stays where the command left it while the command's
  answer lives. The guest allocator serves every request from the top of
  its heap first and reuses a released block once it joins the top, so a
  column vector that grows there strands every block below it: with growing
  vectors the reads after a 1000-file `write_batch` answer from up to 11
  drifting buffer addresses per size class, and with the two batches every
  read of a size class answers from one address.
- An instance publishes its buffered rows at `BATCH` rows, `AGE` after the
  first buffered row, or at a mutating command `AGE` after the last publish
  (`stats.rs`); `Filesystem::flush` publishes them at once. A failed publish keeps
  the rows for the next one.

## Commands

| Command     | Signature                                                                                       | Commit point                                                       |
| ----------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| list        | `list(directory) -> Vec<Value>`                                                                 | directory snapshot                                                 |
| names       | `names(directory) -> Vec<String>`, `names_window(directory, start, count)`                      | directory snapshot                                                 |
| read        | `read(name)`, `read_keyed(name)`, `read_parts(name, visit)`, `read_object_parts(key, visit)`    | row file open                                                      |
| read range  | `read_range(name, offset, length) -> Vec<u8>`                                                   | row file open                                                      |
| metadata    | `metadata(name) -> Value`, `stat(name) -> Stat`                                                 | row file open                                                      |
| columns     | `columns(name) -> Columns`                                                                      | row file open                                                      |
| read column | `read_column(&Columns, &ColumnExtent, buffer) -> Range<usize>`                                  | object immutable under its key                                     |
| read object | `read_object_into(key, offset, length, buffer) -> u64`                                          | object immutable under its key                                     |
| write       | `write(name, bytes)`, `write_if(name, bytes, expected)`, `write_parts_if(name, expected, fill)` | row file rename                                                    |
| write batch | `write_batch(&[(name, bytes)]) -> Vec<Value>`                                                   | row file rename per file, one group commit                         |
| rename      | `rename(from, to)`                                                                              | row or directory rename                                            |
| delete      | `delete(name)`, `delete_if(name, expected)`                                                     | row unlink or directory detach rename                              |
| import      | `import(source, name, skip, remove) -> Value`                                                   | row rename per file, one group commit per batch of up to 128 files |
| export      | `export(name, destination) -> Value`                                                            | host file rename                                                   |
| collect     | `collect() -> Value`                                                                            | unlink per object                                                  |
| flush       | `flush()`                                                                                       | stats file rename                                                  |

- List entries are `{name, directory, file, symlink}` in byte order; metadata is
  `{name, algorithm, object, size, created, modified}`, and `stat` answers the
  same row as `Stat {object, size, created, modified}` with zero JSON work.
- `columns` reads the last `min(size, 65536)` bytes of the object behind a
  stored Parquet file and finds each leaf column in place
  (`parquet::extents`): `ColumnExtent {name, physical, scale, rows, offset,
  length}`, where `offset..offset + length` is the column chunk (footer
  fields 9 and 7) and `scale` comes from schema field 7, or from the decimal
  logical type. A larger footer takes one more read. It serves one row group,
  required flat columns, the UNCOMPRESSED codec and zero dictionary pages;
  other layouts answer `Unsupported`.
- `read_column` reads one column chunk with one `pread` into the caller's
  buffer and answers the range that holds its PLAIN values back to back
  (`parquet::values`): little-endian numbers of `Physical::width` bytes, or
  length-prefixed byte arrays. It walks the v1 and v2 data page headers
  inside the chunk; with several pages, each later page's values move up
  behind the earlier ones (`copy_within`).
- `read_object_into` appends a byte range of a stored object to the caller's
  buffer and answers how many bytes it appended. It and `read_object_parts`
  read objects under `objects/`, the contents above `INLINE` bytes; a read
  by name serves carried contents.
- `columns` of a carried Parquet file finds the extents in the row's
  contents, and `Columns::contents` hands them to `read_column`.
- `write_if` and `delete_if` run while the row names the `expected` object key;
  `write_if` with `None` requires an absent name. A mismatch answers
  `ResourceBusy`.
- `write_batch` answers the rows in order and names each file once; it
  writes the files as one group commit (see Atomicity).
- `import` copies a host file or tree; a file whose size and modification time
  equal its row stays as it is. The files of one host directory go in batches
  of up to 128: 16 host files stream side by side, part by part, into staged
  objects whose keys run alongside (a file up to `INLINE` bytes goes into
  its row with one read), and each batch is one group commit.
  `skip` takes `name`, `*suffix` and `prefix*` patterns. `export` copies a
  file or directory to a host path.
- Every host read moves at most 1 MiB at a time.
- `read_host(path, limit)` and `write_host(path, bytes)` reach one host file
  in place, outside the table: a kernel or device attribute such as
  `/proc/meminfo` or an LED trigger. `read_host` reads the file to its end
  and answers `FileTooLarge` past `limit` bytes; `write_host` writes the
  bytes with one write.
- `Filesystem::side_by_side(futures, width)` awaits futures in order with at
  most `width` in flight, all under the awaiting task's own waker.
- `publish_rows(area, columns)` writes one Parquet row file
  `<area>/date=YYYY-MM-DD/<HHMMSS>-<micros>-<token>.parquet` from
  `Values` columns (texts, integers, microsecond instants, `DATE` days,
  `DECIMAL` numbers): the `telemetry/` and `usage/` rows a runtime records
  beside `stats/`. A row file is an ordinary file, so `list`, `columns` and
  `read_column` serve it. `encode_rows(columns)` answers the same Parquet
  bytes for a caller that writes them under its own name.

## Host processes

The `store` feature serves host code that calls the filesystem from plain
functions (the gateway, the compiler, the AOT lane, the offload runtime):

- `store::attach(root)` names the root of the process (the gateway attaches
  its `--fs-root`; the first root stays), `store::attached()` answers it, and
  `store::attached_or_default()` attaches the default root for a process that
  names zero roots. `store::StoreBuilder::build` names that default:
  `<--fs-cache-home>/wasm-direct-fs` (else `<--fs-home>/.cache/wasm-direct-fs`);
  the `clap` feature fills both options from `XDG_CACHE_HOME` and `HOME`, and
  the `wasm-direct` command line flattens them.
- `Store` runs each command on a thread of its own, which drives it on a
  wasm-direct runtime of its own, so callers inside a runtime and outside one
  wait the same way and callers on several threads run side by side:
  `read`, `read_range`, `read_object`, `stat`, `names`, `entries`, `write`,
  `write_if`, `delete`, `publish_rows`, `object_path`, `file_path`.
- `Store::writer(name)` answers a `std::io::Write` whose bytes stream to the
  object as they arrive, 1 MiB per part; `Writer::finish` publishes the file
  and answers its key.

## Atomicity

- Every write is a group commit (`group.rs`, `object::commit`): its objects
  and rows go to `.tmp` files first; one barrier makes all of them durable,
  their fsyncs submitted side by side (at most 64 in flight) so the journal
  folds them into shared commits; then each object becomes visible with one
  rename, and each row after the objects with one rename. A single write is
  a batch of one file; a write of up to `INLINE` bytes stages its row alone
  and spends one fsync.
- One batch draws one random token; its staged files take the names
  `.<token>o<index>.tmp` (objects) and `.<token>r<index>.tmp` (rows).
- The objects and the rows of the first 256 files get staged while the
  batch takes its locks and reads the standing rows. A staged row assumes
  a new name; a standing row rewrites it in place with its `created`, a
  value of fixed width, so the rewrite keeps the file's length.
- A publish closes the staged descriptor beside its rename, and a lock
  releases with the close of its descriptor.
- Contents reach the disk before their name: a published object or row holds
  its whole bytes after a crash. A published name reaches the disk with the
  journal commit that carries its rename, and the journal commits renames in
  order, so a row names a stored object after a crash as well.
- A batch locks every table directory its rows land in, in path order, and
  holds the locks from the reads of the standing rows to the last row rename;
  `write_if` and `write_parts_if` compare `expected` under that lock.
- A batch keeps up to 256 staged objects and 256 staged rows open up to its
  barrier; the others take their fsync right after their write and close.
- A directory comes into being when an open or rename inside it answers
  `NotFound`, so a write into standing directories spends zero `mkdir`
  calls.
- A read opens one row for the object key; objects stay immutable, so a read
  sees one moment of the file.
- Mutating commands hold an `flock` on the parent table directory; a rename
  across two directories locks them in path order.
- A directory delete first detaches the directory from the namespace with a
  rename, then removes its rows.

## Works

The `works` feature adds the works of namespace `wasm-direct-fs`. Each reads
one JSON request from standard input (a pipe), runs one command on the
Filesystem at `root`, publishes the stats rows and prints `{"ok": …}` or
`{"error": {"kind": …}}`.

| Work         | Request                                                               | Answer                                                                         |
| ------------ | --------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `put`        | `root`, `name`, `text` or `base64`, `expected` (object key or `null`) | the row                                                                        |
| `read`       | `root`, `name`                                                        | `object`, `size`, `text` or `base64`                                           |
| `read-range` | `root`, `name`, `offset`, `length`                                    | `size`, `text` or `base64`                                                     |
| `list`       | `root`, `directory`                                                   | the entries                                                                    |
| `metadata`   | `root`, `name`                                                        | the row                                                                        |
| `columns`    | `root`, `name`                                                        | `object`, `size`, `columns`: `[{name, physical, scale, rows, offset, length}]` |
| `rename`     | `root`, `from`, `to`                                                  | `null`                                                                         |
| `remove`     | `root`, `name`, `expected` (object key)                               | `null`                                                                         |
| `import`     | `root`, `source`, `name`, `skip` (patterns), `remove`                 | `files`, `bytes`, `skipped`                                                    |
| `collect`    | `root`                                                                | `objects`, `bytes`, `referenced`                                               |

## Build and run

```sh
# host check
cargo check -p wasm-direct-fs --features std,works

# PolyASM guest on the LLVM lane: rustc's LLVM backend lowers the crate in
# process and writes the .poly
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
cargo +polyasm-stage1-llvm rustc --release --lib -p wasm-direct-fs \
    --features works --target polyasm32-unknown-unknown \
    -Zbuild-std=core,alloc --crate-type cdylib
echo '{"root":"/mnt/build/fs","name":"a/b.json","text":"{}"}' |
    wasm-direct run --edma-kind io-uring --namespace wasm-direct-fs \
    --name put wasm_direct_fs.poly | cat
```

The works build on the LLVM lane. Inside one resident guest on the io-uring
eDMA (1024 files of one directory, 596-byte rows), the medians per command
are:

| Command                            | LLVM lane    | Cranelift lane (`-Zcodegen-backend=cranelift`) |
| ---------------------------------- | ------------ | ---------------------------------------------- |
| metadata                           | 19.6 µs      | 32.1 µs                                        |
| stat                               | 16.2 µs      | 25.9 µs                                        |
| read (row-sized file)              | 24.6–24.9 µs | 38.9–39.2 µs                                   |
| metadata of an absent name         | 16.0 µs      | 20.0 µs                                        |
| names (1024 files)                 | 1.67–1.68 ms | 2.67–2.68 ms                                   |
| fixed row read (guest CPU)         | 2.8 µs       | 4.9 µs                                         |
| full row decode (guest CPU)        | 34.5 µs      | 41.7–41.9 µs                                   |
| row load: open, one `pread`, close | 7.3–7.4 µs   | 8.8–8.9 µs                                     |

Writes, reads and the import on the LLVM lane, the machine-host AOT emitter
and the io-uring eDMA, the SHA-256 rounds on the native kernel, one fresh
`wasm-direct run` per work, medians of ten repetitions with their 95%
intervals, and the paired ratio against the build that stores every
content under `objects/` (`benchmarks/fs-inline-*`):

| Work                                           | Median  | 95% interval | Ratio                |
| ---------------------------------------------- | ------- | ------------ | -------------------- |
| put 1 KiB (carried)                            | 200 µs  | 196–216 µs   | 0.570 [0.536, 0.606] |
| put 4 KiB (carried)                            | 206 µs  | 199–219 µs   | 0.624 [0.582, 0.668] |
| put 64 KiB                                     | 396 µs  | 371–420 µs   | 0.962 [0.914, 1.012] |
| put 1 MiB                                      | 1.88 ms | 1.83–1.92 ms | 0.984 [0.951, 1.019] |
| `write_batch` of 1000 files of 1 KiB, per file | 113 µs  | 97–118 µs    | 0.685 [0.642, 0.731] |
| import of the Q6 inputs (50 files, 168 MB)     | 270 ms  | 262–289 ms   | 1.026 [0.969, 1.086] |
| `lakehouse/q6-fs` over the imported table      | 81.6 ms | 80.2–83.6 ms | 0.986 [0.965, 1.007] |
| metadata of a carried name                     | 17.7 µs | 17.4–18.0 µs | 1.030 [1.006, 1.054] |
| metadata of an object-backed name              | 15.8 µs | 15.6–15.9 µs | 0.990 [0.975, 1.005] |
| read 1 KiB (carried)                           | 13.9 µs | 13.6–14.0 µs | 0.673 [0.661, 0.684] |
| read 4 KiB (carried)                           | 14.4 µs | 14.1–14.7 µs | 0.691 [0.677, 0.705] |
| read 64 KiB                                    | 26.6 µs | 25.5–28.6 µs | 0.956 [0.911, 1.003] |
| read 1 MiB                                     | 113 µs  | 110–128 µs   | 0.804 [0.766, 0.844] |

A carried put spends one create of the staged row, one `pwrite`, one fsync
and one rename on its path, and the lookup of the standing row and the
directory lock run beside the create. Inside the guest on the io-uring
eDMA these cost 187 µs (create), 12 µs (`pwrite` of 1 KiB), 72 µs (fsync
of a new file alone, 18 µs each with 64 side by side), 18 µs (rename),
11.6 µs (open of an absent row) and 2.5 µs (directory open and `flock`);
on the blocking eDMA the create costs 11 µs.

The SHA-256 rounds on the guest body add 2.8 ms to a 64 KiB put and 44 ms to
a 1 MiB put (`benchmarks/fs-content-key-*`).
