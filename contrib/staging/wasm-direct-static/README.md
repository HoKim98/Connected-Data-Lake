# wasm-direct-static

The files of a static directory, such as an image volume, served over
wasm-direct-http on wasm-direct-core eDMA.

This crate is a pull request to the user and to the industries that
wasm-direct-core serves. It offers the one facility every web guest needs
beside its own routes: the page, its scripts, its style sheets, its images and
its fonts, answered from a directory that the deployment mounts, written in
the form and the style of wasm-direct-core, and it asks for review toward
wasm-direct-core on that ground.

## What it does

Each mod exposes one struct:

| Mod          | Struct      | Role                                                                                                  |
| ------------ | ----------- | ----------------------------------------------------------------------------------------------------- |
| `directory`  | `Directory` | The regular files under a root directory, each answered with `200`, its media type and its length     |
| `media_type` | `MediaType` | The media type (RFC 6838) of a file, named by the extension of its last path segment in any case      |

`Directory::new(root)` serves the files under `root`.
`send(handle, path).await` answers the HTTP request `handle` of
wasm-direct-http with the file at `path` under the root: the file opens
read-only with its metadata in one eDMA work, and the `content-type` header
and the length head the answer. A file of up to one answer buffer of
wasm-direct-http (64 KiB) reads in one eDMA work and leaves through the
buffered answer, its head and its bytes in one send, so a page, a script or
an icon below one TCP segment answers at once. `copy_from_file` of
wasm-direct-http splices the bytes of a larger file from the file into the
connection, so they go from the file to the socket inside the kernel. A
read fault answers its own status. A path holding a `.` or `..` segment
under either separator, or a NUL byte, names no file under the root and
answers `404`, as a directory and an absent name do. The caller names the
path, so one route serves the request path itself and another serves the
page of the site under its own name.

`MediaType::of(path)` answers the media type of the nine extensions a web page
loads (`css`, `html`, `ico`, `js`, `json`, `png`, `svg`, `txt`, `woff2`), the
text kinds under UTF-8, and `application/octet-stream` for every other file.
`Deref<Target = str>` reads the header value.

## Why it stands as a crate

wasm-direct-http answers a request with a file through `copy_from_file`, and
wasm-direct-core opens a file with its metadata in one eDMA work; neither
names the media type of a file or keeps a request path inside a root. Every
web guest served under the wasm-direct gateway needs both: the console guest
serves its page and its assets from an image volume, the release guest serves
its install script and its packages, and any guest of another industry
serves the static half of its site the same way. One crate gives all of them
one form, and keeps every file name out of their code: the deployment names
the root, and the image volume holds the files.

## The wasm-direct-core parts it carries out

| wasm-direct-core part                                                        | Where                                          |
| ---------------------------------------------------------------------------- | ---------------------------------------------- |
| `fs::File::open` with `FileOptions::read_only`, `open_file_with_statx`       | the file and its metadata in one eDMA work     |
| `fs::FileMetadata::is_file` and `size`                                       | the regular file and the length of the answer  |
| `fs::File::read`, through `body` of wasm-direct-http                         | a file of one buffer beside its head           |
| `fs::File::copy_to_pipe`, through `copy_from_file` of wasm-direct-http       | a larger file from the file into the socket    |
| `path::PathBuf::join`                                                        | the path under the root                        |
| `tracing::warn!`                                                             | the close of a file that failed                |
| `RuntimeBuilder::try_default()`, `build_local()`, `block_on`                 | the mod-local cases on the eDMA runtime        |

## Principles kept

- One struct per mod; every other item stays private to its mod.
- `#![no_std]` with `alloc` and `core` alone.
- The dependencies: wasm-direct-core with the features `alloc` and
  `builtins-fs`, and wasm-direct-http. Zero other crates.
- Zero Mutex, RwLock or spin: `cargo tree -p wasm-direct-static -e normal`
  lists zero spin on x86_64 Linux and on x86_64 Windows.
- The crate holds zero tasks, timers or loops: a request opens one file and
  reads or splices it, and a guest at rest spends zero CPU on it.
- Every literal in the `consts.rs` of its mod; a `교시` comment carries the
  order of each implementation; the style of wasm-direct-core in every line;
  rustfmt and clippy clean.
- Each mod stands frozen after its review: its files and its directory carry
  zero write bits.

## Case run

| Stage                                                                    | Answer        |
| ------------------------------------------------------------------------ | ------------- |
| rustfmt                                                                  | clean         |
| clippy `-D warnings`, x86_64-unknown-linux-gnu                           | clean         |
| clippy `-D warnings`, x86_64-pc-windows-msvc, `-Zbuild-std=core,alloc`   | clean         |
| mod-local cases, x86_64-unknown-linux-gnu, io_uring eDMA kind            | 2 passed      |
| the directory case, 13 answers on one connection, splice for every file  | 0.37 s        |
| the same case, one send up to 64 KiB and splice above it                 | 0.00 s        |
| spin in the normal dependency tree, x86_64 Linux and x86_64 Windows      | 0 and 0       |

## Review

- `media_type`: the extension comes from the last segment alone, so a dot in
  a directory name names no type; a last segment without a dot, a trailing
  dot and an empty path answer `application/octet-stream`; a leading dot
  names the extension after it; letter case stays outside the match. The
  type holds a `&'static str` of the table, so each answer costs zero
  allocations.
- `directory`: the case serves the directory of the crate itself through an
  `HttpServer` and an `HttpClient` of wasm-direct-http on loopback, one
  connection for thirteen requests. Two files answer `200` with their media
  type and their bytes equal to the bytes `fs::read` reads, a doubled
  leading separator and a query string included. Four files the case writes
  answer `200` with every byte: 400 bytes below one TCP segment, 4,096
  bytes, 65,536 bytes at the edge of the buffered answer, and 65,537 bytes
  through the splice. A file of one buffer read through its head and its
  bytes in one send leaves nothing held behind the delayed acknowledgement
  of the head (the splice of wasm-direct-core carries `SPLICE_F_MORE`), so
  the thirteen answers take 0.00 s against 0.37 s with every file spliced.
  A directory, the root, an absent
  name, a `..` segment, a `.` segment, `..` between backslashes and a `..`
  split by a NUL byte answer `404` with an empty body; the NUL case names a
  file that `PathBuf::join` would reach once it drops the NUL byte, so the
  answer shows the NUL rule itself. A failed open of any kind answers `404`;
  an answer that fails after the header returns its error to the server of
  wasm-direct-http, which owns the connection. Names stay as the request
  carries them, so a percent-encoded name reaches the file of that literal
  name.
