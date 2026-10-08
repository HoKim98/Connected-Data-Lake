# wasm-direct-python

The RustPython interpreter as a PolyASM guest of wasm-direct. The cdylib
`wasm_direct_python.poly` exports the work `python/run`, which runs one Python
file as `__main__`. Every operating-system service of the interpreter rides
the eDMA rings of `wasm-direct-core`, and every Python path names a file of one
`wasm-direct-fs` store.

RustPython comes from the `3rd/RustPython` fork (`feat/polyasm`). On PolyASM
its crates build on `core` and `alloc` with `rustpython-std` named `std`, and
`rustpython-std` calls the `rustpython_std::host::Host` this crate installs.
`sys.platform` is `polyasm`, `os.name` is `posix`, and the guest runs one
thread.

## Request

The first line of standard input is one JSON object. The bytes after it are
the program's standard input.

| Key    | Value                                               |
| ------ | --------------------------------------------------- |
| `root` | absolute host directory of the wasm-direct-fs store |
| `argv` | program arguments, the script's Python path first   |
| `path` | module search path (`sys.path`), Python paths       |
| `env`  | `os.environ`, an object of strings                  |
| `cwd`  | working directory, a Python path (`/` when absent)  |

The work completes when the program exits with status 0; any other status, and
any trap, ends `wasm-direct run` with status 101. Python errors print their
traceback on standard error first.

## Storage

Python path `/a/b` names store name `a/b`, and a relative path joins `cwd`
first. Before the interpreter starts, the work lists every directory of the
store once into a guest tree of file and directory names (`src/tree.rs`);
each listing awaits its eDMA directory stream in the work itself. The program
is the one writer of the store while it runs, so every write, unlink, rename,
`os.mkdir` and `os.rmdir` updates the tree, and every path call reads it.

A file is one stored object. Opening it reads the object into guest memory;
`os.fsync` and `close` write a changed buffer back with `Filesystem::write`,
and so does any path call on the same name, so `os.stat`, `os.listdir`,
`os.rename` and `os.remove` see the bytes written so far. `O_CREAT`, `O_EXCL`,
`O_TRUNC` and `O_APPEND` apply to the buffer.

## Host mapping

| Python                                                    | eDMA ring or path                                                      |
| --------------------------------------------------------- | ---------------------------------------------------------------------- |
| `open`, `os.stat`, `os.listdir`, `os.rename`, `os.remove` | `wasm-direct-fs` (`stat`, `read`, `write`, `list`, `rename`, `delete`) |
| `os.mkdir`, `os.rmdir`, `os.getcwd`, `os.chdir`           | the guest tree and `cwd`                                               |
| the import system                                         | `wasm-direct-fs`, over `sys.path`                                      |
| `sys.stdin`, `sys.stdout`, `sys.stderr`                   | pipe `read` and `write` on descriptors 0, 1 and 2                      |
| `_socket` (`connect`, `send`, `recv`, `bind`, `accept`)   | socket rings                                                           |
| `socket.socketpair`                                       | two guest buffers                                                      |
| `select.select`, socket timeouts                          | nonblocking reads into a peek buffer per descriptor                    |
| `time.time`                                               | clock `wall-clock-now`                                                 |
| `time.monotonic`, `time.perf_counter`                     | the wall clock, clamped so it only advances                            |
| `time.sleep`                                              | time `sleep`                                                           |
| `os.urandom`, the `PYTHONHASHSEED` secret, `random`       | clock `fill-random`                                                    |
| `sys.argv`, `os.environ`                                  | the request                                                            |

Every eDMA call of the interpreter completes inside
`wasm_direct_core::future::block_on`, under `wasm-direct --edma-kind blocking`.
A pipe read or write asks for the bytes one call moves (`nonblock = true`), so
the blocking eDMA kind finishes it in place: the kernel call waits on the
descriptor and answers the bytes it moved.

## Build and run

The image builds with the LLVM lane of the PolyASM toolchain, `core` and
`alloc` from source; `polyasm-stage1` with `-Zcodegen-backend=cranelift` is
the Cranelift lane.

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
cargo +polyasm-stage1-llvm build --release --lib -p wasm-direct-python \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
echo '{"root":"/mnt/build/python-root","argv":["/programs/guest/main.py"],"path":["/programs/guest","/lib/site","/lib/python"],"env":{},"cwd":"/"}' |
    wasm-direct --edma-kind blocking run --namespace python --name run \
    wasm_direct_python.poly
```

`examples/python/runner` does all of it: it builds the image and wasm-direct,
imports RustPython's `Lib` into `lib/python`, the SDK packages of `lib/` into
`lib/site` and the script's directory into `programs/<directory>`, raises
`RLIMIT_STACK` for the AOT lane, and writes the request line:

```sh
just example python-hello
just example python --script path/to/program.py arg1 arg2
```

## SDK packages

`lib/` holds pure-Python `furiosa_llm`, `openai` and `furiosa_smi_py` packages
with the signatures of the official SDKs. Their calls reach
`wasm-direct gateway` over HTTP (`/v1/completions`, `/v1/chat/completions`,
`/polylogy/v1/devices`), so NPU programs written for the SDK run unchanged.
