//! Every constant this crate defines.

use std::time::Duration;

/// Crates the interpreter image builds from source for its target.
pub const BUILD_STD: &str = "-Zbuild-std=core,alloc";

/// Entry names an import of SDK packages and programs leaves behind.
pub const CACHE_SKIP: &[&str] = &["__pycache__"];

/// Working directory of the program, as a Python path.
pub const CWD: &str = "/";

/// Address the gateway listens on.
pub const GATEWAY_ADDR: &str = "127.0.0.1:8000";

/// Grace a gateway takes to leave after `SIGINT`.
pub const GATEWAY_GRACE: Duration = Duration::from_secs(60);

/// Bytes one read of a probe answer takes.
pub const GATEWAY_HEAD: usize = 4096;

/// Gateway output, under the target directory.
pub const GATEWAY_LOG: &str = "examples/python-gateway.log";

/// Pause between two readiness probes of the gateway.
pub const GATEWAY_POLL: Duration = Duration::from_millis(500);

/// Longest wait for the answer to one readiness probe.
pub const GATEWAY_PROBE: Duration = Duration::from_secs(10);

/// Route a gateway answers once its deployments serve.
pub const GATEWAY_READY: &str = "/v1/completions";

/// Longest wait for the gateway to serve the readiness route.
pub const GATEWAY_START: Duration = Duration::from_secs(1800);

/// Module directory a gateway watches by default, an empty one, under the
/// target directory.
pub const GATEWAY_WATCH: &str = "examples/python-watch";

/// End of an HTTP answer head.
pub const HEAD_END: &[u8] = b"\r\n\r\n";

/// wasm-direct binary of the host build, under the target directory.
pub const HOST_BINARY: &str = "release/wasm-direct";

/// Features of the wasm-direct build that runs the interpreter.
pub const HOST_FEATURES: &str =
    "dylib-polytime,runtime-interpreter,runtime-jit";

/// Manifest of the wasm-direct build.
pub const HOST_MANIFEST: &str = "crates/wasm-direct/Cargo.toml";

/// Artifact directory of the interpreter image, under the target directory.
pub const IMAGE_DIR: &str = "examples/python-image";

/// File name of the interpreter image.
pub const IMAGE_FILE: &str = "wasm_direct_python.poly";

/// Store directory of the SDK packages.
pub const LIB_SITE: &str = "lib/site";

/// Store directory of the Python standard library.
pub const LIB_STDLIB: &str = "lib/python";

/// Bytes of one MiB.
pub const MIB: u64 = 1 << 20;

/// Exported work of the interpreter: namespace.
pub const NAMESPACE: &str = "python";

/// Package of the interpreter guest.
pub const PACKAGE: &str = "wasm-direct-python";

/// Target the interpreter image is built for.
pub const POLYASM_TARGET: &str = "polyasm32-unknown-unknown";

/// Cargo profile of the interpreter image.
pub const PROFILE: &str = "release";

/// Store directory the script's directory lands in.
pub const PROGRAMS: &str = "programs";

/// Default store, under the target directory.
pub const ROOT: &str = "examples/python-root";

/// Default program.
pub const SCRIPT: &str = "examples/python-hello/guest/main.py";

/// SDK packages, under the repository.
pub const SITE_SOURCE: &str = "contrib/wasm-direct-python/lib";

/// `RLIMIT_STACK` soft limit of the wasm-direct child, in MiB.
pub const STACK_MIB: u64 = 256;

/// Entry names the standard library import leaves behind.
pub const STDLIB_SKIP: &[&str] = &[
    "__pycache__",
    "idlelib",
    "test",
    "tests",
    "tkinter",
    "turtledemo",
];

/// Python standard library, under the repository.
pub const STDLIB_SOURCE: &str = "3rd/RustPython/Lib";

/// Cargo target directory of the runner's builds, under the repository.
pub const TARGET: &str = "target";

/// Cargo target directory of the interpreter image build, under the target
/// directory: its toolchain differs from the host build's.
pub const TARGET_DIR: &str = "python-guest";

/// Toolchain the interpreter image is built with: the LLVM lane.
pub const TOOLCHAIN: &str = "polyasm-stage1-llvm";

/// Exported work of the interpreter: name.
pub const WORK: &str = "run";
