//! Every constant this crate defines.

/// The Cargo program every build runs by default.
pub const DEFAULT_CARGO: &str = "cargo";
/// The elements of each input tensor by default.
pub const DEFAULT_ELEMENTS: usize = 65_536;
/// The Cargo target directory of the guest build.
pub const DEFAULT_GUEST_BUILD: &str = "target/operators-guest/build";
/// The directory receiving the guest image.
pub const DEFAULT_GUEST_DIRECTORY: &str = "target/operators-guest";
/// The operator row a run applies by default.
pub const DEFAULT_OPERATION: u64 = 1;
/// The file receiving the result row by default.
pub const DEFAULT_OUTPUT: &str = "/dev/stdout";
/// The measured repetitions of the row by default.
pub const DEFAULT_REPEATS: u64 = 100;
/// The scale operand of the row by default.
pub const DEFAULT_SCALE: f64 = 1.0;
/// The wasm-direct-fs store root by default.
pub const DEFAULT_STORE: &str = "target/operators-store";
/// The toolchain providing the PolyASM targets.
pub const DEFAULT_TOOLCHAIN: &str = "polyasm-stage1-llvm";
/// The rustc flag selecting the LLVM code generator of the guest build.
pub const GUEST_CODEGEN: &str = "-Zcodegen-backend=llvm";
/// The file name of the guest image.
pub const GUEST_IMAGE: &str = "wasm_direct_example_operators_guest.poly";
/// The Cargo package of the guest library.
pub const GUEST_PACKAGE: &str = "wasm-direct-example-operators-guest";
/// The PolyASM target the guest image is built for.
pub const GUEST_TARGET: &str = "polyasm32-unknown-unknown";
/// The log message that counts the device calls of one served work.
pub const SERVED_WORK: &str = "Polytime served work ";
/// The store entry of the input frame.
pub const STORE_INPUT: &str = "operators/input";
/// The store entry of the guest output.
pub const STORE_POLYASM: &str = "operators/polyasm";
/// The store entry of the result row.
pub const STORE_RESULT: &str = "operators/result";
/// The store entry of the worker's log.
pub const STORE_RUNTIME_LOG: &str = "operators/runtime-log";
/// The arguments the parent hands the worker itself.
pub const WORKER_OWN: [&str; 3] = ["worker", "guest", "store"];
