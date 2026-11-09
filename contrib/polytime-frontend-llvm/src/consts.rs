//! Every constant of this crate.

use ::core::ffi::CStr;
use ::polytime_core::ir::{Architecture, Register, Type};

/// The architectures a hint names, by ordinal.
pub(crate) const ARCHITECTURES: [Architecture; 9] = [
    Architecture::Current,
    Architecture::Polyasm,
    Architecture::Host,
    Architecture::Wasm,
    Architecture::Gpu,
    Architecture::Npu,
    Architecture::Dpu,
    Architecture::Fpga,
    Architecture::Ebpf,
];

/// The attributes of every function the target direction writes: each record
/// stays one function, and the pipeline adds zero vectors, zero tables of data
/// and zero calls of string functions.
pub(crate) const ATTRIBUTES: &str = "attributes #0 = { noinline \
    noimplicitfloat \"no-builtin-strlen\" \"no-builtin-wcslen\" \
    \"no-jump-tables\"=\"true\" }\n";

/// The address of the first datum, which keeps the low addresses, the null
/// pointer among them, free of data.
pub(crate) const BASE: u64 = 1024;

/// The name of the function a run enters.
pub(crate) const ENTRY: &str = "main";

/// The address space whose globals stand for the globals of PolyASM IR.
pub(crate) const GLOBALS: u32 = 1;

/// The declaration whose call spells the offload hint of the call that
/// follows it, over the bits of its attributes and the ordinal of its
/// architecture.
pub(crate) const HINT: &str = "polyasm.hint";

/// The attribute that holds the name a declaration imports under.
pub(crate) const IMPORT_NAME: &str = "wasm-import-name";

/// The function of the C library WebAssembly calls for the exponential of a
/// 32-bit and of a 64-bit float.
pub(crate) const EXP: [&CStr; 2] = [c"expf", c"exp"];

/// The attribute that holds the name of an extension function.
pub(crate) const NAME: &str = "polyasm-name";

/// The attribute that holds the namespace of an extension function.
pub(crate) const NAMESPACE: &str = "polyasm-namespace";

/// The register of an instruction that answers zero values.
pub(crate) const NOWHERE: Register = Register {
    index: u32::MAX,
    ty: Type::I32,
};

/// The machine-neutral pipeline LLVM runs over PolyASM IR on its way to the
/// target.
pub(crate) const PIPELINE: &CStr = c"default<O2>";

/// The bytes the stack spans, above the data.
pub(crate) const STACK: u64 = 1 << 20;
