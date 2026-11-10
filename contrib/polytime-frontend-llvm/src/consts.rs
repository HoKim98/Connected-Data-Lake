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

/// The bytes one vector of the native spelling of the memory set holds.
pub(crate) const LANES: u32 = 32;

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

/// The bounds of the argument of the binary32 exponential of the math set,
/// below which it answers zero and above which infinity.
pub(crate) const EXP_BOUNDS: [f32; 2] = [-104.0, 89.0];

/// The bits of the binary64 values the native spelling of the binary32
/// exponential scales and rounds with: `log2(e)`, and `1.5 · 2^52`, whose sum
/// with a value below `2^51` rounds that value to its nearest whole number
/// in the low bits of the sum.
pub(crate) const EXPONENTIAL: [u64; 2] =
    [0x3FF7_1547_652B_82FE, 0x4338_0000_0000_0000];

/// The function of the C library WebAssembly calls for the exponential of a
/// 32-bit and of a 64-bit float.
pub(crate) const EXP: [&CStr; 2] = [c"expf", c"exp"];

/// The metadata of the native spelling: the empty node of the invariant
/// loads, then the access tags of the [`Native`] words and the globals, `!3`,
/// and of linear memory, `!5`, which name two types apart, and the loop of
/// the short haystacks of `find_substring`, `!6`, which stays scalar.
///
/// [`Native`]: ::polytime_core::machine::Native
pub(crate) const METADATA: &str = "!0 = !{}\n!1 = !{!\"polyasm\"}\n\
    !2 = !{!\"state\", !1, i64 0}\n!3 = !{!2, !2, i64 0}\n\
    !4 = !{!\"memory\", !1, i64 0}\n!5 = !{!4, !4, i64 0}\n\
    !6 = distinct !{!6, !7}\n\
    !7 = !{!\"llvm.loop.vectorize.enable\", i1 false}\n";

/// The attribute that holds the name of an extension function.
pub(crate) const NAME: &str = "polyasm-name";

/// The attribute that holds the namespace of an extension function.
pub(crate) const NAMESPACE: &str = "polyasm-namespace";

/// The attributes of every function of the native spelling: each record
/// stays one function, and the pipeline forms zero calls of the C library
/// from its loops, and each record of the memory set the native spelling
/// writes as vector code and of the math set joins every caller; each frame
/// touches its pages in order, so a frame past the stack of the run reaches
/// the guard pages of the machine first; the unwind table of each function
/// carries a trap of the run out to its entry.
pub(crate) const NATIVE: &str = "attributes #0 = { noinline nounwind uwtable \
    \"no-builtins\" \"probe-stack\"=\"inline-asm\" }\nattributes #1 = { \
    alwaysinline nounwind uwtable \"probe-stack\"=\"inline-asm\" }\n";

/// The register of an instruction that answers zero values.
pub(crate) const NOWHERE: Register = Register {
    index: u32::MAX,
    ty: Type::I32,
};

/// The machine-neutral pipeline LLVM runs over PolyASM IR on its way to the
/// target.
pub(crate) const PIPELINE: &CStr = c"default<O2>";

/// The bytes the 32-bit address and the 32-bit offset of one access reach
/// together.
pub(crate) const REACH: u64 = 1 << 33;

/// The first parameter of each function of the native spelling: linear
/// memory as the self parameter of the Swift calling convention, which holds
/// it in one register every call keeps.
pub(crate) const SELF: &str = "ptr swiftself %m";

/// The bits of the series `ln(2)^k / k!` from `k = 0` the native spelling of
/// the binary32 exponential sums for `2^r`, `|r| <= 1/2`, in binary64.
pub(crate) const SERIES: [u64; 8] = [
    0x3FF0_0000_0000_0000,
    0x3FE6_2E42_FEFA_39EF,
    0x3FCE_BFBD_FF82_C58F,
    0x3FAC_6B08_D704_A0C0,
    0x3F83_B2AB_6FBA_4E77,
    0x3F55_D87F_E78A_6731,
    0x3F24_3091_2F86_C787,
    0x3EEF_FCBF_C588_B0C7,
];

/// The bytes the stack spans, above the data.
pub(crate) const STACK: u64 = 1 << 20;
