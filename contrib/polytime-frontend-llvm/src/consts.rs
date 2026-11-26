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
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const ATTRIBUTES: &str = "attributes #0 = { noinline \
    noimplicitfloat \"no-builtin-strlen\" \"no-builtin-wcslen\" \
    \"no-jump-tables\"=\"true\" }\n";

/// The address of the first datum, which keeps the low addresses, the null
/// pointer among them, free of data.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const BASE: u64 = 1024;

/// The bytes of one vector of the lane functions of the vector set.
pub(crate) const V128: u64 = 16;

/// The bytes one vector of the native spelling of the memory set holds, and
/// one run of the pairs past the last run of `BLOCK` bytes of a dot product
/// of the matrix set.
pub(crate) const LANES: u32 = 32;

/// The bytes below which the native spelling moves a copy or a fill of twice
/// `LANES` bytes or more, apart from its source, in vectors of its own, and
/// from which on through the intrinsic of LLVM.
pub(crate) const BULK: u64 = 2048;

/// The bytes from which on and below which the native spelling moves a copy
/// apart from its source in vectors of its own past `BULK` bytes as well:
/// past the first level of cache, where the copy of the C library runs from
/// the end over two regions at one offset into their pages, and below the
/// second.
pub(crate) const HELD: [u64; 2] = [32_768, 1_048_576];

/// The BFloat16 elements of a step of 64 lanes of the native spelling, as
/// the element of LLVM and the suffix of its masked loads and stores.
pub(crate) const HALVES: (&str, &str) = ("i16", "v64i16");

/// The binary32 elements of a step of 64 lanes of the native spelling, as
/// the element of LLVM and the suffix of its masked loads and stores.
pub(crate) const SINGLES: (&str, &str) = ("float", "v64f32");

/// The name of the function a run enters.
pub(crate) const ENTRY: &str = "main";

/// The address space whose globals stand for the globals of PolyASM IR.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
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

/// The metadata of the native spelling: the empty node of the invariant
/// loads, then the access tags of the [`Native`] words and the globals, `!3`,
/// and of linear memory, `!5`, which name two types apart, and the loops of
/// the depth of a product of the matrix set and of the `reduce_f64` over the
/// `zip_f64` of the vector set, `!8`, four steps at once, and of
/// the runs, last runs and pairs of
/// a dot product or a sum of the matrix set, `!10`, which stay scalar and
/// one step at a
/// time, and of each loop of a record, `!12`, whose scalar loop behind the
/// vector loop the vectorizer of LLVM writes stays one step at a time.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
///
/// [`Native`]: ::polytime_core::machine::Native
pub(crate) const METADATA: &str = "!0 = !{}\n!1 = !{!\"polyasm\"}\n\
    !2 = !{!\"state\", !1, i64 0}\n!3 = !{!2, !2, i64 0}\n\
    !4 = !{!\"memory\", !1, i64 0}\n!5 = !{!4, !4, i64 0}\n\
    !7 = !{!\"llvm.loop.vectorize.enable\", i1 false}\n\
    !8 = distinct !{!8, !9}\n!9 = !{!\"llvm.loop.unroll.count\", i32 4}\n\
    !10 = distinct !{!10, !7, !11}\n!11 = !{!\"llvm.loop.unroll.disable\"}\n\
    !12 = distinct !{!12, !13}\n\
    !13 = !{!\"llvm.loop.vectorize.followup_epilogue\", !14, !15}\n\
    !14 = !{!\"llvm.loop.isvectorized\", i32 1}\n\
    !15 = !{!\"llvm.loop.unroll.runtime.disable\"}\n";

/// The attribute that holds the name of an extension function.
pub(crate) const NAME: &str = "polyasm-name";

/// The attribute that holds the namespace of an extension function.
pub(crate) const NAMESPACE: &str = "polyasm-namespace";

/// The attributes of every function of the native spelling: each record
/// stays one function, and the pipeline forms zero calls of the C library
/// from its loops, and each record of the memory set the native spelling
/// writes as vector code, of the math set and of every set the machine leaves
/// to the fallback joins every caller; each frame touches its pages in order,
/// so a frame past the stack of the run reaches the guard pages of the
/// machine first; the unwind table of each function carries a trap of the run
/// out to its entry.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const NATIVE: &str = "attributes #0 = { noinline nounwind uwtable \
    \"no-builtins\" \"probe-stack\"=\"inline-asm\" }\nattributes #1 = { \
    alwaysinline nounwind uwtable \"probe-stack\"=\"inline-asm\" }\n";

/// The options LLVM reads once before its first native spelling: the
/// instructions the analysis of memory dependences scans back in one block,
/// so a load of the frame a record filled further back reads the value of its
/// store, and the unswitching of each loop over every condition that holds
/// through it whose copies of the loop cost five at most, so the passes of a
/// loop that do nothing under one value of the condition leave the code under
/// that value and every larger loop stays one loop, each branch, fused or
/// alone, inside one block of 32 bytes, so the branches of a short loop end
/// in the blocks of 32 bytes the predictor of branches reads apart, and a
/// vector epilogue for each vectorized loop of 8 elements a step or more, so
/// counts below the minimum count of its main loop run in vectors too.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const NATIVE_OPTIONS: [&CStr; 7] = [
    c"polytime",
    c"-memdep-block-scan-limit=500",
    c"-enable-nontrivial-unswitch",
    c"-unswitch-threshold=5",
    c"-x86-align-branch-boundary=32",
    c"-x86-align-branch=fused+jcc+jmp",
    c"-epilogue-vectorization-minimum-VF=8",
];

/// The pipeline LLVM runs over the native spelling: the machine-neutral
/// pipeline, then the inlining of each function that always joins its
/// callers, which joins each variant the vectorizer of loops calls to its
/// loop, then the vectorizer of straight-line code over the bodies its loops
/// unroll into, which writes the products of a sum of floats as vectors and
/// keeps the sums in their order.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const NATIVE_PIPELINE: &str =
    "default<O2>,always-inline,function(slp-vectorizer)";

/// The register of an instruction that answers zero values.
pub(crate) const NOWHERE: Register = Register {
    index: u32::MAX,
    ty: Type::I32,
};

/// The machine-neutral pipeline LLVM runs over PolyASM IR on its way to the
/// target.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const PIPELINE: &CStr = c"default<O2>";

/// The pipeline LLVM runs over a source before its reading: the scalar
/// replacement of aggregates, which holds in registers each part of a frame
/// that loads and stores alone reach.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const PROMOTE: &CStr = c"function(sroa)";

/// The bytes the 32-bit address and the 32-bit offset of one access reach
/// together.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const REACH: u64 = 1 << 33;

/// The first parameter of each function of the native spelling: linear
/// memory as the self parameter of the Swift calling convention, which holds
/// it in one register every call keeps.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const SELF: &str = "ptr swiftself %m";

/// The bytes the stack spans, above the data.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const STACK: u64 = 1 << 20;
