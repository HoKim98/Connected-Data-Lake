//! Every constant of this crate.

use ::core::{f32::consts::LOG2_E, ffi::CStr};

use ::polyasm_plugin_vector::Name::{
    self as Lane, F32x4Abs, F32x4Ceil, F32x4Floor, F32x4Nearest, F32x4Neg,
    F32x4Sqrt, F32x4Trunc,
};
use ::polytime_core::ir::{Architecture, Register, Type};

/// The rows of `b` ahead of its loads whose lines each far tile of the tiled
/// path of a product of floats of the matrix set fetches.
pub(crate) const AHEAD: u64 = 8;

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

/// The rows of `a` one band of the native spelling of a product of the
/// matrix set spans, whose rows of a panel of `a` stay in the second level of
/// the cache while the band walks the columns of `b`.
pub(crate) const BAND: u64 = 256;

/// The bytes of one row of the product of the matrix set the native spelling
/// sums at once: four vectors of 32 bytes, which keep four chains of sums
/// apart.
pub(crate) const BLOCK: u64 = 128;

/// The chains of sums of runs of `BLOCK` bytes the native spelling of a dot
/// product of the matrix set keeps apart, each over every other run.
pub(crate) const CHAINS: u64 = 2;

/// The bytes of the shorter slice of a dot product or a sum of the matrix set
/// from which on the native spelling sums a first slice off a line of the
/// cache in a function of its own, which reads every run from whole lines.
pub(crate) const FAR: u64 = 4096;

/// The bytes of the slices of a dot product or a sum of the matrix set
/// together past which, and of its shorter slice below which, a first slice
/// off a line of the cache keeps its offset into the lines: past the first
/// level of the cache and below the half of the second, where runs across
/// two lines read the second level faster than runs of whole lines.
pub(crate) const SPLIT: [u64; 2] = [49_152, 524_288];

/// The bytes of the two slices of a dot product of floats of the matrix set
/// together from which on a first slice off a line of the cache, inside the
/// bounds of `SPLIT`, sums from the next bound of a line in vectors of half a
/// line, which read whole lines of the second level faster than runs across
/// two lines.
pub(crate) const HALVED: u64 = 524_288;

/// The bytes of the shorter slice of a dot product of floats of the matrix
/// set from which on a first slice off a line of the cache that keeps its
/// offset inside the bounds of `SPLIT` sums in a twin of chains of one vector
/// of a line each, every load of the first slice right beside the load of
/// the second one step of the chains ahead, which reads the runs across two
/// lines of the second level of the cache faster.
pub(crate) const PACED: u64 = 32_768;

/// The bytes ahead of its loads at which a dot product of floats of the
/// matrix set whose shorter slice holds `SPLIT[1]` bytes or more and fewer
/// than the second bytes, which the third level of the cache holds, fetches
/// each line of both slices.
pub(crate) const LEAD: [u64; 2] = [1024, 8 << 20];

/// The bytes ahead of its loads at which a sum of floats of the matrix set
/// whose slice holds the second bytes or more and fewer than the third, past
/// the second level of the cache and inside the share of the third level one
/// core reads, fetches each line of the slice.
pub(crate) const SUMMED: [u64; 3] = [4096, 2 << 20, 16 << 20];

/// The bytes of `b` from which on the tiled path of a product of floats of
/// the matrix set runs its far tiles.
pub(crate) const FETCHED: u64 = 1 << 20;

/// The vectors of four or two rows of `c` each that the function of the last
/// columns of a product of floats of the matrix set sums at once, so the
/// chains of their sums overlap over the fused multiply-adds of the processor.
pub(crate) const GROUP: u64 = 8;

/// The columns of `c` below which the native spelling of a product of the
/// matrix set sums each cell alone rather than a run of `BLOCK` bytes.
pub(crate) const NARROW: u64 = 4;

/// The columns of `c` below which the second copy of the paths of a product
/// of the matrix set, over vectors of `LINE` bytes, sums each cell alone
/// rather than a run of its rows.
pub(crate) const NARROWEST: u64 = 2;

/// The rows of `c` from which on the native spelling of a product of the
/// matrix set copies each panel of `b` into the frame, where eight groups of
/// the most `ROWS` rows read it at least.
pub(crate) const PACKED: u64 = 64;

/// The rows of `c` the paths a binary32 product of the matrix set keeps
/// inline sum at once, each over the same loads of the panel, the most that
/// fit first: the counts of `ROWS` and two.
pub(crate) const PAIRED: [u64; 4] = [8, 4, 2, 1];

/// The rows of `b` one panel of the native spelling of a product of the
/// matrix set holds: the run of `BLOCK` bytes of each, copied in order into
/// the frame, where the rows of `a` read it from the first level of the cache.
pub(crate) const PANEL: u64 = 128;

/// The rows of `b` and the vectors of `LINE` bytes of a row of `c` each step
/// of a pass of the native spelling of a product of floats of the matrix set
/// of fewer than `SHORT` rows over `STREAMED` bytes of `b` or more sums at
/// once, the vectors held in registers over the rows, so the step reads each
/// row of `b` in order straight from memory.
pub(crate) const PASS: [u64; 2] = [8, 4];

/// The rows of `c` the native spelling of a product of the matrix set sums
/// at once, each over the same loads of the panel, the most that fit first.
pub(crate) const ROWS: [u64; 3] = [8, 4, 1];

/// The runs of `BLOCK` bytes of a row of `c` the native spelling of a product
/// of the matrix set of fewer than `SHORT` rows sums at once.
pub(crate) const RUNS: u64 = 4;

/// The bytes whose multiples part the rows of `b` of a product of the matrix
/// set onto two sets of the first-level cache at most, at which the native
/// spelling copies each panel of a `b` off the bounds of lines into the frame,
/// where the rows of `a` read it from whole lines in order.
pub(crate) const SETS: u64 = 2048;

/// The runs of a band of the native spelling of a product of the matrix set
/// of fewer than `PACKED` rows from which on its first run ends on the bound
/// of a line of `b`, so every later run reads whole lines.
pub(crate) const SHIFTED: u64 = 8;

/// The rows of `c` below which the native spelling of a product of the matrix
/// set over more than one run of `BLOCK` bytes sums each row straight over the
/// rows of `b`, `RUNS` runs at once.
pub(crate) const SHORT: u64 = 4;

/// The chains of sums each row of a product of the matrix set of at most
/// `ROWS[0]` rows within one vector of columns keeps apart over the rows of
/// `b`, so the fused steps of the chains overlap.
pub(crate) const STRANDS: u64 = 4;

/// The rows of `b` each pass of a product of integers of the matrix set of
/// fewer than `SHORT` rows over `STREAMED` bytes of `b` or more sums into the
/// runs of `c`, so the pass reads each of them in order and `c` stays in the
/// cache.
pub(crate) const STREAM: u64 = 16;

/// The bytes of `b` from which on a product of the matrix set of fewer than
/// `SHORT` rows sums `STREAM` rows of `b` a pass, or `PASS[0]` rows for
/// floats, past the second level of the cache.
pub(crate) const STREAMED: u64 = 1 << 21;

/// The rows of `c` and the vectors of `LINE` bytes of its columns one tile of
/// the tiled path of a product of floats of the matrix set sums at once, the
/// narrow tile, then the wide one, the rows past the last whole band in bands
/// of half as many rows down to one, the first of one row more than half a
/// band where one row would be left past them.
pub(crate) const TILE: [[u64; 2]; 2] = [[4, 4], [8, 3]];

/// The depth from which on a product of the matrix set over folded columns of
/// `ROWS[0]` rows or more turns `b` into the frame of the panels, where each
/// column stands as one run, and sums each cell as a dot product.
pub(crate) const TURNED: u64 = 128;

/// The vectors of the depth from which on a product of floats of the matrix
/// set hands its last columns past its whole vectors, half a vector at most,
/// to the path that turns them into the frame and sums each cell as a dot
/// product over the depth.
pub(crate) const TURN: u64 = 8;

/// The bytes of one vector of the lane functions of the vector set.
pub(crate) const V128: u64 = 16;

/// The bytes one vector of the native spelling of the memory set holds, and
/// one run of the pairs past the last run of `BLOCK` bytes of a dot product
/// of the matrix set.
pub(crate) const LANES: u32 = 32;

/// The bytes one run of the native comparison of the memory set reads
/// before it tests them: four vectors of `LINE` bytes.
pub(crate) const WIDE: u32 = 256;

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

/// The bytes of one line of the cache of the processor, from whose bounds
/// every run of the native comparison of the memory set but the first reads
/// its first region, of each vector of its runs of `WIDE` bytes, and of one
/// vector of the second copy of the paths of a product of the matrix set.
pub(crate) const LINE: u32 = 64;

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

/// The bound of the size of the argument of the binary32 exponential of the
/// math set, past which it answers zero for a negative argument and infinity
/// for a positive one.
pub(crate) const EXP_BOUND: f32 = 104.0;

/// The binary32 values the native spelling of the binary32 exponential
/// reduces its argument with: `log2(e)`; `1.5 · 2^23`, whose sum with a value
/// below `2^22` rounds that value to its nearest whole number `k` in the low
/// bits of the sum; and the high part of few bits of `-ln(2)` and the rest,
/// whose two fused steps take `k · ln(2)` from the argument.
pub(crate) const EXPONENTIAL: [f32; 4] =
    [LOG2_E, 12_582_912.0, -0.693_359_4, 0.000_212_194_44];

/// The binary32 values the native spelling of the binary32 sine and cosine
/// reduces its argument with: `1 / π`; `1.5 · 2^23`, whose sum with a value
/// below `2^22` rounds that value to its nearest whole number `n` in the low
/// bits of the sum; `π` in a high part and two rests, whose three fused steps
/// take `n · π` from the argument; `2^20`, from which on the function of the
/// large arguments answers; and `2^-12`, below which the sine answers its
/// argument and the cosine one.
pub(crate) const WAVE: [f32; 7] = [
    f32::from_bits(0x3ea2_f983),
    12_582_912.0,
    f32::from_bits(0x4049_0fdb),
    f32::from_bits(0xb3bb_bd2e),
    f32::from_bits(0xa777_2ced),
    1_048_576.0,
    f32::from_bits(0x3980_0000),
];

/// The series the native spelling of the binary32 sine and cosine sums for
/// `(sin(r) - r) / r^3`, `|r| <= π / 2`, from its lowest power on.
pub(crate) const SINE: [f32; 4] = [
    f32::from_bits(0xbe2a_aaa4),
    f32::from_bits(0x3c08_86fa),
    f32::from_bits(0xb94f_a175),
    f32::from_bits(0x362d_973b),
];

/// `2^256 / π` rounded down, in words of 64 bits from the high one on, of
/// whose bits the function of the large arguments of the binary32 sine and
/// cosine takes the 96 the exponent of each argument reaches.
pub(crate) const INVERSE_PI: [u64; 4] = [
    0x517c_c1b7_2722_0a94,
    0xfe13_abe8_fa9a_6ee0,
    0x6db1_4acc_9e21_c820,
    0xff28_b1d5_ef5d_e2b0,
];

/// The factors of the carry-less folding of CRC-32/ISO-HDLC, reflected, each
/// `x^k mod P` of the polynomial `P`: the factors that fold the low and the
/// high 64 bits of a run of 16 bytes onto the next run, the factor of the low
/// 64 bits that folds 128 bits into 96, the factor of the low 32 bits that
/// folds 96 bits into 64, and the quotient `x^64 / P` and the polynomial `P`
/// of the reduction of Barrett from 64 bits to the state.
pub(crate) const FOLDS: [u64; 5] = [
    0x1_7519_97d0,
    0xccaa_009e,
    0x1_63cd_6124,
    0x1_f701_1641,
    0x1_db71_0641,
];

/// The lanes of each vector of binary32 values over which the vectorizer of
/// LLVM calls the function of the large arguments of the binary32 sine and
/// cosine and of the special arguments of the binary32 power.
pub(crate) const WAVES: [u32; 3] = [4, 8, 16];

/// The series the native spelling of the binary32 power sums for
/// `log2(1 + t) / t`, `sqrt(1/2) - 1 <= t < sqrt(2) - 1`, from its lowest
/// power on.
pub(crate) const LOGARITHM: [f64; 11] = [
    f64::from_bits(0x3ff7_1547_656a_33d0),
    f64::from_bits(0xbfe7_1547_62ca_65d0),
    f64::from_bits(0x3fde_c707_f015_7edb),
    f64::from_bits(0xbfd7_1548_d347_c620),
    f64::from_bits(0x3fd2_7808_3daa_651e),
    f64::from_bits(0xbfce_c7b0_5481_54f6),
    f64::from_bits(0x3fca_3ee6_a346_ec11),
    f64::from_bits(0xbfc6_e5a2_e5f7_b6a3),
    f64::from_bits(0x3fc6_04f1_be21_48e1),
    f64::from_bits(0xbfc5_a7f5_19d9_7cd7),
    f64::from_bits(0x3fb8_e4c9_4e91_5665),
];

/// The lane function of the vector set whose operation the native spelling
/// of the `map_f32` of the vector set applies to each vector, for each
/// operation of the map in the order of the variants of its `Unary`, whose
/// place the map takes as the word of the operation.
pub(crate) const MAPPED: [Lane; 7] = [
    F32x4Abs,
    F32x4Neg,
    F32x4Sqrt,
    F32x4Ceil,
    F32x4Floor,
    F32x4Trunc,
    F32x4Nearest,
];

/// The series the native spelling of the binary32 power sums for
/// `(2^f - 1) / f`, `|f| <= 1/2`, from its lowest power on.
pub(crate) const POWER: [f64; 6] = [
    f64::from_bits(0x3fe6_2e43_02fc_cffa),
    f64::from_bits(0x3fce_bfbe_045f_98f9),
    f64::from_bits(0x3fac_6af6_cce0_b67b),
    f64::from_bits(0x3f83_b2a1_b6c9_562b),
    f64::from_bits(0x3f55_f089_6ef8_0855),
    f64::from_bits(0x3f24_4400_3945_e4b6),
];

/// The binary64 values the native spelling of the binary32 power takes the
/// exponent `E` of its answer apart with: `1.5 · 2^52`, whose sum with a
/// value below `2^51` rounds that value to its nearest whole number `k` in
/// the low bits of the sum; the bound of `|E|` below which the answer stays a
/// normal binary32 value, from which on the function of the special
/// arguments answers; and the bounds that function clamps `E` to, past which
/// the answer rounds to zero and to infinity.
pub(crate) const POWERS: [f64; 4] =
    [6_755_399_441_055_744.0, 126.0, -160.0, 130.0];

/// The function of the C library WebAssembly calls for the exponential of a
/// 32-bit and of a 64-bit float.
pub(crate) const EXP: [&CStr; 2] = [c"expf", c"exp"];

/// The metadata of the native spelling: the empty node of the invariant
/// loads, then the access tags of the [`Native`] words and the globals, `!3`,
/// and of linear memory, `!5`, which name two types apart, and the loops of
/// the depth of a product of the matrix set and of the `reduce_f64` over the
/// `zip_f64` of the vector set, `!8`, four steps at once, and of
/// the short haystacks of `find_substring`, the runs, last runs and pairs of
/// a dot product or a sum of the matrix set and the bytes of the CRC-32 of
/// the cipher set past its runs, `!10`, which stay scalar and one step at a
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
/// writes as vector code and of the math set joins every caller, and each
/// record that calls the binary32 exponential, sine, cosine or power and zero
/// products prefers vectors of 512 bits, and each function of the dot products
/// of floats over vectors of half a line holds vectors of 256 bits at most;
/// each function of the large arguments
/// of the binary32 sine and cosine and of the special arguments of the
/// binary32 power reads and writes zero memory; each frame
/// touches its pages in order, so a frame past the stack of the run reaches
/// the guard pages of the machine first; the unwind table of each function
/// carries a trap of the run out to its entry.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const NATIVE: &str = "attributes #0 = { noinline nounwind uwtable \
    \"no-builtins\" \"probe-stack\"=\"inline-asm\" }\nattributes #1 = { \
    alwaysinline nounwind uwtable \"probe-stack\"=\"inline-asm\" }\n\
    attributes #2 = { noinline nounwind uwtable \"no-builtins\" \
    \"probe-stack\"=\"inline-asm\" \"prefer-vector-width\"=\"512\" }\n\
    attributes #3 = { noinline nounwind willreturn memory(none) uwtable \
    \"probe-stack\"=\"inline-asm\" }\nattributes #4 = { noinline nounwind \
    uwtable \"no-builtins\" \"probe-stack\"=\"inline-asm\" \
    \"prefer-vector-width\"=\"256\" \"min-legal-vector-width\"=\"256\" }\n";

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

/// The series the native spelling of the binary32 exponential sums for
/// `(e^r - 1 - r) / r^2`, `|r| <= ln(2) / 2`, from its highest power on: the
/// series of degree 4 of least greatest relative error over that range.
pub(crate) const SERIES: [f32; 5] = [
    0.001_381_454,
    0.008_368_745,
    0.041_668_39,
    0.166_665_21,
    0.499_999_94,
];

/// The bytes the stack spans, above the data.
///
/// It stays as it stands: it reaches every record of every image at once, so a
/// change moves the rows of every work both ways; the speed of a work comes
/// from the native spelling of the extension-set names the work calls.
pub(crate) const STACK: u64 = 1 << 20;
