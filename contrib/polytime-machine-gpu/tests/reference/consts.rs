//! Every constant this crate defines.
//!
//! All of it is the shape of the PTX this machine writes: how a register is
//! named, how wide the file is, and the numbers a launch needs that PolyASM
//! never states. Nothing here restates a PolyASM number; every PolyASM
//! constant this machine reads comes from `polyasm-format`, which is where
//! the bytecode specification lives.

/// The address width this module forms in emitted PTX.
///
/// Four. A guest address is materialised into a register and added to the
/// memory base, and that arithmetic is written for a four-byte address, so an
/// eight-byte access is refused at [`super::emit::access`] rather than
/// emitted as arithmetic that would drop the upper half. It is named here so
/// the restriction reads as a decision about the emitter and not as a number
/// in a filter.
pub const ADDRESSED_BYTES: u8 = 4;

/// Whether a branch is written as if the lanes of a warp may disagree.
///
/// True, and it has to be: nothing in a PolyASM step says whether the lanes
/// agree, so the machine must assume the form that is correct either way. It
/// is the default of
/// [`super::options::GpuMachineOptions::divergent_branches`], which a caller
/// turns off only where it has proved uniformity itself.
pub const DIVERGENT_BRANCHES: bool = true;

/// How many bytes one thread's frame reserves.
///
/// Four kibibytes. A `.local` array is per-thread and is what a guest's own
/// locals land in, so this is multiplied by every resident thread and is the
/// one number here a caller most often has to lower.
pub const FRAME_BYTES: u32 = 4 << 10;

/// What every emitted function and the entry that reaches them begin with.
///
/// The project's own name, so that an image linked beside somebody else's PTX
/// does not collide with it.
pub const MODULE_PREFIX: &str = "polytime";

/// How many predicate registers one emitted body declares.
///
/// Thirty-two. A predicate is where a comparison lands, and PTX predicates
/// are a file of their own rather than the general one, so a body that
/// branches needs both declared.
pub const PREDICATES: u32 = 32;

/// The bytes one guest register occupies.
///
/// Eight. Every guest register is a `.u64` in the emitted file, because
/// PolyASM's register is sixty-four bits wide and narrowing it would make a
/// thirty-two-bit step and a sixty-four-bit one indistinguishable.
pub const REGISTER_BYTES: u32 = 8;

/// How far an atomic step's ordering reaches.
///
/// `gpu`, which is every thread of one device and not the host beside it. PTX
/// names a scope on every atomic and every fence, PolyASM carries none, and
/// [`::polytime_core::capability::Ordering`] says only whether fences are
/// needed, so this is an answer to a question the program never asked, and the
/// middle of the three is the one that is neither wrong nor free.
pub const SCOPE: &str = "gpu";

/// The architecture the emitted image names.
///
/// `sm_70`, the first generation with independent thread scheduling, which is
/// what makes a divergent branch behave the way this machine writes it.
pub const TARGET: &str = "sm_70";

/// How many threads one launched block holds.
///
/// Two hundred and fifty-six. It is not a property of the instruction set and
/// PolyASM does not carry it: a record is a sequence of steps for one thread
/// and says nothing about how many threads take it. It is stated here because
/// a design that emits PTX has to name a launch geometry somewhere, and this
/// is the honest place to admit that the geometry did not come from the
/// program.
pub const THREADS: u32 = 256;

/// The register an address is computed into before every access.
///
/// A guest address is an offset into the window the entry is handed, so
/// every access adds the base to it first, and the sum needs somewhere to
/// live that no guest register named.
pub(crate) const ADDRESS: &str = "%addr";

/// The name a record's function gives its answer parameter.
///
/// A PTX parameter is scoped to the function that declares it, so this name
/// needed no record ordinal in it and carrying one made every directive that
/// touched the parameter ask for a record it otherwise had no use for. The
/// selection road is handed no record at all, which is what turned that into
/// a refusal the type states.
pub(crate) const ANSWER: &str = "answer";

/// The byte one decimal digit is spelled from.
///
/// ASCII `0`, which every digit `0..10` is added to, because the sink spells
/// a number into bytes rather than through a formatter that would allocate.
pub(crate) const ASCII_DIGIT_ZERO: u8 = b'0';

/// The register the linear window's base address is held in.
///
/// Loaded once from the function's own parameter, because a body is handed a
/// window rather than owning one.
pub(crate) const BASE: &str = "%base";

/// The register a bit pattern narrower than the integer file passes through.
///
/// Thirty-two bits, and it exists because two steps need exactly that width
/// and the files this machine declares hold sixty-four or thirty-two and
/// nothing in between. A `f32` bitcast moves bits between a `.f32` and the
/// integer file, and `mov.b32` refuses a destination that is not thirty-two
/// wide; and a select reads its condition at thirty-two bits, which is the
/// format's rule rather than this machine's.
pub(crate) const BITS: &str = "%bits";

/// The low word of the left integer operand while a narrow step is emitted.
///
/// PTX registers have a declared width, so a `.s32`, `.u32` or `.b32`
/// instruction cannot read the guest's `.b64` register directly. The low
/// word crosses through this register and the answer is widened back into the
/// guest file after the instruction.
pub(crate) const WORD: &str = "%word";

/// How deep one instruction inside a body is indented.
///
/// One level: a PTX function's body is one brace deep and nothing inside it
/// nests except the braces a call opens.
pub(crate) const BODY: u32 = 1;

/// The base every number the sink spells is spelled in.
///
/// Ten, because PTX writes its immediates and its register numbers in
/// decimal, so the sink has one radix and never takes it as an argument.
pub(crate) const DECIMAL_RADIX: u64 = 10;

/// How many characters the widest number the sink spells takes.
///
/// Twenty, which is the decimal width of `u64::MAX`. Every number is spelled
/// into a stack buffer of this size, which is what keeps the writer free of a
/// heap.
pub(crate) const DIGITS: usize = 20;

/// How many register slots the widest floating-point step names.
///
/// Four, which is `FSelect32`: a destination, an integer condition and the
/// two values chosen between. Every other float row names fewer and leaves
/// the rest unread. It is stated here rather than taken from
/// `polyasm-format`'s [`::polyasm_format::consts::STEP_REGISTERS`] because it
/// is the width of *this* emitter's argument and not the width of a step: a
/// six-slot array would carry two slots no float row can name.
pub(crate) const FLOAT_SLOTS: usize = 4;

/// The name a record's function gives its per-thread frame array.
///
/// Function-scoped for the same reason [`ANSWER`] is.
pub(crate) const FRAME: &str = "frame";

/// The base one bit pattern the sink spells is spelled in.
///
/// Sixteen, because PTX takes a floating constant as the exact bit pattern in
/// hexadecimal and takes it in no other form: there is no decimal spelling of
/// a `f32` that PTX reads back as the same bits.
pub(crate) const HEXADECIMAL: u64 = 16;

/// The name a record's function gives its memory-window parameter.
///
/// Function-scoped for the same reason [`ANSWER`] is.
pub(crate) const MEMORY: &str = "memory";

/// The register a shift amount is narrowed into.
///
/// PTX takes a shift amount as a `.u32` however wide the value shifted is, so
/// a shift is the one arithmetic step that needs a conversion written before
/// it, and the conversion needs a thirty-two-bit register of its own.
pub(crate) const NARROW: &str = "%shift";

/// The register the guest's frame pointer is held in.
///
/// It starts at the top of the per-thread `.local` array and descends, which
/// is what a guest reads wherever it takes the address of one of its own
/// locals.
pub(crate) const POINTER: &str = "%sp";

/// The plugins this machine's emission stands on.
///
/// Two, and each is a hole in what the emitted PTX can say about itself.
///
/// **Bounds**, because nothing here checks an access. Every access this
/// machine writes is `%addr = %base + guest` followed by an `ld.global` or an
/// `st.global`, and a PTX access checks nothing: an address past the window a
/// launch handed in reads whatever else that context has mapped. The one
/// bound the format carries in an instruction is the guarded family, and
/// [`super::emit::access`] refuses it, because no PTX instruction checks a
/// limit while it addresses. So there is no place in the emission where a
/// bound could be spelled, and the check has to be established above it.
///
/// **Loops**, because a launch cannot be taken back. A kernel that is running
/// cannot be interrupted from the host, [`super::machine::GpuMachine`] refuses
/// every host call for that reason, and no directive can end a launch early
/// on somebody else's decision. A record that does not end holds the device
/// until the driver resets it, which is the whole context and not this
/// record. The same reasoning kernel eBPF's verifier applies, applied here,
/// which is why it names the same plugin.
pub const REQUIRES: &[::polyasm_format::plugin::Role] = &[
    ::polyasm_format::plugin::Role::Bounds,
    ::polyasm_format::plugin::Role::Loops,
];
