//! The common-operation rows and the descriptor every one of them reads.
//!
//! A common operation (a matrix product, a normalisation, a softmax, an
//! attention, a gather, a cast, a quantisation, a compaction, ...) is one
//! registry row, `Gemm` through `Compact` at tags 5184 to 5205, and one
//! intrinsic each in `core::polyasm::intrinsics`. [`operator_table`] is the
//! one list of these rows every reader expands. Each row carries one register
//! and one record, the wire fields of `Call1`: the register holds the guest
//! address of the row's descriptor and the record is the row's portable body,
//! the body of the intrinsic the compiler emitted the row for. A machine
//! answers the row with its own engines, and every other machine enters the
//! record through the `Emitter` default. The descriptor states the operands
//! and the attributes in guest memory, and this module is the one statement
//! of its layout, its encodings, its op codes and the byte runs it names.
//!
//! # Descriptor
//!
//! Every field is a little-endian `u64` at an eight-byte aligned guest
//! address, so the descriptor bytes and the row are identical on polyasm,
//! polyasm32 and polyasm64. The register and every address word are read at
//! the image's address width, the rule `MemoryCopy` follows for its three
//! registers.
//!
//! ```text
//! word 0    head       row tag (bits 0-15) | operand count (16-23)
//!                      | attribute count (24-31)
//! words 1.. operand i  sixteen words:
//!   +0       address   guest byte address of element (0, .., 0)
//!   +1       encoding  code (bits 0-7) | scale slot + 1 (8-15, 0: none)
//!                      | rounding (16-19) | zero slot + 1 (24-31, 0: none)
//!   +2       rank      0..=6 (0: one scalar at the address)
//!   +3..+8   extents   outermost first, unused 1
//!   +9..+14  strides   signed, in elements of the encoding, 0 broadcasts
//!   +15      role      0 absent, 1 read, 2 write, 3 read and write
//! tail      attributes row-specific words
//! ```
//!
//! A block-scaled operand names its scale operand by slot. The block size
//! along each axis is the data extent divided by the scale extent, rounded
//! up, so one rule covers a per-tensor scale (every scale extent 1), a
//! per-channel scale, square FP8 blocks, MXFP4 (`E2m1` data with `E8m0`
//! scales of 32) and NVFP4 (`E2m1` data with `F8E4m3` scales of 16, whose own
//! encoding word names a rank-0 `F32` global scale).
//!
//! An asymmetric operand names its zero points by slot as well, blocked by
//! the same rule against the zero operand's extents: every element reads as
//! `(code − zero) · scale`, the rule of AWQ and GPTQ weights, ONNX
//! `DequantizeLinear` and the NPU fetch path's zero-point subtraction.

use crate::executable::Opcode;

/// Words one operand record of a descriptor spans.
pub const OPERAND_WORDS: usize = 16;

/// Axes one operand names at most.
pub const RANK: usize = 6;

/// Operand records one descriptor carries at most.
pub const OPERANDS: usize = 8;

/// Attribute words one descriptor carries at most.
pub const ATTRIBUTES: usize = 16;

/// Words the longest descriptor spans.
pub const WORDS: usize = 1 + OPERANDS * OPERAND_WORDS + ATTRIBUTES;

/// Where each field of an operand record sits, from the record's first word.
pub mod field {
    /// The guest byte address of element `(0, .., 0)`.
    pub const ADDRESS: usize = 0;
    /// The encoding word: code, scale slot, rounding and zero slot.
    pub const ENCODING: usize = 1;
    /// How many axes the operand names.
    pub const RANK: usize = 2;
    /// The first of six extents, outermost first.
    pub const EXTENTS: usize = 3;
    /// The first of six signed strides, in elements.
    pub const STRIDES: usize = 9;
    /// What the row does with the operand.
    pub const ROLE: usize = 15;
}

crate::stable_enum! {
    /// One element encoding an operand states, by its wire-stable code.
    ///
    /// Narrowing into a float encoding rounds to nearest with ties to even
    /// and treats overflow and NaN the way PyTorch's `c10` conversions do,
    /// the rule `polytime_core::elementary` states for the scalar rows.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Encoding: u8 {
        F32 = 1,
        F64 = 2,
        Bf16 = 3,
        F16 = 4,
        F8E4m3 = 5,
        F8E5m2 = 6,
        I8 = 7,
        U8 = 8,
        I16 = 9,
        I32 = 10,
        I64 = 11,
        Bool8 = 12,
        E2m1 = 13,
        E8m0 = 14,
        I4 = 15,
        U4 = 16,
        Q4_0 = 17,
        Q8_0 = 18
    }
    from_code(u64), "Answers the encoding one code names.",
    code() -> u64, "Answers this encoding's wire code."

    /// What one row does with one operand.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Role: u8 {
        Absent = 0,
        Read = 1,
        Write = 2,
        ReadWrite = 3
    }
    from_word(u64), "Answers the role one word names.",
    word() -> u64, "Answers this role's word."

    /// How a narrowing write rounds.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Rounding: u8 {
        NearestEven = 0,
        TowardZero = 1
    }
    from_word(u64), "Answers the rounding one field names.",
    word() -> u64, "Answers this rounding's field."

    /// The operation one `MapUnary` row applies to each element.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Unary: u8 {
        Identity = 0,
        Neg = 1,
        Abs = 2,
        Exp = 3,
        Exp2 = 4,
        Expm1 = 5,
        Log = 6,
        Log2 = 7,
        Log1p = 8,
        Sqrt = 9,
        Rsqrt = 10,
        Reciprocal = 11,
        Sigmoid = 12,
        Silu = 13,
        Tanh = 14,
        Erf = 15,
        GeluErf = 16,
        GeluTanh = 17,
        Relu = 18,
        LeakyRelu = 19,
        Elu = 20,
        Softplus = 21,
        HardSigmoid = 22,
        HardSwish = 23,
        Mish = 24,
        Sin = 25,
        Cos = 26,
        Floor = 27,
        Ceil = 28,
        Round = 29,
        RoundEven = 30,
        Trunc = 31,
        PowScalar = 32,
        Clamp = 33,
        Affine = 34,
        Not = 35,
        Sign = 36,
        Square = 37
    }
    from_word(u64), "Answers the unary operation one word names.",
    word() -> u64, "Answers this unary operation's word."

    /// The operation one `MapBinary` row applies to each pair.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Binary: u8 {
        Add = 0,
        Sub = 1,
        Mul = 2,
        Div = 3,
        Max = 4,
        Min = 5,
        Pow = 6,
        Remainder = 7,
        FloorDivide = 8,
        Atan2 = 9,
        Eq = 10,
        Ne = 11,
        Lt = 12,
        Le = 13,
        Gt = 14,
        Ge = 15,
        And = 16,
        Or = 17,
        Xor = 18,
        ShiftLeft = 19,
        ShiftRight = 20
    }
    from_word(u64), "Answers the binary operation one word names.",
    word() -> u64, "Answers this binary operation's word."

    /// The activation one `Gated` row applies to its gate.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Activation: u8 {
        Silu = 0,
        GeluErf = 1,
        GeluTanh = 2,
        Sigmoid = 3,
        Relu = 4,
        Identity = 5
    }
    from_word(u64), "Answers the activation one word names.",
    word() -> u64, "Answers this activation's word."

    /// The normalisation one `Normalize` row computes.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Norm: u8 {
        Rms = 0,
        Layer = 1,
        Group = 2
    }
    from_word(u64), "Answers the normalisation one word names.",
    word() -> u64, "Answers this normalisation's word."

    /// The fold one `Reduce` row computes over its axes.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Fold: u8 {
        Sum = 0,
        Mean = 1,
        Max = 2,
        Min = 3,
        Prod = 4,
        SumSquares = 5,
        Any = 6,
        All = 7,
        ArgMax = 8,
        ArgMin = 9,
        LogSumExp = 10
    }
    from_word(u64), "Answers the fold one word names.",
    word() -> u64, "Answers this fold's word."

    /// The running fold one `Scan` row computes along its axis.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Running: u8 {
        Sum = 0,
        Prod = 1,
        Max = 2,
        Min = 3,
        Recurrence = 4
    }
    from_word(u64), "Answers the running fold one word names.",
    word() -> u64, "Answers this running fold's word."

    /// Which elements one `Rotate` row pairs.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Pairs: u8 {
        SplitHalf = 0,
        Interleaved = 1
    }
    from_word(u64), "Answers the pair layout one word names.",
    word() -> u64, "Answers this pair layout's word."

    /// What a `Gather` row answers for an index outside its table.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Outside: u8 {
        Zero = 0,
        Clamp = 1,
        Fault = 2
    }
    from_word(u64), "Answers the policy one word names.",
    word() -> u64, "Answers this policy's word."

    /// How a `Scatter` row folds a source element into its table.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Combine: u8 {
        Assign = 0,
        Add = 1,
        Max = 2
    }
    from_word(u64), "Answers the combine mode one word names.",
    word() -> u64, "Answers this combine mode's word."

    /// What a `Fill` row writes.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Form: u8 {
        Constant = 0,
        Sequence = 1
    }
    from_word(u64), "Answers the form one word names.",
    word() -> u64, "Answers this form's word."

    /// The window one `Pool` row folds.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Pooling: u8 {
        Max = 0,
        Average = 1,
        AverageCountPad = 2
    }
    from_word(u64), "Answers the pooling one word names.",
    word() -> u64, "Answers this pooling's word."

    /// The operation one `MapTernary` row applies to each triple `(a, b, c)`
    /// under its scalar `v`.
    ///
    /// `Fma` is `a·b + c` rounded once; `MulAdd` is PyTorch `addcmul`,
    /// `c + (v·a)·b`; `MulDiv` is `addcdiv`, `c + (v·a)/b`; `Lerp` is
    /// `lerp(a, b, c)`; `Clamp` is `clamp(a, min = b, max = c)`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Ternary: u8 {
        Fma = 0,
        MulAdd = 1,
        MulDiv = 2,
        Lerp = 3,
        Clamp = 4
    }
    from_word(u64), "Answers the ternary operation one word names.",
    word() -> u64, "Answers this ternary operation's word."

    /// How one `Quantize` row forms the scale of each block it computes.
    ///
    /// `Absmax` is `max|x| / qmax` (symmetric: FP8 per-tensor, per-token and
    /// per-group, INT8 per-channel); `Range` spans `[min(0, x), max(0, x)]`
    /// over `qmax − qmin` and writes a zero point (ONNX
    /// `DynamicQuantizeLinear`); `Exponent` is the OCP MX shared exponent
    /// `2^(⌊log2 max|x|⌋ − ⌊log2 qmax⌋)`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Scaling: u8 {
        Absmax = 0,
        Range = 1,
        Exponent = 2
    }
    from_word(u64), "Answers the scaling one word names.",
    word() -> u64, "Answers this scaling's word."

    /// What one `Compact` row writes for each selected element.
    ///
    /// `Values` is PyTorch `masked_select`; `Coordinates` is `nonzero`
    /// (`argwhere`), one row of coordinates per element; `Positions` is the
    /// row-major position of each element.
    #[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Selecting: u8 {
        Values = 0,
        Coordinates = 1,
        Positions = 2
    }
    from_word(u64), "Answers the selection one word names.",
    word() -> u64, "Answers this selection's word."
}

impl Encoding {
    /// Answers how many elements one block of this encoding holds and how
    /// many bytes it spans.
    ///
    /// Every encoding is a whole number of elements per whole number of
    /// bytes: one element for the byte-aligned codes, two per byte for the
    /// four-bit codes, thirty-two per block for the two GGML blocks.
    #[inline]
    #[must_use]
    pub const fn block(self) -> (u64, u64) {
        match self {
            Self::F64 | Self::I64 => (1, 8),
            Self::F32 | Self::I32 => (1, 4),
            Self::Bf16 | Self::F16 | Self::I16 => (1, 2),
            Self::F8E4m3
            | Self::F8E5m2
            | Self::I8
            | Self::U8
            | Self::Bool8
            | Self::E8m0 => (1, 1),
            Self::E2m1 | Self::I4 | Self::U4 => (2, 1),
            Self::Q4_0 => (32, 18),
            Self::Q8_0 => (32, 34),
        }
    }

    /// Answers whether this encoding holds a floating value.
    #[inline]
    #[must_use]
    pub const fn floating(self) -> bool {
        matches!(
            self,
            Self::F32
                | Self::F64
                | Self::Bf16
                | Self::F16
                | Self::F8E4m3
                | Self::F8E5m2
                | Self::E2m1
                | Self::E8m0
                | Self::Q4_0
                | Self::Q8_0
        )
    }

    /// Answers the guest byte span of `elements` consecutive elements
    /// starting at element offset `first`, as the offset of its first byte
    /// and its length.
    #[inline]
    #[must_use]
    pub const fn bytes(self, first: i64, elements: u64) -> (i64, u64) {
        let (per, bytes) = self.block();
        let per = per as i64;
        let start = first.div_euclid(per);
        let end = (first + elements as i64 + per - 1).div_euclid(per);
        (start * bytes as i64, (end - start) as u64 * bytes)
    }
}

/// The three counts the head word of a descriptor carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// The wire tag of the row the descriptor belongs to.
    pub tag: u16,
    /// How many operand records follow the head.
    pub operands: u8,
    /// How many attribute words follow the operands.
    pub attributes: u8,
}

impl Head {
    /// Packs the head into its word.
    #[inline]
    #[must_use]
    pub const fn word(self) -> u64 {
        self.tag as u64
            | (self.operands as u64) << 16
            | (self.attributes as u64) << 24
    }

    /// Reads the head out of its word, and nothing for a word whose counts
    /// leave the descriptor bounds.
    #[inline]
    #[must_use]
    pub const fn from_word(word: u64) -> Option<Self> {
        let head = Self {
            tag: word as u16,
            operands: (word >> 16) as u8,
            attributes: (word >> 24) as u8,
        };
        if word >> 32 != 0
            || head.operands as usize > OPERANDS
            || head.attributes as usize > ATTRIBUTES
        {
            return None;
        }
        Some(head)
    }

    /// Answers how many words the descriptor this head opens spans.
    #[inline]
    #[must_use]
    pub const fn words(self) -> usize {
        1 + self.operands as usize * OPERAND_WORDS + self.attributes as usize
    }
}

/// One operand record of a descriptor, read out of its sixteen words.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Operand {
    /// The guest byte address of element `(0, .., 0)`.
    pub address: u64,
    /// The element encoding.
    pub encoding: Encoding,
    /// The slot of the operand holding this one's block scales.
    pub scale: Option<u8>,
    /// The slot of the operand holding this one's block zero points.
    pub zero: Option<u8>,
    /// How a write into this operand narrows.
    pub rounding: Rounding,
    /// How many axes the operand names.
    pub rank: usize,
    /// The extent of every axis, outermost first; unused axes hold 1.
    pub extents: [u64; RANK],
    /// The signed stride of every axis, in elements.
    pub strides: [i64; RANK],
    /// What the row does with the operand.
    pub role: Role,
}

impl Operand {
    /// Reads one operand record, and nothing for a record whose encoding,
    /// rank or role names nothing.
    #[must_use]
    pub fn read(words: &[u64]) -> Option<Self> {
        let words = words.get(..OPERAND_WORDS)?;
        let role = Role::from_word(words[field::ROLE])?;
        let encoding_word = words[field::ENCODING];
        let encoding = match role {
            Role::Absent => Encoding::from_code(encoding_word & 0xff)
                .unwrap_or(Encoding::F32),
            _ => Encoding::from_code(encoding_word & 0xff)?,
        };
        let scale = match (encoding_word >> 8) & 0xff {
            0 => None,
            slot => Some(u8::try_from(slot - 1).ok()?),
        };
        let zero = match (encoding_word >> 24) & 0xff {
            0 => None,
            slot => Some(u8::try_from(slot - 1).ok()?),
        };
        let rounding = Rounding::from_word((encoding_word >> 16) & 0xf)?;
        let rank = usize::try_from(words[field::RANK]).ok()?;
        if rank > RANK {
            return None;
        }
        let mut extents = [1_u64; RANK];
        let mut strides = [0_i64; RANK];
        for axis in 0..rank {
            extents[axis] = words[field::EXTENTS + axis];
            strides[axis] = words[field::STRIDES + axis].cast_signed();
        }
        Some(Self {
            address: words[field::ADDRESS],
            encoding,
            scale,
            zero,
            rounding,
            rank,
            extents,
            strides,
            role,
        })
    }

    /// Answers how many elements the operand names.
    #[inline]
    #[must_use]
    pub fn elements(&self) -> u64 {
        self.extents[..self.rank]
            .iter()
            .fold(1_u64, |count, extent| count.saturating_mul(*extent))
    }

    /// Answers the lowest and the highest element offset the operand names,
    /// and nothing for an operand of no elements.
    #[must_use]
    pub fn span(&self) -> Option<(i64, i64)> {
        let mut low = 0_i64;
        let mut high = 0_i64;
        for axis in 0..self.rank {
            let extent = self.extents[axis];
            if extent == 0 {
                return None;
            }
            let reach = self.strides[axis]
                .checked_mul(i64::try_from(extent - 1).ok()?)?;
            if reach < 0 {
                low = low.checked_add(reach)?;
            } else {
                high = high.checked_add(reach)?;
            }
        }
        Some((low, high))
    }

    /// Answers the guest bytes the operand names, as the address of the
    /// first and the count, and nothing for an operand of no elements or one
    /// whose span leaves the address space.
    #[must_use]
    pub fn run(&self) -> Option<(u64, u64)> {
        let (low, high) = self.span()?;
        let (offset, bytes) = self
            .encoding
            .bytes(low, u64::try_from(high.checked_sub(low)?).ok()? + 1);
        Some((self.address.checked_add_signed(offset)?, bytes))
    }
}

/// One byte run a descriptor names, in the direction its role names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Extent {
    /// The guest address of the first byte.
    pub address: u64,
    /// How many bytes the run spans.
    pub bytes: u64,
    /// Whether the row reads the run.
    pub reads: bool,
    /// Whether the row writes the run.
    pub writes: bool,
}

/// One descriptor read out of its words: the head, every present operand by
/// slot, and the attributes.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct Descriptor {
    /// The head word's counts.
    pub head: Head,
    /// Every operand by slot, `None` where the slot is absent.
    pub operands: [Option<Operand>; OPERANDS],
    /// The attribute words.
    pub attributes: [u64; ATTRIBUTES],
}

impl Descriptor {
    /// Reads a descriptor out of its words, and nothing for words that
    /// leave the layout.
    #[must_use]
    pub fn read(words: &[u64]) -> Option<Self> {
        let head = Head::from_word(*words.first()?)?;
        if words.len() < head.words() {
            return None;
        }
        let mut operands = [None; OPERANDS];
        for (slot, operand) in
            operands.iter_mut().enumerate().take(usize::from(head.operands))
        {
            let start = 1 + slot * OPERAND_WORDS;
            let read = Operand::read(&words[start..start + OPERAND_WORDS])?;
            if read.role != Role::Absent {
                *operand = Some(read);
            }
        }
        let mut attributes = [0_u64; ATTRIBUTES];
        let start = 1 + usize::from(head.operands) * OPERAND_WORDS;
        attributes[..usize::from(head.attributes)].copy_from_slice(
            &words[start..start + usize::from(head.attributes)],
        );
        Some(Self { head, operands, attributes })
    }

    /// Answers the operand in one slot, `None` where it is absent.
    #[inline]
    #[must_use]
    pub fn operand(&self, slot: usize) -> Option<&Operand> {
        self.operands.get(slot)?.as_ref()
    }

    /// Answers one attribute word, zero where the descriptor carries fewer.
    #[inline]
    #[must_use]
    pub fn attribute(&self, index: usize) -> u64 {
        self.attributes.get(index).copied().unwrap_or(0)
    }
}

/// Answers every byte run one descriptor names: its own words first, then
/// each present operand in slot order.
///
/// The one reader of a descriptor's extent. The bounds plugin, lift, the
/// placement byte counts, device transfer planning and residency all call
/// this, so every one of them reads the same bytes the row touches.
pub fn runs(
    address: u64,
    descriptor: &Descriptor,
) -> impl Iterator<Item = Option<Extent>> + '_ {
    let own = ::core::iter::once(Some(Extent {
        address,
        bytes: u64::try_from(descriptor.head.words()).unwrap_or(u64::MAX) * 8,
        reads: true,
        writes: false,
    }));
    own.chain(descriptor.operands.iter().flatten().map(|operand| {
        let (start, bytes) = operand.run()?;
        let (reads, writes) = match operand.role {
            Role::Absent => (false, false),
            Role::Read => (true, false),
            Role::Write => (false, true),
            Role::ReadWrite => (true, true),
        };
        Some(Extent { address: start, bytes, reads, writes })
    }))
}

/// Expands `callback! { emit_<Row> => <Row>; .. }` once over every operator
/// row in registry order, each row beside the name of its `Emitter` method.
///
/// The one list of the operator rows: [`ROWS`], [`operator_rows`],
/// [`operator_codes`], [`call`], [`carried`], the `Emitter` defaults and
/// forwarders, the machines that write or answer the rows and the host entry
/// table all expand it, so a new operator row is one line here beside its
/// registry row, its [`layout`] and its intrinsic in
/// `core::polyasm::intrinsics`. The callback is a macro path, written as its
/// tokens.
#[macro_export]
macro_rules! operator_table {
    ($($callback:tt)+) => {
        $($callback)+! {
            emit_Gemm => Gemm;
            emit_GemmGrouped => GemmGrouped;
            emit_Convolve => Convolve;
            emit_Pool => Pool;
            emit_MapUnary => MapUnary;
            emit_MapBinary => MapBinary;
            emit_Select => Select;
            emit_Gated => Gated;
            emit_Normalize => Normalize;
            emit_Softmax => Softmax;
            emit_Reduce => Reduce;
            emit_TopK => TopK;
            emit_Scan => Scan;
            emit_Rotate => Rotate;
            emit_Gather => Gather;
            emit_Scatter => Scatter;
            emit_Convert => Convert;
            emit_Fill => Fill;
            emit_Attend => Attend;
            emit_MapTernary => MapTernary;
            emit_Quantize => Quantize;
            emit_Compact => Compact;
        }
    };
}

macro_rules! rows {
    ($($method:ident => $row:ident;)+) => {
        /// Every operator row, in registry order.
        pub const ROWS: [Opcode; [$(Opcode::$row),+].len()] = [$(Opcode::$row),+];
    };
}

crate::operator_table!(rows);

/// Expands to the pattern that matches every operator row.
///
/// A pattern and not a function, so a reader that matches the call rows by
/// name adds the operator rows in the same arm: every operator row executes
/// what `Call1` executes.
#[macro_export]
macro_rules! operator_rows {
    () => {
        $crate::operator_table!($crate::__operator_row_pattern)
    };
}

/// The pattern [`operator_rows`] expands to, over [`operator_table`].
#[doc(hidden)]
#[macro_export]
macro_rules! __operator_row_pattern {
    ($($method:ident => $row:ident;)+) => {
        $($crate::executable::Opcode::$row)|+
    };
}

/// Expands to the pattern that matches every carried operator row.
///
/// The [`crate::operands::OpCode`] twin of [`operator_rows`], for a reader
/// that matches whole instructions.
#[macro_export]
macro_rules! operator_codes {
    () => {
        $crate::operator_table!($crate::__operator_code_pattern)
    };
}

/// The pattern [`operator_codes`] expands to, over [`operator_table`].
#[doc(hidden)]
#[macro_export]
macro_rules! __operator_code_pattern {
    ($($method:ident => $row:ident;)+) => {
        $($crate::operands::OpCode::$row(_))|+
    };
}

/// Answers whether one row is an operator row.
#[inline]
#[must_use]
pub const fn is_operator(opcode: Opcode) -> bool {
    matches!(opcode, crate::operator_rows!())
}

/// Answers how many operand slots and attribute words one operator row's
/// descriptor carries, the counts its head word states. The slots past a
/// row's named operands hold the block scales its operands name.
#[inline]
#[must_use]
pub const fn layout(opcode: Opcode) -> Option<(u8, u8)> {
    Some(match opcode {
        Opcode::Gemm => (8, 2),
        Opcode::GemmGrouped => (8, 1),
        Opcode::Convolve => (4, 13),
        Opcode::Pool => (2, 14),
        Opcode::MapUnary => (3, 3),
        Opcode::MapBinary => (4, 3),
        Opcode::Select => (4, 0),
        Opcode::Gated => (3, 6),
        Opcode::Normalize => (5, 4),
        Opcode::Softmax => (4, 3),
        Opcode::Reduce => (2, 2),
        Opcode::TopK => (3, 3),
        Opcode::Scan => (6, 3),
        Opcode::Rotate => (5, 3),
        Opcode::Gather => (4, 3),
        Opcode::Scatter => (3, 3),
        Opcode::Convert => (4, 1),
        Opcode::Fill => (1, 3),
        Opcode::Attend => (8, 4),
        Opcode::MapTernary => (5, 3),
        Opcode::Quantize => (5, 4),
        Opcode::Compact => (4, 2),
        _ => return None,
    })
}

/// Answers the call one operator row executes: `Call1` over the row's
/// descriptor register and record. Nothing for every other row.
///
/// A machine with no engines for an operator reads the row through this and
/// answers the call; a reader that walks calls by row reads the operator rows
/// as the calls they are.
#[must_use]
pub fn call(opcode: &crate::operands::OpCode<'_>) -> Option<crate::operands::Call1> {
    use crate::operands::OpCode;
    macro_rules! split {
        ($($method:ident => $row:ident;)+) => {
            match *opcode {
                $(OpCode::$row(row) => (row.argument0, row.record),)+
                _ => return None,
            }
        };
    }
    let (argument0, record) = crate::operator_table!(split);
    Some(crate::operands::Call1 { argument0, record })
}

/// Answers one row with every operator row read as the `Call1` it executes
/// and every other row as itself.
#[must_use]
pub fn as_call<'a>(opcode: &crate::operands::OpCode<'a>) -> crate::operands::OpCode<'a> {
    match call(opcode) {
        Some(call) => crate::operands::OpCode::Call1(call),
        None => *opcode,
    }
}

/// Answers the operator row `row` carrying one descriptor register and one
/// record, the instruction a producer emits where its source calls the
/// row's kernel entry. Nothing for every other row.
#[must_use]
pub fn carried(
    row: Opcode,
    argument0: crate::register::Banked<crate::bank::IntegerFile>,
    record: u32,
) -> Option<crate::operands::OpCode<'static>> {
    use crate::operands::{self as rows, OpCode};
    macro_rules! carry {
        ($($method:ident => $held:ident;)+) => {
            match row {
                $(Opcode::$held => OpCode::$held(rows::$held { argument0, record }),)+
                _ => return None,
            }
        };
    }
    Some(crate::operator_table!(carry))
}
