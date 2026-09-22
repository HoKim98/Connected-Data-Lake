//! Recovered fields of the native RNGD `VectorUnitOpMode` word.
//! Arithmetic mode selection and complete SFR serialization remain separate.

use crate::{Error, Result};

/// Byte extent of the arithmetic block in the recovered SFR configuration.
pub const ARITHMETIC_BYTES: usize = 0x2f8;

/// Native cast/compaction target codes. These names identify the encoding;
/// they do not specify rounding, saturation, or a complete conversion kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CastTarget {
    Nop = 0,
    Int4 = 1,
    Int8 = 2,
    Int16 = 3,
    Float8e4m3 = 4,
    Float8e5m2 = 5,
    Bfloat16 = 6,
    Float16 = 7,
}

impl CastTarget {
    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::Nop => 0,
            Self::Int4 => 1,
            Self::Int8 => 2,
            Self::Int16 => 3,
            Self::Float8e4m3 => 4,
            Self::Float8e5m2 => 5,
            Self::Bfloat16 => 6,
            Self::Float16 => 7,
        }
    }
}

/// Raw cast/compaction fields at VectorRouteUnit +0x62 (main map +0x1c2).
/// `count` is the recovered four-bit field, not an inferred element count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CastCompaction {
    /// Conversion target the four-bit code names.
    pub target: CastTarget,
    /// Recovered four-bit count field.
    pub count: u8,
}

impl CastCompaction {
    /// Encode the fields with reserved bit 3 and the high byte cleared.
    pub fn encode(self) -> Result<[u8; 2]> {
        if self.count > 15 {
            return Err(Error::Invalid(
                "cast compaction count exceeds four bits",
            ));
        }
        Ok([self.target.code() | (self.count << 4), 0])
    }
}

/// Recovered source selector shared by the four vector routing inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RouteSource {
    Null = 0,
    FromDataPath = 1,
    FromReduceChannel = 2,
    FromDistributeChannel = 3,
    FromVru = 4,
    FromVau = 5,
}

impl RouteSource {
    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::Null => 0,
            Self::FromDataPath => 1,
            Self::FromReduceChannel => 2,
            Self::FromDistributeChannel => 3,
            Self::FromVru => 4,
            Self::FromVau => 5,
        }
    }
}

/// Input routing selectors at offset zero of VectorRouteUnit (main map +0x160).
/// These selectors do not configure the data-path route, validity generator,
/// vector arithmetic or commit unit; those blocks must agree with this route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSources {
    /// Source feeding the vector-engine data input and output port.
    pub ve_data_io: RouteSource,
    /// Source feeding the global accumulator output port.
    pub gacc_out: RouteSource,
    /// Source feeding the reduce unit.
    pub reduce_unit: RouteSource,
    /// Source feeding the arithmetic unit.
    pub arith_unit: RouteSource,
}

impl RouteSources {
    /// Emit four selector nibbles. Other VectorRouteUnit bytes are separate.
    pub const fn encode(self) -> [u8; 2] {
        [
            self.ve_data_io.code() | ((self.gacc_out.code()) << 4),
            self.reduce_unit.code() | ((self.arith_unit.code()) << 4),
        ]
    }
}

/// Emit the pinned implementation's default arithmetic block.
///
/// Four routing words are nonzero; a zero-filled block is not equivalent.
/// This initializes the arithmetic region only. Tensor addresses, sequencing,
/// operation modes and the rest of the SFR configuration must be supplied
/// before execution. See `verify-rngd-vector-default.py` for the independent
/// full-buffer comparison with the recovered initializer.
pub fn arithmetic_defaults() -> [u8; ARITHMETIC_BYTES] {
    let mut bytes = [0; ARITHMETIC_BYTES];
    for (offset, value) in [
        (0x20, 0x60_0000_u64),
        (0xa0, 0x05_0000),
        (0x108, 0x60_0000),
        (0x1c8, 0x4000),
    ] {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

/// Native mode for the fixed-point left-shift unit.
///
/// The cluster shifts one i32 lane by the low five bits of the immediate.
/// [`FxpLeftShiftMode::Wrapping`] keeps the low thirty-two bits of the
/// shifted value, and [`FxpLeftShiftMode::Saturating`] clamps the widened
/// product to the signed thirty-two-bit range, so a lane leaving that range
/// lands on `i32::MIN` or `i32::MAX` under its own sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpLeftShiftMode {
    /// Shift keeping the low thirty-two bits of the result.
    Wrapping,
    /// Shift clamping the result to the signed thirty-two-bit range.
    Saturating,
}

impl FxpLeftShiftMode {
    /// Patch the mode nibble, preserving all other fields.
    pub fn apply(self, word: &mut [u8; 8]) {
        let code = match self {
            Self::Wrapping => 2,
            Self::Saturating => 1,
        };
        word[0] = (word[0] & 0xf0) | code;
    }
}

/// Native mode for the fixed-point right-shift unit.
///
/// The cluster shifts one i32 lane right by the low five bits of the
/// immediate. [`FxpRightShiftMode::Arithmetic`] keeps the sign bit and drops
/// the shifted-out bits, [`FxpRightShiftMode::Logical`] shifts the lane as an
/// unsigned word, and [`FxpRightShiftMode::ArithmeticRounded`] keeps the sign
/// bit and rounds the dropped bits half away from zero:
/// [`fxp_right_shift_rounded`] computes that lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpRightShiftMode {
    /// Sign-preserving shift dropping the shifted-out bits.
    Arithmetic,
    /// Sign-preserving shift rounding the dropped bits half away from zero.
    ArithmeticRounded,
    /// Unsigned shift filling the vacated bits with zero.
    Logical,
}

/// Lane the rounded arithmetic right shift commits.
///
/// The unit keeps the sign bit, drops `count` low bits and adds one when the
/// dropped bits exceed half of their span, which rounds half away from zero.
/// The count reaches the unit through the low five bits of the immediate.
pub const fn fxp_right_shift_rounded(lane: i32, count: u32) -> i32 {
    let count = count & 31;
    let mask = 1_i32.wrapping_shl(count).wrapping_sub(1);
    let threshold = (mask >> 1) + if lane < 0 { 1 } else { 0 };
    (lane >> count) + if (lane & mask) > threshold { 1 } else { 0 }
}

impl FxpRightShiftMode {
    /// Patch the mode nibble, preserving all other fields.
    pub fn apply(self, word: &mut [u8; 8]) {
        let code = match self {
            Self::Arithmetic => 2,
            Self::ArithmeticRounded => 1,
            Self::Logical => 3,
        };
        word[0] = (word[0] & 0xf0) | code;
    }
}

/// Native arithmetic mode for the fixed-point multiply unit.
///
/// [`FxpMulMode::Integer`] keeps the low thirty-two bits of the product.
/// [`FxpMulMode::FixedPoint`] reads both operands as Q31 fractions, rounds
/// the sixty-three-bit product to nearest with ties going up and saturates
/// the single product that leaves the signed thirty-two-bit range:
/// [`fxp_q31_product`] computes that lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpMulMode {
    /// Q31 fractional multiply, rounded to nearest and saturating.
    FixedPoint,
    /// Integer multiply keeping the low thirty-two bits.
    Integer,
}

/// Lane the Q31 fractional multiply commits.
///
/// The unit widens both operands, rounds the sixty-third bit of the product
/// to nearest with ties going up, and keeps bits 31 through 62. The pair of
/// `i32::MIN` operands reaches `1.0` in Q31, which sits one step past the
/// range, so the unit saturates that single lane to `i32::MAX`.
pub fn fxp_q31_product(left: i32, right: i32) -> i32 {
    if left == i32::MIN && right == i32::MIN {
        return i32::MAX;
    }
    let product = i64::from(left) * i64::from(right);
    let rounded = ((product >> 30) + 1) >> 1;
    i32::try_from(rounded.clamp(i64::from(i32::MIN), i64::from(i32::MAX)))
        .unwrap_or(i32::MAX)
}

impl FxpMulMode {
    /// Patch only the low four bits of the multiply unit's mode word.
    pub fn apply(self, word: &mut [u8; 8]) {
        let mode = match self {
            Self::FixedPoint => 1,
            Self::Integer => 2,
        };
        word[0] = (word[0] & 0xf0) | mode;
    }
}

/// Arithmetic mode for the fixed-point add unit's native mode word.
///
/// The unit combines the operand pair the `arg_mode` nibble selects.
/// [`FxpAddMode::Add`] and [`FxpAddMode::Subtract`] keep the low thirty-two
/// bits of the result, and [`FxpAddMode::SaturatingAdd`] and
/// [`FxpAddMode::SaturatingSubtract`] clamp a result leaving the signed
/// thirty-two-bit range to `i32::MIN` or `i32::MAX` under its own sign. The
/// unit rounds nothing: every mode commits an exact integer lane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FxpAddMode {
    /// Wrapping sum of the operand pair.
    Add,
    /// Sum clamped to the signed thirty-two-bit range.
    SaturatingAdd,
    /// Wrapping difference of the operand pair.
    Subtract,
    /// Difference clamped to the signed thirty-two-bit range.
    SaturatingSubtract,
}

impl FxpAddMode {
    /// Set the low four mode bits, preserving predicates and reserved bits.
    /// The caller must place this word in the fixed-point add unit.
    pub fn apply(self, word: &mut [u8; 8]) {
        let mode = match self {
            Self::Add => 1,
            Self::SaturatingAdd => 2,
            Self::Subtract => 3,
            Self::SaturatingSubtract => 4,
        };
        word[0] = (word[0] & 0xf0) | mode;
    }
}

/// Encoded selection in `VectorUnitFxpClusterSource`.
/// Names follow the recovered native enum. Despite the `To` prefix, a
/// cluster field selects its input source: `add: ToMul` feeds multiply
/// output into add, as verified by native affine execution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FxpRoute {
    Hang = 0,
    ToAdd = 1,
    ToLshift = 2,
    ToMul = 3,
    ToRshift = 4,
    ToClusterIo = 5,
}

impl FxpRoute {
    const fn encoded(self) -> u8 {
        match self {
            Self::Hang => 0,
            Self::ToAdd => 1,
            Self::ToLshift => 2,
            Self::ToMul => 3,
            Self::ToRshift => 4,
            Self::ToClusterIo => 5,
        }
    }
}

/// Source selections within the packed fixed-point cluster configuration.
/// This is a field encoder, not a complete vector program or SFR image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxpClusterSources {
    /// Source the add unit reads.
    pub add: FxpRoute,
    /// Source the left-shift unit reads.
    pub lshift: FxpRoute,
    /// Source the multiply unit reads.
    pub mul: FxpRoute,
    /// Source the right-shift unit reads.
    pub rshift: FxpRoute,
    /// Source the cluster output port reads.
    pub cluster_io: FxpRoute,
}

impl FxpClusterSources {
    /// Patch the three bytes containing these fields, preserving reserved bits.
    pub fn apply(self, bytes: &mut [u8; 3]) {
        bytes[0] = (bytes[0] & 0x88)
            | self.add.encoded()
            | (self.lshift.encoded() << 4);
        bytes[1] = (bytes[1] & 0x88)
            | self.mul.encoded()
            | (self.rshift.encoded() << 4);
        bytes[2] = (bytes[2] & 0xf8) | self.cluster_io.encoded();
    }
}

/// Operand port a `VectorUnitOpMode` word gates. The recovered field layout
/// gives each port its own comparison, execution identifier and mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PredicateTarget {
    /// First register operand port, which the pinned single-immediate
    /// configurations open.
    Register0,
    /// Second register operand port.
    Register1,
    /// Third register operand port.
    Register2,
    /// Right-hand-side port, carrying either the staged immediate or the
    /// register-file row that [`RhsSource`] names.
    RhsOrRegisterFile,
    /// Accumulator port.
    Accumulator,
}

impl PredicateTarget {
    const fn offsets(self) -> (u32, u32) {
        match self {
            Self::Register0 => (8, 24),
            Self::Register1 => (10, 32),
            Self::Register2 => (12, 40),
            Self::RhsOrRegisterFile => (16, 48),
            Self::Accumulator => (18, 56),
        }
    }
}

/// Raw hardware condition fields. Comparisons are accepted as encoded values;
/// this API does not assign unverified semantics to their numeric codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Predicate {
    /// Two-bit condition code this port applies.
    pub comparison: u8,
    /// Four-bit execution identifier the condition compares against.
    pub execution_id: u8,
    /// Four-bit mask selecting the identifier bits the condition reads.
    pub execution_id_mask: u8,
}

impl Predicate {
    /// Patch a native mode word, preserving every field outside this target.
    /// Validation happens before modification, including on failure.
    pub fn apply(
        self,
        target: PredicateTarget,
        word: &mut [u8; 8],
    ) -> Result<()> {
        if self.comparison >= 4
            || self.execution_id >= 16
            || self.execution_id_mask >= 16
        {
            return Err(Error::Invalid(
                "RNGD vector predicate field out of range",
            ));
        }
        let (comparison, execution) = target.offsets();
        let mask = (3_u64 << comparison) | (255_u64 << execution);
        let value = (u64::from(self.comparison) << comparison)
            | (u64::from(self.execution_id) << execution)
            | (u64::from(self.execution_id_mask) << (execution + 4));
        *word = ((u64::from_le_bytes(*word) & !mask) | value).to_le_bytes();
        Ok(())
    }
}

/// Cluster geometry recovered from the four arithmetic route words.
/// A cluster word holds one four-bit source field per unit, in unit order,
/// followed by the field that selects the cluster output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorCluster {
    /// Five-unit logic cluster, route word at arithmetic offset `0x20`.
    Logic,
    /// Four-unit fixed-point cluster, route word at arithmetic offset `0xa0`.
    FixedPoint,
    /// Five-unit floating-point cluster, route word at arithmetic offset
    /// `0x108`.
    Float,
    /// Three-unit clipping cluster, route word at arithmetic offset `0x1c8`.
    Clip,
}

impl VectorCluster {
    /// Every cluster the arithmetic block routes.
    pub const ALL: [Self; 4] =
        [Self::Logic, Self::FixedPoint, Self::Float, Self::Clip];

    /// Arithmetic-block offset of this cluster's route word.
    pub const fn route_offset(self) -> usize {
        match self {
            Self::Logic => 0x20,
            Self::FixedPoint => 0xa0,
            Self::Float => 0x108,
            Self::Clip => 0x1c8,
        }
    }

    /// Count of arithmetic units the cluster routes.
    pub const fn units(self) -> u32 {
        match self {
            Self::Logic => 5,
            Self::FixedPoint => 4,
            Self::Float => 5,
            Self::Clip => 3,
        }
    }

    /// Source code naming the cluster input and output port. It follows the
    /// last unit code, so it equals the unit count plus one.
    pub fn cluster_io_code(self) -> u64 {
        u64::from(self.units()) + 1
    }

    /// Count of 32-bit lanes this cluster commits from one 32-byte packet.
    ///
    /// The floating-point cluster runs a four-lane data path: a task reading
    /// a 32-byte source window receives four results in the low sixteen
    /// destination bytes and zero in the four remaining destination words.
    /// The logic, fixed-point and clipping clusters commit all eight lanes,
    /// so the clip cluster's FP32 modes deliver eight f32 results.
    pub const fn committed_lanes(self) -> usize {
        match self {
            Self::Float => 4,
            Self::Logic | Self::FixedPoint | Self::Clip => 8,
        }
    }

    /// Route word feeding one unit from the cluster port and publishing that
    /// unit as the cluster output. `index` counts units from one.
    pub fn solo_route(self, index: u32) -> Result<u64> {
        if index == 0 || index > self.units() {
            return Err(Error::Invalid("vector unit index outside its cluster"));
        }
        Ok((u64::from(index) << (4 * self.units()))
            | (self.cluster_io_code() << (4 * (index - 1))))
    }
}

/// Every vector arithmetic unit the pinned arithmetic object exposes.
/// The four clusters hold five logic units, four fixed-point units, five
/// floating-point units and three clipping units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorUnit {
    /// Bitwise and, first unit of the logic cluster.
    LogicAnd,
    /// Bitwise or, second unit of the logic cluster.
    LogicOr,
    /// Bitwise exclusive or, third unit of the logic cluster.
    LogicXor,
    /// Left shift, fourth unit of the logic cluster.
    LogicLeftShift,
    /// Right shift, fifth unit of the logic cluster.
    LogicRightShift,
    /// Add and subtract, first unit of the fixed-point cluster.
    FxpAdd,
    /// Left shift, second unit of the fixed-point cluster.
    FxpLeftShift,
    /// Multiply, third unit of the fixed-point cluster.
    FxpMultiply,
    /// Right shift, fourth unit of the fixed-point cluster.
    FxpRightShift,
    /// Add, first unit of the floating-point cluster.
    FloatAdd,
    /// Divide, second unit of the floating-point cluster.
    FloatDivide,
    /// Exponential, third unit of the floating-point cluster.
    FloatExp,
    /// Multiply, fourth unit of the floating-point cluster.
    FloatMultiply,
    /// Second multiply, fifth unit of the floating-point cluster.
    FloatMultiplySecond,
    /// Add, first unit of the clipping cluster.
    ClipAdd,
    /// Maximum, second unit of the clipping cluster.
    ClipMaximum,
    /// Minimum, third unit of the clipping cluster.
    ClipMinimum,
}

impl VectorUnit {
    /// Every unit, in cluster order and unit order inside each cluster.
    pub const ALL: [Self; 17] = [
        Self::LogicAnd,
        Self::LogicOr,
        Self::LogicXor,
        Self::LogicLeftShift,
        Self::LogicRightShift,
        Self::FxpAdd,
        Self::FxpLeftShift,
        Self::FxpMultiply,
        Self::FxpRightShift,
        Self::FloatAdd,
        Self::FloatDivide,
        Self::FloatExp,
        Self::FloatMultiply,
        Self::FloatMultiplySecond,
        Self::ClipAdd,
        Self::ClipMaximum,
        Self::ClipMinimum,
    ];

    /// Cluster holding this unit.
    pub const fn cluster(self) -> VectorCluster {
        match self {
            Self::LogicAnd
            | Self::LogicOr
            | Self::LogicXor
            | Self::LogicLeftShift
            | Self::LogicRightShift => VectorCluster::Logic,
            Self::FxpAdd
            | Self::FxpLeftShift
            | Self::FxpMultiply
            | Self::FxpRightShift => VectorCluster::FixedPoint,
            Self::FloatAdd
            | Self::FloatDivide
            | Self::FloatExp
            | Self::FloatMultiply
            | Self::FloatMultiplySecond => VectorCluster::Float,
            Self::ClipAdd | Self::ClipMaximum | Self::ClipMinimum => {
                VectorCluster::Clip
            }
        }
    }

    /// One-based position of this unit inside its cluster route word.
    pub const fn index(self) -> u32 {
        match self {
            Self::LogicAnd
            | Self::FxpAdd
            | Self::FloatAdd
            | Self::ClipAdd => 1,
            Self::LogicOr
            | Self::FxpLeftShift
            | Self::FloatDivide
            | Self::ClipMaximum => 2,
            Self::LogicXor
            | Self::FxpMultiply
            | Self::FloatExp
            | Self::ClipMinimum => 3,
            Self::LogicLeftShift
            | Self::FxpRightShift
            | Self::FloatMultiply => 4,
            Self::LogicRightShift | Self::FloatMultiplySecond => 5,
        }
    }

    /// Arithmetic-block offset of this unit's `VectorUnitOpMode` word.
    /// The immediate operand follows at eight bytes past this offset.
    pub const fn word_offset(self) -> usize {
        match self {
            Self::LogicAnd => 0x28,
            Self::LogicOr => 0x40,
            Self::LogicXor => 0x58,
            Self::LogicLeftShift => 0x70,
            Self::LogicRightShift => 0x88,
            Self::FxpAdd => 0xa8,
            Self::FxpLeftShift => 0xc0,
            Self::FxpMultiply => 0xd8,
            Self::FxpRightShift => 0xf0,
            Self::FloatAdd => 0x110,
            Self::FloatDivide => 0x130,
            Self::FloatExp => 0x148,
            Self::FloatMultiply => 0x150,
            Self::FloatMultiplySecond => 0x168,
            Self::ClipAdd => 0x1d0,
            Self::ClipMaximum => 0x1e8,
            Self::ClipMinimum => 0x200,
        }
    }

    /// Unit tag the recovered 24-byte slot setter assigns to this unit.
    /// The five floating-point slots reach that setter's error branch, so
    /// they report no tag.
    pub const fn slot_tag(self) -> Option<u8> {
        match self {
            Self::LogicAnd => Some(1),
            Self::LogicOr => Some(2),
            Self::LogicXor => Some(3),
            Self::LogicLeftShift => Some(4),
            Self::LogicRightShift => Some(5),
            Self::FxpAdd => Some(6),
            Self::FxpLeftShift => Some(7),
            Self::FxpMultiply => Some(8),
            Self::FxpRightShift => Some(9),
            Self::ClipAdd => Some(16),
            Self::ClipMaximum => Some(17),
            Self::ClipMinimum => Some(18),
            _ => None,
        }
    }

    /// Route word selecting this unit alone inside its cluster.
    pub fn solo_route(self) -> Result<u64> {
        self.cluster().solo_route(self.index())
    }

    /// Count of 32-bit lanes this unit commits from one 32-byte packet,
    /// following [`VectorCluster::committed_lanes`] for its cluster.
    pub const fn committed_lanes(self) -> usize {
        self.cluster().committed_lanes()
    }
}

/// Operand pair the four-bit `arg_mode` nibble selects for a binary unit.
///
/// A binary unit reads two sources: the mainstream register stream the data
/// path delivers, and the right-hand port that
/// [`PredicateTarget::RhsOrRegisterFile`] gates. The nibble names the pair
/// one bit at a time. Bit 1 sends the mainstream to the left operand when it
/// is clear and sends the right-hand port there when it is set. Bit 0 gives
/// the right operand the same source as the left operand when it is set and
/// gives it the other source when it is clear. Bit 2 drives both operand
/// ports to zero, and bit 3 leaves the selection alone. The four binary
/// pairs carry the names the recovered `binary_arg_mode` table gives them:
/// `00`, `01`, `10` and `11`, with the first symbol naming the left operand
/// and the second the right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperandSelection {
    /// Both operands read the mainstream register stream, so the right-hand
    /// port stages nothing.
    LeftLeft,
    /// The left operand reads the mainstream register stream and the right
    /// operand reads the right-hand port.
    LeftRight,
    /// The left operand reads the right-hand port and the right operand
    /// reads the mainstream register stream.
    RightLeft,
    /// Both operands read the right-hand port.
    RightRight,
    /// Both operand ports carry zero, so the unit writes zero lanes.
    Zero,
}

impl OperandSelection {
    /// Every selection an `arg_mode` nibble reaches, in code order.
    pub const ALL: [Self; 5] = [
        Self::LeftLeft,
        Self::LeftRight,
        Self::RightLeft,
        Self::RightRight,
        Self::Zero,
    ];

    /// Selection one `arg_mode` nibble names.
    ///
    /// Bit 2 reaches [`OperandSelection::Zero`] and bit 3 keeps the selection
    /// bits 0 and 1 name. Bit 1 names the source of the left operand: clear
    /// reaches the mainstream register stream and set reaches the right-hand
    /// port. Bit 0 names whether the right operand shares that source: set
    /// repeats the left source and clear takes the other source. Nibble zero
    /// therefore reaches [`OperandSelection::LeftRight`], the pair every
    /// pinned single-immediate fixture publishes.
    pub const fn from_argument_mode(arg_mode: u8) -> Self {
        if arg_mode & 4 == 4 {
            return Self::Zero;
        }
        let left_reads_the_port = arg_mode & 2 == 2;
        let right_shares_the_source = arg_mode & 1 == 1;
        match (left_reads_the_port, right_shares_the_source) {
            (false, false) => Self::LeftRight,
            (false, true) => Self::LeftLeft,
            (true, false) => Self::RightLeft,
            (true, true) => Self::RightRight,
        }
    }

    /// Whether this selection stages the right-hand port on an operand.
    ///
    /// [`OperandSelection::LeftLeft`] reads the mainstream register stream on
    /// both operands and [`OperandSelection::Zero`] reads neither source, so
    /// those two stage nothing on the port. The three remaining selections
    /// name the port, which supplies the value the port's predicate routes.
    pub const fn stages_the_rhs_port(self) -> bool {
        match self {
            Self::LeftRight | Self::RightLeft | Self::RightRight => true,
            Self::LeftLeft | Self::Zero => false,
        }
    }

    /// Name the recovered lane evidence gives this selection.
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeftLeft => "00",
            Self::LeftRight => "01",
            Self::RightLeft => "10",
            Self::RightRight => "11",
            Self::Zero => "zero",
        }
    }

    /// Lowest `arg_mode` nibble reaching this selection.
    pub const fn argument_mode(self) -> u8 {
        match self {
            Self::LeftLeft => 1,
            Self::LeftRight => 0,
            Self::RightLeft => 2,
            Self::RightRight => 3,
            Self::Zero => 4,
        }
    }

    /// Operand pair this selection delivers, given the lane the mainstream
    /// register stream carries and the value the right-hand port stages.
    /// A single-unit task stages the unit's own immediate slot on that port,
    /// following [`RhsSource::ScalarRegisterSram`].
    pub const fn operands(self, stream: i32, immediate: i32) -> (i32, i32) {
        match self {
            Self::LeftLeft => (stream, stream),
            Self::LeftRight => (stream, immediate),
            Self::RightLeft => (immediate, stream),
            Self::RightRight => (immediate, immediate),
            Self::Zero => (0, 0),
        }
    }
}

/// Source the right-hand port reads, following the recovered `RhsId` names.
///
/// One vector unit reads its right-hand operand through a single port, and
/// the enum the pinned driver carries names the four values that port
/// accepts. A single-unit task publishes [`RhsSource::ScalarRegisterSram`],
/// the unit's own immediate slot in the four bytes following its
/// `VectorUnitOpMode` word, so that immediate is the value an argument mode
/// stages on the port. [`OperandSelection::stages_the_rhs_port`] names the
/// argument modes that stage it.
///
/// The port's own condition selects which of the two halves of its
/// `rhs_or_rf` name supplies the operand, and
/// [`PredicateTarget::selects_the_port_source`] names that port. A condition
/// that fails keeps the right-hand half, so the staged immediate slot
/// reaches the operand. A condition that holds takes the register-file half,
/// so the port reads [`RhsSource::VectorRegisterFile`] and leaves the
/// immediate slot alone. [`rhs_source_under`] returns the source one
/// condition outcome selects, and the hardware sweep of all 1024 field
/// triples on that port establishes both halves: each of the 512 triples
/// whose condition fails commits the register stream plus the immediate on
/// all eight lanes, and each of the 512 triples whose condition holds reads
/// the register file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RhsSource {
    /// The unit's own immediate slot, in the four bytes following its mode
    /// word.
    ScalarRegisterSram,
    /// One row of the vector register file.
    VectorRegisterFile {
        /// Row index the port reads.
        row: u16,
    },
    /// The branch log the vector engine writes.
    BranchLog,
    /// The vector accumulator.
    Accumulator,
}

impl RhsSource {
    /// Every source the recovered `RhsId` enum names, in its own order.
    pub const ALL: [Self; 4] = [
        Self::VectorRegisterFile { row: 0 },
        Self::BranchLog,
        Self::ScalarRegisterSram,
        Self::Accumulator,
    ];

    /// Lower-snake name of the recovered `RhsId` variant. The pinned driver
    /// publishes `sve_rhs_vrf`, `sve_rhs_scalar_reg_sram` and `sve_rhs_vacc`
    /// for the three sources its operand fields carry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::ScalarRegisterSram => "scalar_reg_sram",
            Self::VectorRegisterFile { .. } => "vrf",
            Self::BranchLog => "br_log",
            Self::Accumulator => "vacc",
        }
    }

    /// Whether a single-unit task publishes this source.
    ///
    /// A single-unit task writes one arithmetic block and one immediate
    /// slot, so it publishes the scalar register SRAM alone. The three
    /// remaining sources arrive through their own commands, and a program
    /// naming one of them asks for state a single-unit task leaves unset.
    pub const fn published_by_a_unit_task(self) -> bool {
        matches!(self, Self::ScalarRegisterSram)
    }
}

/// Source the `rhs_or_rf` port reads for one outcome of its own condition.
///
/// The port carries the two halves its name lists, and its condition picks
/// between them. A condition that fails keeps the right-hand half, where the
/// unit's own immediate slot supplies the operand. A condition that holds
/// takes the register-file half, where one row of the vector register file
/// supplies it. The register file answers from row zero, the row a published
/// file starts at, and [`RhsSource::published_by_a_unit_task`] names which
/// of the two sources a single-unit task carries.
pub const fn rhs_source_under(condition_holds: bool) -> RhsSource {
    if condition_holds {
        RhsSource::VectorRegisterFile { row: 0 }
    } else {
        RhsSource::ScalarRegisterSram
    }
}

/// Condition codes the recovered predicate formatter names. A gated operand
/// reaches its unit when the condition holds for the running execution
/// identifier. The hardware sweep of every condition, identifier and mask
/// triple establishes that [`Comparison::Equal`] accepts the identifier the
/// running execution publishes, [`Comparison::NotEqual`] accepts every other
/// identifier, and the mask field leaves the comparison alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comparison {
    /// Condition the port closes for every execution identifier.
    Never,
    /// Condition the port opens for every execution identifier.
    Always,
    /// Condition holding while the running identifier equals the field.
    Equal,
    /// Condition holding while the running identifier differs from the
    /// field.
    NotEqual,
}

impl Comparison {
    /// Every encodable condition, in code order.
    pub const ALL: [Self; 4] =
        [Self::Never, Self::Always, Self::Equal, Self::NotEqual];

    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::Never => 0,
            Self::Always => 1,
            Self::Equal => 2,
            Self::NotEqual => 3,
        }
    }

    /// Condition a two-bit field value names.
    pub fn from_code(code: u8) -> Result<Self> {
        match code {
            0 => Ok(Self::Never),
            1 => Ok(Self::Always),
            2 => Ok(Self::Equal),
            3 => Ok(Self::NotEqual),
            _ => Err(Error::Invalid("RNGD predicate comparison exceeds two bits")),
        }
    }

    /// Outcome of the condition for one running execution identifier.
    /// The comparison reads all four identifier bits, so the port's
    /// `execution_id_mask` field keeps its value and leaves the outcome
    /// alone.
    pub const fn holds(self, execution_id: u8, id: u8) -> bool {
        match self {
            Self::Never => false,
            Self::Always => true,
            Self::Equal => execution_id == id,
            Self::NotEqual => execution_id != id,
        }
    }
}

impl PredicateTarget {
    /// Every operand port a `VectorUnitOpMode` word gates, in field order.
    pub const ALL: [Self; 5] = [
        Self::Register0,
        Self::Register1,
        Self::Register2,
        Self::RhsOrRegisterFile,
        Self::Accumulator,
    ];

    /// Position of this operand port in the predicate array.
    pub const fn slot(self) -> usize {
        match self {
            Self::Register0 => 0,
            Self::Register1 => 1,
            Self::Register2 => 2,
            Self::RhsOrRegisterFile => 3,
            Self::Accumulator => 4,
        }
    }

    /// Name the recovered diagnostic strings give this operand port.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Register0 => "reg0",
            Self::Register1 => "reg1",
            Self::Register2 => "reg2",
            Self::RhsOrRegisterFile => "rhs_or_rf",
            Self::Accumulator => "acc",
        }
    }

    /// Whether this port's condition selects the source the port reads.
    ///
    /// The `rhs_or_rf` port carries two sources and its condition picks
    /// between them, following [`rhs_source_under`]. The four remaining
    /// ports each carry one source, so their conditions gate the operand
    /// that source delivers and leave the lane model of the four unread
    /// ports alone.
    pub const fn selects_the_port_source(self) -> bool {
        matches!(self, Self::RhsOrRegisterFile)
    }
}

impl Predicate {
    /// Predicate holding for every execution identifier, with the full mask.
    /// The established single-immediate configurations publish it on reg0.
    pub const OPEN: Self = Self {
        comparison: 1,
        execution_id: 0,
        execution_id_mask: 15,
    };

    /// Predicate the pinned configurations leave on the four unused ports.
    pub const CLOSED: Self = Self {
        comparison: 0,
        execution_id: 0,
        execution_id_mask: 0,
    };

    /// Outcome of this predicate for one running execution identifier.
    /// The four-bit comparison reads the whole identifier, so a port with a
    /// zero mask keeps the same outcome as a port with a full mask.
    pub fn holds(self, execution_id: u8) -> Result<bool> {
        if self.execution_id >= 16 || self.execution_id_mask >= 16 {
            return Err(Error::Invalid("RNGD vector predicate field out of range"));
        }
        Ok(Comparison::from_code(self.comparison)?
            .holds(execution_id, self.execution_id))
    }
}

/// Complete `VectorUnitOpMode` word: the operation mode, the argument
/// selection and the five operand predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OperationWord {
    /// Four-bit operation mode the unit runs.
    pub op_mode: u8,
    /// Four-bit argument selection the unit applies to its operands.
    pub arg_mode: u8,
    /// Predicate on each of the five operand ports, in field order.
    pub predicates: [Predicate; 5],
}

impl OperationWord {
    /// Word shape the established single-immediate operations publish: the
    /// selected operation mode, argument selection zero, an open reg0
    /// predicate and closed predicates on the four remaining ports.
    pub const fn immediate(op_mode: u8) -> Self {
        Self {
            op_mode,
            arg_mode: 0,
            predicates: [
                Predicate::OPEN,
                Predicate::CLOSED,
                Predicate::CLOSED,
                Predicate::CLOSED,
                Predicate::CLOSED,
            ],
        }
    }

    /// Replace the predicate on one operand port.
    pub fn with(mut self, target: PredicateTarget, predicate: Predicate) -> Self {
        self.predicates[target.slot()] = predicate;
        self
    }

    /// Predicate this word carries on one operand port.
    pub const fn predicate(&self, target: PredicateTarget) -> Predicate {
        self.predicates[target.slot()]
    }

    /// Source the `rhs_or_rf` port reads while one execution identifier
    /// runs.
    ///
    /// The port's own condition selects the source, following
    /// [`rhs_source_under`], so a word whose condition fails reads the
    /// unit's immediate slot and a word whose condition holds reads the
    /// vector register file.
    pub fn rhs_source(&self, execution_id: u8) -> Result<RhsSource> {
        Ok(rhs_source_under(
            self.predicate(PredicateTarget::RhsOrRegisterFile)
                .holds(execution_id)?,
        ))
    }

    /// Whether the `rhs_or_rf` port reads the vector register file while one
    /// execution identifier runs.
    ///
    /// The vector register file arrives through its own load command and
    /// carries the access window the operand validator accepts, so a program
    /// reading it names state that command publishes.
    pub fn reads_the_vector_register_file(
        &self,
        execution_id: u8,
    ) -> Result<bool> {
        Ok(!self.rhs_source(execution_id)?.published_by_a_unit_task())
    }

    /// Pack the operation mode, argument selection and five predicates.
    /// Reserved bits stay zero, and each field range is checked first.
    pub fn encode(self) -> Result<[u8; 8]> {
        if self.op_mode >= 16 || self.arg_mode >= 16 {
            return Err(Error::Invalid("RNGD vector mode nibble out of range"));
        }
        let mut word = [0_u8; 8];
        word[0] = self.op_mode | (self.arg_mode << 4);
        for (target, predicate) in
            PredicateTarget::ALL.into_iter().zip(self.predicates)
        {
            predicate.apply(target, &mut word)?;
        }
        Ok(word)
    }
}

/// Accumulator indexer proceed rule inside the reduce-mode word.
/// The recovered formatter names code 0 `MatchedOnly` and code 1 `Always`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexerProceed {
    /// Rule the recovered formatter names `MatchedOnly`, field value 0.
    MatchedOnly,
    /// Rule the recovered formatter names `Always`, field value 1.
    Always,
}

impl IndexerProceed {
    /// Every encodable proceed rule, in code order.
    pub const ALL: [Self; 2] = [Self::MatchedOnly, Self::Always];

    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::MatchedOnly => 0,
            Self::Always => 1,
        }
    }
}

/// Accumulator indexer configuration the reduce-mode word carries: the
/// proceed rule at bit 12 and the eight-bit base index at bit 40.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccumulatorIndexer {
    /// Rule deciding when the indexer advances.
    pub proceed: IndexerProceed,
    /// Eight-bit base index the accumulator starts from.
    pub base: u8,
}

impl AccumulatorIndexer {
    /// Arithmetic-block offset of the reduce-mode word holding these fields.
    pub const REDUCE_MODE_OFFSET: usize = 0x180;

    /// Patch bit 12 and bits 40 through 47, preserving every other field of
    /// the reduce-mode word, including data path, rows, depth, accumulation
    /// mode, rounding, row operations and accumulation limit.
    pub fn apply(self, word: &mut [u8; 8]) {
        let mask = (1_u64 << 12) | (0xff_u64 << 40);
        let value = (u64::from(self.proceed.code()) << 12)
            | (u64::from(self.base) << 40);
        *word = ((u64::from_le_bytes(*word) & !mask) | value).to_le_bytes();
    }
}
