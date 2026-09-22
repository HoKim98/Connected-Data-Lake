//! Direct FP32 vector operations on the native floating-point cluster.
//! This schedule produces four valid FP32 elements per 32-byte DMA packet.
use super::{arithmetic::IntegerScalar, dot, task, vector};
use crate::{Error, Result};

/// Bytes an emitted four-element FP32 task occupies, matching the pinned
/// native task length.
pub const TASK_BYTES: usize = 2816;

/// Arithmetic the FP cluster performs on one operand stream. Each variant
/// names the unit offset, the cluster route code and the mode nibble the
/// pinned native experiments establish for that operation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Operation {
    /// Add an immediate on the FMA unit at offset 0x110, mode 1.
    Add(f32),
    /// Add an immediate on the clip add unit at offset 0x1d0, mode 3.
    ClipAdd(f32),
    /// Subtract an immediate on the FMA unit at offset 0x110, mode 2.
    Subtract(f32),
    /// Multiply by an immediate on multiply unit 0 at offset 0x150, mode
    /// 1.
    Multiply(f32),
    /// Multiply by an immediate on multiply unit 1 at offset 0x168, mode
    /// 1.
    MultiplySecond(f32),
    /// Multiply by an immediate on the FMA unit at offset 0x110, mode 3.
    MultiplyOnFma(f32),
    /// Divide by an immediate on the multi-function unit at offset 0x130,
    /// mode 1.
    Divide(f32),
    /// Take the minimum with an immediate on the clip min unit at offset
    /// 0x200, mode 3.
    Minimum(f32),
    /// Take the maximum with an immediate on the clip max unit at offset
    /// 0x1e8, mode 3. A zero immediate yields the rectified linear unit
    /// inside the FP cluster.
    Maximum(f32),
    /// Multiply by a multiplier and add a bias on the FMA unit at offset
    /// 0x110, mode 4.
    MultiplyAdd { multiplier: f32, bias: f32 },
    /// Square root on the multi-function unit at offset 0x130, mode 2.
    Sqrt,
    /// Exponential on the exponential unit at offset 0x148, mode 1.
    Exp,
    /// Exponential of the negated operand on the exponential unit at
    /// offset 0x148, mode 2.
    NegExp,
    /// Hyperbolic tangent on the multi-function unit at offset 0x130,
    /// mode 5.
    Tanh,
    /// Logistic sigmoid on the multi-function unit at offset 0x130, mode
    /// 6.
    Sigmoid,
    /// Error function on the multi-function unit at offset 0x130, mode 7.
    Erf,
    /// Natural logarithm on the multi-function unit at offset 0x130, mode
    /// 8.
    Log,
    /// Sine on the multi-function unit at offset 0x130, mode 9.
    Sin,
    /// Cosine on the multi-function unit at offset 0x130, mode 10.
    Cos,
}

impl Operation {
    fn encoding(self) -> (usize, u64, u32, u8, f32) {
        match self {
            Self::Add(v) => (0x110, 1, 0, 1, v),
            Self::ClipAdd(v) => (0x1d0, 1, 0, 3, v),
            Self::Subtract(v) => (0x110, 1, 0, 2, v),
            Self::Multiply(v) => (0x150, 4, 12, 1, v),
            Self::MultiplySecond(v) => (0x168, 5, 16, 1, v),
            Self::MultiplyOnFma(v) => (0x110, 1, 0, 3, v),
            Self::Divide(v) => (0x130, 2, 4, 1, v),
            Self::Minimum(v) => (0x200, 3, 8, 3, v),
            Self::Maximum(v) => (0x1e8, 2, 4, 3, v),
            Self::MultiplyAdd { multiplier, .. } => {
                (0x110, 1, 0, 4, multiplier)
            }
            Self::Sqrt => (0x130, 2, 4, 2, 0.0),
            Self::Exp => (0x148, 3, 8, 1, 0.0),
            Self::NegExp => (0x148, 3, 8, 2, 0.0),
            Self::Tanh => (0x130, 2, 4, 5, 0.0),
            Self::Sigmoid => (0x130, 2, 4, 6, 0.0),
            Self::Erf => (0x130, 2, 4, 7, 0.0),
            Self::Log => (0x130, 2, 4, 8, 0.0),
            Self::Sin => (0x130, 2, 4, 9, 0.0),
            Self::Cos => (0x130, 2, 4, 10, 0.0),
        }
    }
}

/// Read four FP32 values from the first 16 bytes of a 32-byte input window.
/// Write four FP32 values to the first 16 bytes of a 32-byte output window.
/// The other output bytes are unspecified. No CPU floating-point code runs
/// on the device: ARM only submits DMA/SFR/EXEC and waits for completion.
/// Windows must be accessible, disjoint and exclusively owned as in `dot`.
pub fn task_4(
    source: u64,
    destination: u64,
    operation: Operation,
) -> Result<[u8; TASK_BYTES]> {
    dot::validate_windows(&[(source, 32), (destination, 32)])?;
    let (offset, route, shift, mode, immediate) = operation.encoding();
    if !immediate.is_finite() {
        return Err(Error::Invalid("nonfinite FP immediate"));
    }
    let mut code =
        task::integer_scalar_8(source, destination, IntegerScalar::Add(0))?;
    let mut ar = vector::arithmetic_defaults();
    let (cluster, io_shift, input) = if offset >= 0x1c8 {
        (0x1c8, 12, 4_u64)
    } else {
        (0x108, 20, 6_u64)
    };
    ar[cluster..cluster + 8].copy_from_slice(
        &((route << io_shift) | (input << shift)).to_le_bytes(),
    );
    let mut word = [0; 8];
    word[0] = mode;
    vector::Predicate {
        comparison: 1,
        execution_id: 0,
        execution_id_mask: 15,
    }
    .apply(vector::PredicateTarget::Register0, &mut word)?;
    ar[offset..offset + 8].copy_from_slice(&word);
    if offset != 0x148 {
        ar[offset + 8..offset + 12].copy_from_slice(&immediate.to_le_bytes());
    }
    if let Operation::MultiplyAdd { bias, .. } = operation {
        if !bias.is_finite() {
            return Err(Error::Invalid("nonfinite FP bias"));
        }
        ar[offset + 20..offset + 24].copy_from_slice(&bias.to_le_bytes());
    }
    code[1024 + 0x230..2344].copy_from_slice(&ar);
    Ok(code)
}

/// Binary operation using the first FP32 word in a device-resident RHS
/// window as a scalar operand. The RHS is loaded into an immediate SFR slot
/// by integer ARM load/store instructions; the NPU performs the arithmetic.
/// RHS may alias source, but must be 32-byte aligned and distinct from output.
/// Only binary operations are accepted; their immediate
/// value is replaced at execution time. All four inputs share this operand.
pub fn scalar_rhs_task(
    source: u64,
    rhs: u64,
    destination: u64,
    operation: Operation,
) -> Result<[u8; TASK_BYTES]> {
    if rhs & 31 != 0 || rhs.checked_add(32).is_none() || rhs == destination {
        return Err(Error::Invalid("invalid FP RHS window"));
    }
    if !matches!(
        operation,
        Operation::Add(_)
            | Operation::ClipAdd(_)
            | Operation::Subtract(_)
            | Operation::Multiply(_)
            | Operation::MultiplySecond(_)
            | Operation::MultiplyOnFma(_)
            | Operation::Divide(_)
            | Operation::Minimum(_)
            | Operation::Maximum(_)
    ) {
        return Err(Error::Invalid("operation has no scalar RHS"));
    }
    let mut code = task_4(source, destination, operation)?;
    let (offset, _, _, _, _) = operation.encoding();
    let sfr = 0x230 + offset + 8;
    let mut words = [0_u32; 10];
    for (i, word) in words[..4].iter_mut().enumerate() {
        let index = u32::try_from(i)
            .map_err(|_| Error::Invalid("RHS halfword index"))?;
        let half = u32::try_from((rhs >> (index * 16)) & 65535)
            .map_err(|_| Error::Invalid("RHS halfword value"))?;
        *word = (if index == 0 {
            0xd2800011
        } else {
            0xf2800011 | (index << 21)
        }) | (half << 5);
    }
    let sfr_word =
        u32::try_from(sfr / 4).map_err(|_| Error::Invalid("SFR word index"))?;
    words[4..].copy_from_slice(&[
        0xd5087631,
        0xd5033f9f,
        0xb9400227,
        0xb90003e7 | (sfr_word << 10),
        0x910003e3,
        0x14000000 | ((0x40_i32 - 0x964) / 4).cast_unsigned() & 0x03ffffff,
    ]);
    code[0x3c..0x40].copy_from_slice(
        &(0x14000000_u32 | ((0x940 - 0x3c) / 4)).to_le_bytes(),
    );
    for (out, word) in code[0x940..0x968]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(words)
    {
        out.copy_from_slice(&word.to_le_bytes());
    }
    Ok(code)
}

/// Bit position where the operation word's mode field begins. The pinned
/// `VectorUnitOpMode` layout at formatter `0x6c8af50` places `op_mode` at
/// bits 0 through 3 of the eight-byte word.
pub const NONLINEAR_MODE_SHIFT: u32 = 0;

/// Width in bits of the operation word's mode field, from the same pinned
/// layout: `op_mode` covers four bits and `arg_mode` takes bits 4 through 7.
pub const NONLINEAR_MODE_BITS: u32 = 4;

/// Bit position of the operation word's argument mode field. Every emitted
/// nonlinear task holds `arg_mode` at zero, so the mode field alone selects
/// the function and the sweep space stays [`NONLINEAR_MODE_VALUES`] wide per
/// unit.
pub const ARGUMENT_MODE_SHIFT: u32 = 4;

/// Count of mode values the operation word's four-bit mode field encodes.
/// Four bits give sixteen values, which bounds the nonlinear mode space of
/// each unit exactly.
pub const NONLINEAR_MODE_VALUES: u8 = 1 << NONLINEAR_MODE_BITS;

/// Predicate bits every emitted nonlinear operation word carries: comparison
/// code 1 at bit 8 and register 0 execution mask 15 at bits 28 through 31.
pub const NONLINEAR_PREDICATE_WORD: u32 = 0xf000_0100;

/// The two FP cluster units that evaluate a nonlinear function of one
/// operand. Each unit owns an eight-byte operation word whose low nibble
/// selects the function, and each publishes its result through the cluster
/// output selector at bit 20 of the cluster source word.
///
/// The pinned cluster source layout at formatter `0x6c79fc0` names six
/// three-bit fields, FMA, FPU, Exp, Multiply 0, Multiply 1 and cluster I/O,
/// with route codes 1 through 5 for the five units and code 6 for cluster
/// input. Of those five units the multi-function unit and the exponential
/// unit evaluate a function of a single operand, so they carry the whole
/// nonlinear mode space. The `fp_div` slot the arithmetic formatter at
/// `0x6ca4d00` names sits at arithmetic offset `0x1a8` and holds no route
/// code in the cluster source word, which keeps it outside the cluster
/// circuit this schedule drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonlinearUnit {
    /// Multi-function unit at arithmetic offset 0x130 with route code 2.
    /// The pinned sweep names its divide, square root, tanh, sigmoid, error
    /// function, logarithm, sine and cosine modes.
    Fpu,
    /// Exponential unit at arithmetic offset 0x148 with route code 3. The
    /// pinned sweep names its exponential and negated-exponential modes.
    Exponential,
}

impl NonlinearUnit {
    /// Offset of this unit's operation word inside the arithmetic block.
    pub const fn offset(self) -> usize {
        match self {
            Self::Fpu => 0x130,
            Self::Exponential => 0x148,
        }
    }

    /// Route code that selects this unit as the cluster output source.
    pub const fn route(self) -> u64 {
        match self {
            Self::Fpu => 2,
            Self::Exponential => 3,
        }
    }

    /// Bit position of this unit's own source selector in the cluster word.
    pub const fn source_shift(self) -> u32 {
        match self {
            Self::Fpu => 4,
            Self::Exponential => 8,
        }
    }

    /// Stable identifier for this unit in evidence rows.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fpu => "fpu",
            Self::Exponential => "exp",
        }
    }

    /// Operation word the emitted task carries for a mode nibble. The
    /// predicate fields contribute [`NONLINEAR_PREDICATE_WORD`] and the
    /// nibble occupies the mode field at bits 0 through 3, which leaves the
    /// argument mode field at bits 4 through 7 clear.
    pub fn operation_word(self, mode: u8) -> u32 {
        let field = u32::from(mode) & ((1 << NONLINEAR_MODE_BITS) - 1);
        NONLINEAR_PREDICATE_WORD | (field << NONLINEAR_MODE_SHIFT)
    }
}

/// Emit a four-element FP32 task that routes the cluster through one
/// nonlinear unit with a chosen mode nibble.
///
/// This exposes the whole mode field, including the values the vendor mode
/// conversion table leaves out, so a single hardware sweep establishes which
/// nibbles the controller retires and which function each retired nibble
/// evaluates. Window requirements match `task_4`: both windows hold 32 bytes,
/// stay 32-byte aligned, stay disjoint and belong to the caller. The first 16
/// destination bytes hold the four results. The immediate reaches the
/// multi-function unit's operand slot at offset +8 and stays clear of the
/// exponential unit, which carries only its operation word.
pub fn nonlinear_task_4(
    source: u64,
    destination: u64,
    unit: NonlinearUnit,
    mode: u8,
    immediate: f32,
) -> Result<[u8; TASK_BYTES]> {
    if mode >= NONLINEAR_MODE_VALUES {
        return Err(Error::Invalid("nonlinear mode exceeds four bits"));
    }
    if !immediate.is_finite() {
        return Err(Error::Invalid("nonfinite FP immediate"));
    }
    dot::validate_windows(&[(source, 32), (destination, 32)])?;
    let offset = unit.offset();
    let mut code =
        task::integer_scalar_8(source, destination, IntegerScalar::Add(0))?;
    let mut ar = vector::arithmetic_defaults();
    let sources =
        (unit.route() << 20) | (6_u64 << unit.source_shift());
    ar[0x108..0x110].copy_from_slice(&sources.to_le_bytes());
    let mut word = [0_u8; 8];
    word[0] = mode;
    vector::Predicate {
        comparison: 1,
        execution_id: 0,
        execution_id_mask: 15,
    }
    .apply(vector::PredicateTarget::Register0, &mut word)?;
    ar[offset..offset + 8].copy_from_slice(&word);
    if matches!(unit, NonlinearUnit::Fpu) {
        ar[offset + 8..offset + 12].copy_from_slice(&immediate.to_le_bytes());
    }
    code[1024 + 0x230..2344].copy_from_slice(&ar);
    Ok(code)
}
