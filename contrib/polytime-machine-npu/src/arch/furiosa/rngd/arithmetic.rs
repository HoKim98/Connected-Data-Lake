//! Single-packet integer vector arithmetic recovered from shipped RNGD tasks.
use super::{copy, vector};

/// Single-packet integer operation one shipped RNGD task carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegerScalar {
    /// Wrapping addition of an immediate.
    Add(i32),
    /// Wrapping multiplication by an immediate.
    Multiply(i32),
    /// Multiply, then add, without an intermediate SRAM or host transfer.
    Affine {
        /// Immediate the multiply unit applies first.
        multiplier: i32,
        /// Immediate the add unit applies to the product.
        bias: i32,
    },
}

/// Encode eight i32 elements with immediate operands. Native fixtures
/// establish add/multiply by two and `2x + 2`, including 32-bit wraparound
/// at signed boundaries. Other execution modes remain unverified.
/// SRAM ownership and alignment are as for `copy::configuration_32`.
pub fn configuration_8(
    source: u32,
    destination: u32,
    operation: IntegerScalar,
) -> crate::Result<[u8; 1320]> {
    use vector::{FxpRoute::*, RouteSource::*};
    let mut map = [0; 1320];
    map[..352].copy_from_slice(&copy::configuration_32(source, destination)?);
    map[0x80] = 10;
    map[0x160..0x162].copy_from_slice(
        &vector::RouteSources {
            ve_data_io: FromVau,
            gacc_out: Null,
            reduce_unit: Null,
            arith_unit: FromDataPath,
        }
        .encode(),
    );
    map[0x164] = 255;
    map[0x1c8..0x1d0].copy_from_slice(&0x50000_u64.to_le_bytes());
    let mut arithmetic = vector::arithmetic_defaults();
    let mut word = [0; 8];
    let mut routes = [0; 3];
    let (offset, immediate) = match operation {
        IntegerScalar::Add(value) => {
            vector::FxpAddMode::Add.apply(&mut word);
            vector::FxpClusterSources {
                add: ToClusterIo,
                lshift: Hang,
                mul: Hang,
                rshift: Hang,
                cluster_io: ToAdd,
            }
            .apply(&mut routes);
            (0xa8, value)
        }
        IntegerScalar::Affine { multiplier, bias } => {
            // Each field selects the source for the named unit. Native
            // asymmetric fixtures distinguish mul->add from add->mul.
            let multiply = configuration_8(
                source,
                destination,
                IntegerScalar::Multiply(multiplier),
            )?;
            arithmetic[0xd8..0xe8].copy_from_slice(&multiply[0x308..0x318]);
            vector::FxpAddMode::Add.apply(&mut word);
            vector::FxpClusterSources {
                add: ToMul,
                lshift: Hang,
                mul: ToClusterIo,
                rshift: Hang,
                cluster_io: ToAdd,
            }
            .apply(&mut routes);
            (0xa8, bias)
        }
        IntegerScalar::Multiply(value) => {
            vector::FxpMulMode::Integer.apply(&mut word);
            vector::FxpClusterSources {
                add: Hang,
                lshift: Hang,
                mul: ToClusterIo,
                rshift: Hang,
                cluster_io: ToMul,
            }
            .apply(&mut routes);
            (0xd8, value)
        }
    };
    vector::Predicate {
        comparison: 1,
        execution_id: 0,
        execution_id_mask: 15,
    }
    .apply(vector::PredicateTarget::Register0, &mut word)?;
    arithmetic[0xa0..0xa3].copy_from_slice(&routes);
    arithmetic[offset..offset + 8].copy_from_slice(&word);
    arithmetic[offset + 8..offset + 12]
        .copy_from_slice(&immediate.to_le_bytes());
    map[0x230..].copy_from_slice(&arithmetic);
    Ok(map)
}

/// Byte length of a single-unit vector task.
pub const UNIT_TASK_BYTES: usize = 2816;

/// One vector arithmetic program: the selected unit, its complete mode word,
/// its immediate operand and an optional reduce-mode word.
///
/// The unit reads the caller's 32-byte source window and writes the caller's
/// 32-byte destination window. Eight lanes carry i32 bit patterns and four
/// lanes carry f32 bit patterns, following the cluster the unit belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitProgram {
    /// Arithmetic unit the cluster route publishes on its port.
    pub unit: vector::VectorUnit,
    /// Complete `VectorUnitOpMode` word the unit receives.
    pub word: vector::OperationWord,
    /// Immediate operand at four bytes past the mode word.
    pub immediate: u32,
    /// Second immediate at twenty bytes past the mode word, used by the
    /// fused multiply-add mode of the floating-point add unit.
    pub bias: Option<u32>,
    /// Reduce-mode word at arithmetic offset `0x180`, carrying the
    /// accumulator indexer fields.
    pub reduce: Option<[u8; 8]>,
}

impl UnitProgram {
    /// Program running one unit with the pinned immediate word shape.
    pub const fn immediate(
        unit: vector::VectorUnit,
        op_mode: u8,
        immediate: u32,
    ) -> Self {
        Self {
            unit,
            word: vector::OperationWord::immediate(op_mode),
            immediate,
            bias: None,
            reduce: None,
        }
    }

    /// Arithmetic block this program publishes, starting from the pinned
    /// defaults. The selected cluster routes its unit to the cluster port,
    /// and the three remaining clusters keep their default route words.
    pub fn arithmetic(self) -> crate::Result<[u8; vector::ARITHMETIC_BYTES]> {
        let mut block = vector::arithmetic_defaults();
        let cluster = self.unit.cluster().route_offset();
        block[cluster..cluster + 8]
            .copy_from_slice(&self.unit.solo_route()?.to_le_bytes());
        let offset = self.unit.word_offset();
        block[offset..offset + 8].copy_from_slice(&self.word.encode()?);
        block[offset + 8..offset + 12]
            .copy_from_slice(&self.immediate.to_le_bytes());
        if let Some(bias) = self.bias {
            block[offset + 20..offset + 24]
                .copy_from_slice(&bias.to_le_bytes());
        }
        if let Some(reduce) = self.reduce {
            let reduce_offset = vector::AccumulatorIndexer::REDUCE_MODE_OFFSET;
            block[reduce_offset..reduce_offset + 8].copy_from_slice(&reduce);
        }
        Ok(block)
    }
}

/// Emit a task running one vector arithmetic unit over the caller's windows.
///
/// Shares `task::integer_scalar_8`'s firmware, memory, register ownership and
/// completion contract, and replaces the whole arithmetic block with the
/// program's own cluster route, mode word, immediate and reduce-mode word.
pub fn unit_task(
    source: u64,
    destination: u64,
    program: UnitProgram,
) -> crate::Result<[u8; UNIT_TASK_BYTES]> {
    let mut code =
        super::task::integer_scalar_8(source, destination, IntegerScalar::Add(0))?;
    let block = program.arithmetic()?;
    code[1024 + 0x230..1024 + 0x230 + vector::ARITHMETIC_BYTES]
        .copy_from_slice(&block);
    Ok(code)
}
