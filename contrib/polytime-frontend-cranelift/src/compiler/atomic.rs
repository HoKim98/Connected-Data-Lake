//! The closed compiler atomic-instruction namespace.
//!
//! Cranelift's interchange backend selects zero atomic instructions, so the
//! compiler rewrites every atomic of a function into a call of a closed
//! helper and defines each helper from encoded bytes: one PolyASM atomic row
//! and a return. The opcode of each operation-and-spelling pair is the row
//! `polyasm-format` declares for it, read off the registry's own access
//! declarations, so the pairing has one statement.

use ::alloc::{format, string::String, vec, vec::Vec};
use ::cranelift_codegen_rustc::{
    cursor::{Cursor, FuncCursor},
    ir::{
        AbiParam, AtomicRmwOp, Endianness, FuncRef, Function, Inst,
        InstBuilder, InstructionData, MemFlagsData, Opcode, Signature, Type,
        Value, types,
    },
    isa::CallConv,
};
use ::polyasm::object::vocabulary::{
    INTERCHANGE_ESCAPE, interchange_byte, interchange_escape_payload,
};
use ::polyasm_format::executable::{
    AtomicOperation, AtomicSpelling, Opcode as WireOpcode,
};

use crate::consts::compiler::{
    ATOMIC_ARGUMENTS, ATOMIC_OPERATION_NAMES, ATOMIC_SPELLING_NAMES,
    CLOSED_ATOMIC_PREFIX, CLOSED_FENCE_SUFFIX, MAX_ATOMIC_BITS,
};

/// One closed helper whose whole body is a single PolyASM atomic instruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClosedAtomic {
    /// One atomic memory access.
    Access(AtomicOperation, AtomicSpelling),
    /// The atomic fence.
    Fence,
}

impl ClosedAtomic {
    /// Answers the reserved symbol this helper is defined under.
    pub fn name(self) -> String {
        match self {
            Self::Access(operation, spelling) => format!(
                "{CLOSED_ATOMIC_PREFIX}{}_{}",
                operation_name(operation),
                spelling_name(spelling)
            ),
            Self::Fence => {
                format!("{CLOSED_ATOMIC_PREFIX}{CLOSED_FENCE_SUFFIX}")
            }
        }
    }

    /// Answers the helper one reserved symbol names, or `None` for a symbol
    /// outside the namespace.
    pub fn named(name: &str) -> Option<Self> {
        let suffix = name.strip_prefix(CLOSED_ATOMIC_PREFIX)?;
        if suffix == CLOSED_FENCE_SUFFIX {
            return Some(Self::Fence);
        }
        let (operation, spelling) = suffix.rsplit_once('_')?;
        Some(Self::Access(
            named_operation(operation)?,
            named_spelling(spelling)?,
        ))
    }

    /// Answers the PolyASM row this helper's one instruction is.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the registry declares zero rows for the pair.
    pub fn opcode(self) -> Result<WireOpcode, String> {
        let (operation, spelling) = match self {
            Self::Access(operation, spelling) => (operation, spelling),
            Self::Fence => return Ok(WireOpcode::AtomicFence),
        };
        WireOpcode::EVERY
            .into_iter()
            .find(|opcode| {
                AtomicOperation::from_opcode(*opcode) == Some(operation)
                    && AtomicSpelling::from_opcode(*opcode) == Some(spelling)
            })
            .ok_or_else(|| {
                format!(
                    "the PolyASM registry declares zero atomic rows for {operation:?} at {spelling:?}"
                )
            })
    }

    /// Assembles this helper's whole body as interchange instruction bytes.
    ///
    /// The body is one PolyASM atomic and a return, and every Cranelift
    /// graph lacks a spelling for the first of those, so the compiler emits
    /// the bytes itself, in the input ISA's escape encoding: the body
    /// reaches the image through the same buffer every Cranelift-compiled
    /// function does, and the reframe takes it apart with the same walk.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the registry declares zero rows for the pair.
    pub fn body(self) -> Result<Vec<u8>, String> {
        let opcode = self.opcode()?;
        let operands = match self {
            Self::Fence => Vec::new(),
            Self::Access(operation, _) => access_operands(operation),
        };
        let payload = interchange_escape_payload(opcode).ok_or_else(|| {
            format!("{opcode:?} lies outside the interchange's escaped space")
        })?;
        let ret = interchange_byte(WireOpcode::Ret).ok_or_else(|| {
            String::from("`ret` lies outside the interchange's one-byte space")
        })?;
        let mut code = Vec::with_capacity(4 + operands.len());
        code.push(INTERCHANGE_ESCAPE);
        code.extend_from_slice(&payload.to_le_bytes());
        code.extend_from_slice(&operands);
        code.push(ret);
        Ok(code)
    }

    /// Answers the signature this helper is declared and called with.
    pub fn signature(self, call_conv: CallConv, pointer: Type) -> Signature {
        let mut signature = Signature::new(call_conv);
        let (operation, spelling) = match self {
            Self::Access(operation, spelling) => (operation, spelling),
            Self::Fence => return signature,
        };
        let value = accessed_type(spelling);
        match operation {
            AtomicOperation::CompareAndSwap => {
                signature.params.push(AbiParam::new(value));
                signature.params.push(AbiParam::new(pointer));
                signature.params.push(AbiParam::new(value));
            }
            AtomicOperation::Load => {
                signature.params.push(AbiParam::new(pointer));
            }
            _ => {
                signature.params.push(AbiParam::new(pointer));
                signature.params.push(AbiParam::new(value));
            }
        }
        if operation != AtomicOperation::Store {
            signature.returns.push(AbiParam::new(value));
        }
        signature
    }
}

/// Names the closed atomic of every Cranelift atomic, in layout order.
///
/// Selection sees zero atomics, so a width outside the namespace is reported
/// here in place of reaching the selector's capability miss.
///
/// # Errors
///
/// Answers `Err` for an atomic wider than the widest PolyASM atomic.
pub fn sites(function: &Function) -> Result<Vec<(Inst, ClosedAtomic)>, String> {
    function
        .layout
        .blocks()
        .flat_map(|block| function.layout.block_insts(block))
        .filter_map(|inst| Some((inst, closed_atomic(function, inst)?)))
        .map(|(inst, atomic)| Ok((inst, atomic?)))
        .collect()
}

/// Replaces one atomic instruction with a call of its closed helper.
///
/// # Panics
///
/// Panics for an instruction [`sites`] names zero helpers for.
pub fn call(function: &mut Function, inst: Inst, callee: FuncRef) {
    let arguments: Vec<Value> = match function.dfg.insts[inst] {
        InstructionData::AtomicCas { args, .. } => {
            vec![args[1], args[0], args[2]]
        }
        InstructionData::AtomicRmw { args, .. } => vec![args[0], args[1]],
        InstructionData::LoadNoOffset { arg, .. } => vec![arg],
        InstructionData::StoreNoOffset { args, .. } => vec![args[1], args[0]],
        InstructionData::NullAry { .. } => Vec::new(),
        // `sites` names exactly the five shapes above, and skipping one here
        // would leave an atomic in the graph for selection to miss.
        data => panic!(
            "the closed atomic rewrite calls zero helpers for a {} instruction",
            data.opcode()
        ),
    };
    let mut cursor = FuncCursor::new(function).at_inst(inst);
    cursor.use_srcloc(inst);
    let call = cursor.ins().call(callee, &arguments);
    function.dfg.replace_with_aliases(inst, call);
    function.layout.remove_inst(inst);
}

fn operation_name(operation: AtomicOperation) -> &'static str {
    ATOMIC_OPERATION_NAMES
        .iter()
        .find_map(|(named, name)| (*named == operation).then_some(*name))
        .unwrap_or_default()
}

fn named_operation(name: &str) -> Option<AtomicOperation> {
    ATOMIC_OPERATION_NAMES
        .iter()
        .find_map(|(operation, named)| (*named == name).then_some(*operation))
}

fn spelling_name(spelling: AtomicSpelling) -> &'static str {
    ATOMIC_SPELLING_NAMES
        .iter()
        .find_map(|(named, name)| (*named == spelling).then_some(*name))
        .unwrap_or_default()
}

fn named_spelling(name: &str) -> Option<AtomicSpelling> {
    ATOMIC_SPELLING_NAMES
        .iter()
        .find_map(|(spelling, named)| (*named == name).then_some(*spelling))
}

/// Spells one atomic access's operands in the order the executable ISA
/// reads.
///
/// A destination register where the operation names one, then the base
/// register and a signed thirty-two-bit displacement, then a source register
/// where the operation names one. The operation itself answers whether each
/// of the two optional registers is present, so the emitted length is the
/// one the decoder computes from the same two answers.
fn access_operands(operation: AtomicOperation) -> Vec<u8> {
    // A compare-and-swap takes its expected value first, because that operand
    // is also its destination, so its address arrives one register later and
    // its replacement value one later still. Every other shape is handed its
    // address first.
    let (base, source) = match operation {
        AtomicOperation::CompareAndSwap => {
            (ATOMIC_ARGUMENTS[1], ATOMIC_ARGUMENTS[2])
        }
        _ => (ATOMIC_ARGUMENTS[0], ATOMIC_ARGUMENTS[1]),
    };
    let mut operands = Vec::with_capacity(7);
    if operation != AtomicOperation::Store {
        operands.push(ATOMIC_ARGUMENTS[0]);
    }
    operands.push(base);
    // A helper accesses exactly the address it was handed, so it displaces by
    // zero; the displacement is still spelled because the operand schema
    // carries it whatever its value.
    operands.extend_from_slice(&0_i32.to_le_bytes());
    if operation != AtomicOperation::Load {
        operands.push(source);
    }
    operands
}

fn accessed_type(spelling: AtomicSpelling) -> Type {
    match spelling.bytes() {
        1 => types::I8,
        2 => types::I16,
        4 => types::I32,
        _ => types::I64,
    }
}

fn closed_atomic(
    function: &Function,
    inst: Inst,
) -> Option<Result<ClosedAtomic, String>> {
    let (flags, operation) = match function.dfg.insts[inst] {
        InstructionData::AtomicCas { flags, .. } => {
            (flags, AtomicOperation::CompareAndSwap)
        }
        InstructionData::AtomicRmw { flags, op, .. } => (flags, updated(op)),
        InstructionData::LoadNoOffset {
            flags,
            opcode: Opcode::AtomicLoad,
            ..
        } => (flags, AtomicOperation::Load),
        InstructionData::StoreNoOffset {
            flags,
            opcode: Opcode::AtomicStore,
            ..
        } => (flags, AtomicOperation::Store),
        InstructionData::NullAry {
            opcode: Opcode::Fence,
            ..
        } => {
            return Some(Ok(ClosedAtomic::Fence));
        }
        _ => return None,
    };
    // A store alone leaves its accessed value unnamed by a result, and every
    // other atomic returns exactly the value it accessed.
    let ty = match operation {
        AtomicOperation::Store => {
            function.dfg.value_type(function.dfg.inst_args(inst)[0])
        }
        _ => function.dfg.value_type(function.dfg.first_result(inst)),
    };
    Some(match spelling(ty, function.dfg.mem_flags[flags]) {
        Some(spelling) => Ok(ClosedAtomic::Access(operation, spelling)),
        None => Err(format!(
            "PolyASM spells zero {ty} atomics; the widest atomic is {MAX_ATOMIC_BITS} bits"
        )),
    })
}

fn spelling(ty: Type, flags: MemFlagsData) -> Option<AtomicSpelling> {
    // A `.poly` image stores every wide value little-endian, so an access
    // that leaves the byte order open selects the little-endian instruction
    // and an explicitly big-endian one alone selects the big-endian one.
    match (ty, flags.endianness(Endianness::Little)) {
        (types::I8, _) => Some(AtomicSpelling::I8),
        (types::I16, Endianness::Big) => Some(AtomicSpelling::I16Big),
        (types::I16, Endianness::Little) => Some(AtomicSpelling::I16Little),
        (types::I32, Endianness::Big) => Some(AtomicSpelling::I32Big),
        (types::I32, Endianness::Little) => Some(AtomicSpelling::I32Little),
        (types::I64, Endianness::Big) => Some(AtomicSpelling::I64Big),
        (types::I64, Endianness::Little) => Some(AtomicSpelling::I64Little),
        _ => None,
    }
}

const fn updated(op: AtomicRmwOp) -> AtomicOperation {
    match op {
        AtomicRmwOp::Add => AtomicOperation::Add,
        AtomicRmwOp::And => AtomicOperation::And,
        AtomicRmwOp::Nand => AtomicOperation::Nand,
        AtomicRmwOp::Or => AtomicOperation::Or,
        AtomicRmwOp::Smax => AtomicOperation::SignedMax,
        AtomicRmwOp::Smin => AtomicOperation::SignedMin,
        AtomicRmwOp::Sub => AtomicOperation::Sub,
        AtomicRmwOp::Umax => AtomicOperation::UnsignedMax,
        AtomicRmwOp::Umin => AtomicOperation::UnsignedMin,
        AtomicRmwOp::Xchg => AtomicOperation::Exchange,
        AtomicRmwOp::Xor => AtomicOperation::Xor,
    }
}
