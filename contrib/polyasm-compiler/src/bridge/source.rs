use cranelift_codegen::ir::SourceLoc;

use crate::{
    error::{Error, ErrorKind, Result},
    graph::Instruction,
};

macro_rules! aot_source_kinds {
    ($($kind:ident = $tag:literal),+ $(,)?) => {
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        /// Internal canonical-AOT identity packed into Cranelift source locations.
        /// This is deliberately unrelated to the bytecode PC and debug-source map.
        pub(crate) enum AotSourceKind {
            $($kind = $tag),+
        }

        impl AotSourceKind {
            const fn from_tag(tag: u32) -> Option<Self> {
                match tag {
                    $($tag => Some(Self::$kind),)+
                    _ => None,
                }
            }
        }
    };
}

aot_source_kinds! {
    Nop = 1,
    Const = 2,
    Move = 3,
    Unary = 4,
    Binary = 5,
    Compare = 6,
    Select = 7,
    Load = 8,
    Store = 9,
    Atomic = 10,
    Call = 11,
    Syscall = 12,
    MemoryGrow = 13,
    MemorySize = 14,
    HeapAlloc = 15,
    Terminator = 16,
}

const AOT_BLOCK_BITS: u32 = 13;
const AOT_INSTRUCTION_BITS: u32 = 14;
const AOT_INSTRUCTION_MASK: u32 = (1 << AOT_INSTRUCTION_BITS) - 1;
const AOT_BLOCK_MASK: u32 = (1 << AOT_BLOCK_BITS) - 1;

pub(crate) fn decode_aot_source_loc(
    source: SourceLoc,
) -> Option<(AotSourceKind, u32, u32)> {
    if source.is_default() {
        return None;
    }
    let bits = source.bits();
    let kind = AotSourceKind::from_tag(
        bits >> (AOT_BLOCK_BITS + AOT_INSTRUCTION_BITS),
    )?;
    Some((
        kind,
        (bits >> AOT_INSTRUCTION_BITS) & AOT_BLOCK_MASK,
        bits & AOT_INSTRUCTION_MASK,
    ))
}

pub(super) fn aot_source_loc(
    kind: AotSourceKind,
    block: usize,
    instruction: usize,
) -> Result<SourceLoc> {
    let block = u32::try_from(block)
        .ok()
        .filter(|&block| block <= AOT_BLOCK_MASK)
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    let instruction = u32::try_from(instruction)
        .ok()
        .filter(|&instruction| instruction <= AOT_INSTRUCTION_MASK)
        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
    Ok(SourceLoc::new(
        ((kind as u32) << (AOT_BLOCK_BITS + AOT_INSTRUCTION_BITS))
            | (block << AOT_INSTRUCTION_BITS)
            | instruction,
    ))
}

pub(super) const fn aot_instruction_kind(
    instruction: &Instruction,
) -> AotSourceKind {
    match instruction {
        Instruction::Nop => AotSourceKind::Nop,
        Instruction::Const { .. } => AotSourceKind::Const,
        Instruction::Move { .. } => AotSourceKind::Move,
        Instruction::Unary { .. } => AotSourceKind::Unary,
        Instruction::Binary { .. } => AotSourceKind::Binary,
        Instruction::Compare { .. } => AotSourceKind::Compare,
        Instruction::Select { .. } => AotSourceKind::Select,
        Instruction::Load { .. } => AotSourceKind::Load,
        Instruction::Store { .. } => AotSourceKind::Store,
        Instruction::Atomic { .. } => AotSourceKind::Atomic,
        Instruction::Call { .. } => AotSourceKind::Call,
        Instruction::Syscall { .. } => AotSourceKind::Syscall,
        Instruction::MemoryGrow { .. } => AotSourceKind::MemoryGrow,
        Instruction::MemorySize { .. } => AotSourceKind::MemorySize,
        Instruction::HeapAlloc { .. } => AotSourceKind::HeapAlloc,
    }
}
