//! Retains each selected instruction's named operands for typed emission.
//!
//! Selection owns the registry's operand value. Finishing dispatches that value
//! through the same typed emitter used by directive emission. No register-slot
//! array or opcode-based semantic lowering sits between these paths.

use ::polyasm_format::{
    bank::Bank,
    executable::{Opcode, OperandLayout},
    frame::frames_by_schema,
    immediate::Immediate,
    operands::OpCode,
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

/// One selected instruction, with its row-specific named operands intact.
/// The empty default is caller-provided buffer space, never an instruction.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Selected {
    pub(crate) instruction: Option<OpCode<'static>>,
    pub(crate) table: Option<TableArm>,
}

/// One owned landing in a selected table, without borrowing the caller's arms.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct TableArm {
    pub index:
        ::polyasm_format::register::Banked<::polyasm_format::bank::IntegerFile>,
    pub count: usize,
    pub landing: u32,
}

impl Selected {
    /// The selected opcode, refusing an uninitialised selection slot.
    pub fn opcode(&self) -> Result<Opcode> {
        if self.table.is_some() {
            return Ok(Opcode::BrTable32);
        }
        match &self.instruction {
            Some(instruction) => Ok(instruction.opcode()),
            None => {
                bail!(InvalidData, "an empty selection is not an instruction")
            }
        }
    }
}

// Jump tables are retained as one owned selection per arm by Emitter::select.
// They cannot be squeezed into a single static operand value here.
macro_rules! retained {
    ([$row:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$parameter:ident: $kind:ty = $source:tt,
         $borrowed:ident: $borrowed_kind:ty = (arms)]) => {{
        let _ = $row;
        bail!(Unsupported, "a jump table needs one selection per arm")
    }};
    ([$row:ident] $name:ident [$($banks:tt)*] [$($attributes:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        Ok(Selected {
            instruction: Some(OpCode::$name(*$row)),
            table: None,
        })
    };
}

macro_rules! retained_rows {
    ($($name:ident = $tag:literal => $layout:ident $(($named:tt))?
        => [$($banks:tt)*] => $immediate:expr
        $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+) => {
        pub(crate) fn retained(opcode: &OpCode<'_>) -> Result<Selected> {
            match opcode {
                $(OpCode::$name(row) => {
                    ::polyasm_format::operand_signature! {
                        [retained] [row] [] $name $layout $(($named))?
                        $([$family $($declared)*])?
                    }
                })+
            }
        }
    };
}
::polyasm_format::opcode_registry!(retained_rows);

/// Refuses a step whose operands name a register file this design has none of.
///
/// The one refusal that has to be made from the opcode alone, and the reason
/// [`::polytime_core::machine::Emitter::select`] weighs anything at all. What
/// this design synthesises is one integer file of `REGISTERS` words and
/// nothing else. Read off [`Opcode::banks`], which is where the registry
/// declares it: a design reading the file off the opcode's *name* is reading a
/// name and not a declaration, and one that skipped the question would write
/// `FConst32` as an integer assignment and answer that it had emitted the
/// step.
///
/// # Why the two other files are absent, and it is not that gates cannot
///
/// This is the machine where "the hardware has no such unit" is never the
/// answer, because the hardware is whatever the design says. Both absences
/// are the same fact about the *parameters* instead.
///
/// The module is generated at one data width,
/// [`crate::options::VerilogMachineOptions::register_bits`], and every
/// declaration in it is `XLEN` wide: the file, the memory port's read and
/// write data, the status word. A packed step is a second width, and a
/// hundred-and-twenty-eight-bit lane layout driven onto a thirty-two-bit port
/// is not a narrower vector, it is four accesses and a shift network the
/// options do not describe. A floating step is a third: an adder that rounds
/// is a unit whose area and latency have no parameter here at all, and
/// [`crate::machine::VerilogMachine::cycles`] would charge it the scalar cost
/// and be wrong by an order of magnitude.
///
/// So each absence is a width the design is not parameterised over, and
/// adding either means adding the parameter first, not adding a case here.
/// Until then a record naming those files is refused rather than
/// synthesised at a width the timing does not describe.
pub fn banked(opcode: Opcode) -> Result<()> {
    for bank in opcode.banks().slots().iter().flatten() {
        match bank {
            Bank::Float => bail!(
                Unsupported,
                "{opcode:?} names the floating-point file. A design can hold \
                 one, but this module is generated at one data width and a \
                 rounding adder has no parameter here for its area or its \
                 latency, so the cycle counter would charge it the scalar \
                 cost and be wrong"
            ),
            Bank::Integer => {}
            Bank::Vector => bail!(
                Unsupported,
                "{opcode:?} names the vector file. Every declaration in this \
                 module is `XLEN` wide, and a packed lane layout driven onto \
                 that port is four accesses and a shift network the options \
                 do not describe, not a narrower vector"
            ),
        }
    }
    Ok(())
}

/// Refuses a step this design reaches through something it does not have.
///
/// Direct calls use the circuit's shared register file and bounded return
/// stack. An indirect call still requires a dynamic record-address contract
/// that this design does not expose.
pub fn reached(opcode: Opcode) -> Result<()> {
    match opcode {
        Opcode::PacketDataLoad8Abs
        | Opcode::PacketDataLoad16BeAbs
        | Opcode::PacketDataLoad32BeAbs
        | Opcode::PacketDataLoad8Ind
        | Opcode::PacketDataLoad16BeInd
        | Opcode::PacketDataLoad32BeInd
        | Opcode::PacketMacLoad8Abs
        | Opcode::PacketMacLoad16BeAbs
        | Opcode::PacketMacLoad32BeAbs
        | Opcode::PacketMacLoad8Ind
        | Opcode::PacketMacLoad16BeInd
        | Opcode::PacketMacLoad32BeInd
        | Opcode::PacketNetworkLoad8Abs
        | Opcode::PacketNetworkLoad16BeAbs
        | Opcode::PacketNetworkLoad32BeAbs
        | Opcode::PacketNetworkLoad8Ind
        | Opcode::PacketNetworkLoad16BeInd
        | Opcode::PacketNetworkLoad32BeInd
        | Opcode::PacketDataStart
        | Opcode::PacketDataEnd => {
            bail!(Unsupported, "this FPGA design has no packet context")
        }
        Opcode::EpipeRunHost => {
            bail!(
                Unsupported,
                "this design has no host-owned ePipe execution unit"
            )
        }
        Opcode::RuntimeWorkRead => {
            bail!(Unsupported, "this design has no runtime-work reader")
        }
        Opcode::RuntimeWorkAbort => {
            bail!(Unsupported, "this design has no runtime-work abort unit")
        }
        Opcode::RuntimeWorkWake => {
            bail!(Unsupported, "this design has no runtime-work wake unit")
        }
        Opcode::RuntimeWorkWakeCurrent => {
            bail!(Unsupported, "this design has no current-work wake unit")
        }
        _ => {}
    }
    if opcode == Opcode::CallIndirectHost {
        return Ok(());
    }
    if opcode == Opcode::CallIndirect {
        bail!(
            Unsupported,
            "{opcode:?} transfers to whatever a register holds, and an arm \
             number is a constant of the emitted case"
        )
    }
    Ok(())
}

/// Widen the wire-format immediate used by software evaluation.
pub(crate) fn folded(
    immediate: i64,
    auxiliary: u32,
    opcode: Opcode,
) -> Result<i64> {
    let answer = match opcode.operand_layout() {
        OperandLayout::TwoRegistersI8 => immediate,
        OperandLayout::TwoRegistersU8 => i64::from(auxiliary),
        OperandLayout::TwoRegistersU32 => match opcode.immediate() {
            Some(Immediate::Signed) => i64::from(auxiliary.cast_signed()),
            Some(Immediate::Unsigned) => i64::from(auxiliary),
            None => bail!(
                InvalidData,
                "{opcode:?} folds a constant its row declares none of"
            ),
        },
        layout => bail!(
            InvalidData,
            "{opcode:?} carries a {layout:?} operand and folds no constant"
        ),
    };
    Ok(answer)
}

/// Read the wire-format frame extent used by software evaluation.
pub(crate) fn framed(auxiliary: u32, opcode: Opcode) -> u32 {
    if !frames_by_schema(opcode) {
        return 0;
    }
    match opcode.operand_layout() {
        OperandLayout::TwoU16 => ::polyasm_format::saved::extent(auxiliary),
        _ => auxiliary,
    }
}

#[cfg(test)]
mod tests {
    use super::framed;
    use ::polyasm_format::{
        executable::Opcode,
        saved::{self, FrameSave},
    };

    #[test]
    fn saved_bank_is_not_part_of_frame_extent() {
        for extent in [0, 64, u32::from(u16::MAX)] {
            let word = saved::carried(FrameSave {
                extent_bytes: extent,
                preserved_mask: saved::every(),
            })
            .unwrap();
            assert_eq!(framed(word, Opcode::PushFrameSave), extent);
            assert_eq!(framed(word, Opcode::PopFrameRestore), extent);
        }
        assert_eq!(framed(u32::MAX, Opcode::StackAlloc32), u32::MAX);
        assert_eq!(framed(u32::MAX, Opcode::StackFree32), u32::MAX);
        assert_eq!(framed(u32::MAX, Opcode::Nop), 0);
    }
}
