//! Calls of register instructions, answered by the registry row they name.
//!
//! Both codegen backends lower a PolyASM instruction of
//! `core::polyasm::intrinsics` to a call of `__polyasm_<name>`, and
//! [`::polyasm_format::library::instruction`] answers the row that symbol
//! is. An LLVM intrinsic of an elementary function is read as the
//! instruction of its width (`llvm.exp.f32` is `fexp32`). A call whose
//! operand and answer types are the row's own becomes the row, spelled
//! through `polytime-machine-polyasm`'s [`RegisterRow`]: the body enters
//! zero records, writes zero argument windows, and stays a leaf.

use ::polytime_machine_polyasm::RegisterRow;

use super::*;

/// Answers the register row one callee spells: an instruction symbol that
/// names no record, or an LLVM intrinsic of an elementary function, read as
/// the instruction of its width.
fn register_row(name: &str) -> Option<Opcode> {
    let Some(head) = name.strip_prefix("llvm.") else {
        return match ::polyasm_format::library::instruction(name)? {
            (row, None) if !::polyasm_format::operator::is_operator(row) => {
                Some(row)
            }
            _ => None,
        };
    };
    let (stem, suffix) = head.split_once('.')?;
    if !matches!(
        stem,
        "exp"
            | "log"
            | "sin"
            | "cos"
            | "tanh"
            | "pow"
            | "round"
            | "sqrt"
            | "floor"
            | "ceil"
            | "trunc"
            | "roundeven"
    ) {
        return None;
    }
    let width = match suffix {
        "f32" => "32",
        "f64" => "64",
        _ => return None,
    };
    let stem = if stem == "roundeven" { "nearest" } else { stem };
    ::polyasm_format::library::row(&format!("f{stem}{width}"))
}

/// Whether one value's type is what one slot of a row holds.
fn holds(
    ty: BasicTypeEnum<'_>,
    bank: Bank,
    width: Option<::polyasm_format::width::Width>,
) -> bool {
    match (bank, ty) {
        (Bank::Integer, BasicTypeEnum::IntType(integer)) => {
            integer.get_bit_width() <= 64
        }
        (Bank::Float, BasicTypeEnum::FloatType(float)) => {
            // SAFETY: the type belongs to the instruction's live module.
            let kind = unsafe {
                ::llvm_sys::core::LLVMGetTypeKind(float.as_type_ref())
            };
            matches!(
                (kind, width),
                (
                    ::llvm_sys::LLVMTypeKind::LLVMFloatTypeKind,
                    Some(::polyasm_format::width::Width::Low)
                ) | (
                    ::llvm_sys::LLVMTypeKind::LLVMDoubleTypeKind,
                    Some(::polyasm_format::width::Width::Whole)
                )
            )
        }
        _ => false,
    }
}

/// Answers the registry row one call is, where it names a register
/// instruction directly or through the LLVM intrinsic of the same function
/// and its operand and answer types are the row's own.
pub(super) fn library_row(instruction: InstructionValue<'_>) -> Option<Opcode> {
    if instruction.get_opcode() != InstructionOpcode::Call {
        return None;
    }
    let count = instruction.get_num_operands().checked_sub(1)?;
    let Some(BasicValueEnum::PointerValue(callee)) = instruction
        .basic_operand(count)
        .and_then(|operand| operand.value())
    else {
        return None;
    };
    // SAFETY: `callee` is a live value of the instruction's module, asked
    // only for its kind.
    let named = unsafe {
        !::llvm_sys::core::LLVMIsAFunction(callee.as_value_ref()).is_null()
            || !::llvm_sys::core::LLVMIsAGlobalAlias(callee.as_value_ref())
                .is_null()
    };
    if !named {
        return None;
    }
    let row = register_row(&callee.get_name().to_string_lossy())?;
    let banks = row.banks();
    let mut slots = banks.slots().iter().map_while(|bank| *bank);
    let answer = slots.next()?;
    if !holds(
        BasicTypeEnum::try_from(instruction.get_type()).ok()?,
        answer,
        ::polyasm_format::width::precision(row),
    ) {
        return None;
    }
    let read: Vec<Bank> = slots.collect();
    if read.len() != usize::try_from(count).ok()? {
        return None;
    }
    for (index, bank) in read.into_iter().enumerate() {
        let value = instruction
            .basic_operand(u32::try_from(index).ok()?)
            .and_then(|operand| operand.value())?;
        if !holds(
            value.get_type(),
            bank,
            ::polyasm_format::width::operand_precision(row),
        ) {
            return None;
        }
    }
    Some(row)
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Lowers one call [`library_row`] answered as its row.
    pub(super) fn library_call(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
        row: Opcode,
    ) -> Result<()> {
        let mut temporary = Vec::new();
        let left = self.operand(instruction, 0, &mut temporary)?;
        let right = match ::polytime_core::elementary::arity(row) {
            Some(::polytime_core::elementary::Arity::Binary) => {
                Some(self.operand(instruction, 1, &mut temporary)?)
            }
            _ => None,
        };
        let into = self.define(instruction, order)?;
        let registers: Vec<Register> =
            [into, left].into_iter().chain(right).collect();
        self.body.register_row(RegisterRow {
            opcode: row,
            registers: &registers,
        })?;
        self.discard(temporary);
        Ok(())
    }
}
