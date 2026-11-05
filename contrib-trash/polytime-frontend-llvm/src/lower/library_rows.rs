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
/// names zero records, or an LLVM intrinsic of an elementary function, read as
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
            | "rint"
            | "nearbyint"
    ) {
        return None;
    }
    let width = match suffix {
        "f32" => "32",
        "f64" => "64",
        _ => return None,
    };
    // The default floating environment rounds to the nearest value with
    // ties to even, and that is the one environment a guest runs under, so
    // `rint` and `nearbyint` read the row `roundeven` reads.
    let stem = match stem {
        "roundeven" | "rint" | "nearbyint" => "nearest",
        other => other,
    };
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

/// Whether one row's slots hold one answer type and one operand list.
///
/// The question a call of the row asks of its own types and a body standing
/// for the row asks of its signature, answered once for both.
fn spells<'ctx>(
    row: Opcode,
    answer: BasicTypeEnum<'ctx>,
    mut operands: impl ExactSizeIterator<Item = BasicTypeEnum<'ctx>>,
) -> bool {
    let banks = row.banks();
    let mut slots = banks.slots().iter().map_while(|bank| *bank);
    let Some(answered) = slots.next() else {
        return false;
    };
    if !holds(answer, answered, ::polyasm_format::width::precision(row)) {
        return false;
    }
    let read: Vec<Bank> = slots.collect();
    if read.len() != operands.len() {
        return false;
    }
    read.into_iter().all(|bank| {
        operands.next().is_some_and(|ty| {
            holds(ty, bank, ::polyasm_format::width::operand_precision(row))
        })
    })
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
    let mut operands = Vec::new();
    for index in 0..count {
        let value = instruction
            .basic_operand(index)
            .and_then(|operand| operand.value())?;
        operands.push(value.get_type());
    }
    spells(
        row,
        BasicTypeEnum::try_from(instruction.get_type()).ok()?,
        operands.into_iter(),
    )
    .then_some(row)
}

/// Gives a body to every register instruction a module reads as a value.
///
/// A call of an instruction symbol lowers to the instruction's row inline,
/// so the symbol names zero records. A module that reads the symbol as a value
/// (an `fn` pointer of `fexp32` handed to a higher-order function) needs an
/// address to enter, and an address belongs to a record. So each such
/// declaration takes the one body that stands for the row: it calls the
/// symbol over its own parameters, which [`library_row`] reads as the row,
/// and returns the answer. Every direct call still lowers to the row
/// inline, and the address the module reads enters the record.
///
/// An LLVM intrinsic stays as it is, because LLVM gives every intrinsic zero
/// addresses, and a declaration whose signature the row's slots leave
/// unheld keeps its declaration and the stop that comes with it.
pub(crate) fn outline_taken(
    module: &::inkwell::module::Module<'_>,
) -> Result<()> {
    let context = module.get_context();
    let builder = context.create_builder();
    for function in module.get_functions() {
        if function.count_basic_blocks() != 0 {
            continue;
        }
        let name = function.get_name().to_string_lossy().into_owned();
        if name.starts_with(crate::consts::INTRINSIC_PREFIX) {
            continue;
        }
        let Some(row) = register_row(&name) else {
            continue;
        };
        let ty = function.get_type();
        let Some(answer) = ty.get_return_type() else {
            continue;
        };
        let parameters: Vec<BasicTypeEnum<'_>> = function
            .get_param_iter()
            .map(|parameter| parameter.get_type())
            .collect();
        if !spells(row, answer, parameters.into_iter())
            || !read_as_value(function)
        {
            continue;
        }
        let entry = context.append_basic_block(function, "row");
        builder.position_at_end(entry);
        let arguments: Vec<BasicMetadataValueEnum<'_>> =
            function.get_param_iter().map(Into::into).collect();
        let built = builder
            .build_call(function, &arguments, "answer")
            .ok()
            .and_then(|call| call.try_as_basic_value().basic())
            .map(|answer| builder.build_return(Some(&answer)));
        if !matches!(built, Some(Ok(_))) {
            bail!(
                InvalidData,
                "LLVM builds zero body standing for the {row:?} row of {name}"
            );
        }
        function.set_linkage(::inkwell::module::Linkage::Internal);
    }
    Ok(())
}

/// Whether one function is read anywhere other than as the callee of a call.
fn read_as_value(function: FunctionValue<'_>) -> bool {
    let named = function.as_value_ref();
    // SAFETY: every reference is a live value of the function's module, and
    // the walk reads the use list and the operands of each user alone.
    unsafe {
        let mut used = ::llvm_sys::core::LLVMGetFirstUse(named);
        while !used.is_null() {
            let user = ::llvm_sys::core::LLVMGetUser(used);
            let called = !::llvm_sys::core::LLVMIsACallInst(user).is_null()
                && ::llvm_sys::core::LLVMGetCalledValue(user) == named;
            if !called {
                return true;
            }
            let arguments = ::llvm_sys::core::LLVMGetNumArgOperands(user);
            for index in 0..arguments {
                if ::llvm_sys::core::LLVMGetOperand(user, index) == named {
                    return true;
                }
            }
            used = ::llvm_sys::core::LLVMGetNextUse(used);
        }
    }
    false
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
