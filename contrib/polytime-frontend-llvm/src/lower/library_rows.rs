//! Calls of register instructions, answered by the registry row they name.
//!
//! Both codegen backends lower a PolyASM instruction of
//! `core::polyasm::intrinsics` to a call of `__polyasm_<name>`, and
//! [`::polyasm_format::library::instruction`] answers the row that symbol
//! is. An LLVM intrinsic of an elementary function is read as the
//! instruction of its width (`llvm.exp.f32` is `fexp32`). A call whose
//! operand and answer types are the row's own becomes the row: no body is
//! entered, no argument window is written and the call leaves the body a
//! leaf.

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

/// Spells one row over its answer and operand registers.
fn spelled<'a>(
    row: Opcode,
    into: Register,
    left: Register,
    right: Option<Register>,
) -> Option<OpCode<'a>> {
    Some(match row {
        Opcode::Fexp32 => OpCode::Fexp32(operands::Fexp32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fsqrt32 => OpCode::Fsqrt32(operands::Fsqrt32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fsqrt64 => OpCode::Fsqrt64(operands::Fsqrt64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ffloor32 => OpCode::Ffloor32(operands::Ffloor32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ffloor64 => OpCode::Ffloor64(operands::Ffloor64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fceil32 => OpCode::Fceil32(operands::Fceil32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fceil64 => OpCode::Fceil64(operands::Fceil64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ftrunc32 => OpCode::Ftrunc32(operands::Ftrunc32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ftrunc64 => OpCode::Ftrunc64(operands::Ftrunc64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fnearest32 => OpCode::Fnearest32(operands::Fnearest32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fnearest64 => OpCode::Fnearest64(operands::Fnearest64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fexp64 => OpCode::Fexp64(operands::Fexp64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Flog32 => OpCode::Flog32(operands::Flog32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Flog64 => OpCode::Flog64(operands::Flog64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fsin32 => OpCode::Fsin32(operands::Fsin32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fsin64 => OpCode::Fsin64(operands::Fsin64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fcos32 => OpCode::Fcos32(operands::Fcos32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fcos64 => OpCode::Fcos64(operands::Fcos64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ftanh32 => OpCode::Ftanh32(operands::Ftanh32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ftanh64 => OpCode::Ftanh64(operands::Ftanh64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ferf32 => OpCode::Ferf32(operands::Ferf32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Ferf64 => OpCode::Ferf64(operands::Ferf64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fround32 => OpCode::Fround32(operands::Fround32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fround64 => OpCode::Fround64(operands::Fround64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Fpow32 => OpCode::Fpow32(operands::Fpow32 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            lhs: Banked {
                register: left,
                file: FloatFile,
            },
            rhs: Banked {
                register: right?,
                file: FloatFile,
            },
        }),
        Opcode::Fpow64 => OpCode::Fpow64(operands::Fpow64 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            lhs: Banked {
                register: left,
                file: FloatFile,
            },
            rhs: Banked {
                register: right?,
                file: FloatFile,
            },
        }),
        Opcode::F32FromF16 => OpCode::F32FromF16(operands::F32FromF16 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: IntegerFile,
            },
        }),
        Opcode::F16FromF32 => OpCode::F16FromF32(operands::F16FromF32 {
            into: Banked {
                register: into,
                file: IntegerFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::Bf16FromF32 => OpCode::Bf16FromF32(operands::Bf16FromF32 {
            into: Banked {
                register: into,
                file: IntegerFile,
            },
            from: Banked {
                register: left,
                file: FloatFile,
            },
        }),
        Opcode::F32FromBf16 => OpCode::F32FromBf16(operands::F32FromBf16 {
            into: Banked {
                register: into,
                file: FloatFile,
            },
            from: Banked {
                register: left,
                file: IntegerFile,
            },
        }),
        Opcode::F32FromF8E4m3 => {
            OpCode::F32FromF8E4m3(operands::F32FromF8E4m3 {
                into: Banked {
                    register: into,
                    file: FloatFile,
                },
                from: Banked {
                    register: left,
                    file: IntegerFile,
                },
            })
        }
        Opcode::F8E4m3FromF32 => {
            OpCode::F8E4m3FromF32(operands::F8E4m3FromF32 {
                into: Banked {
                    register: into,
                    file: IntegerFile,
                },
                from: Banked {
                    register: left,
                    file: FloatFile,
                },
            })
        }
        Opcode::F32FromF8E5m2 => {
            OpCode::F32FromF8E5m2(operands::F32FromF8E5m2 {
                into: Banked {
                    register: into,
                    file: FloatFile,
                },
                from: Banked {
                    register: left,
                    file: IntegerFile,
                },
            })
        }
        Opcode::F8E5m2FromF32 => {
            OpCode::F8E5m2FromF32(operands::F8E5m2FromF32 {
                into: Banked {
                    register: into,
                    file: IntegerFile,
                },
                from: Banked {
                    register: left,
                    file: FloatFile,
                },
            })
        }
        _ => return None,
    })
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
        let Some(code) = spelled(row, into, left, right) else {
            bail!(Unsupported, "{row:?} has no spelling over registers here");
        };
        Emitter::emit(&mut self.body, &code)?;
        self.discard(temporary);
        Ok(())
    }
}
