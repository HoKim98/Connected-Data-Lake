use alloc::vec::Vec;

use polyasm::{Instruction, Opcode, UNUSED_REGISTER, ValueType};

use crate::{
    error::{Error, Result},
    rust_mir::{
        emitter::{FunctionEmitter, Patch, invalid, trap},
        model::{Call, LocalType, Place, Terminator},
    },
};

impl FunctionEmitter<'_> {
    pub(super) fn emit_terminator(
        &mut self,
        terminator: &Terminator,
    ) -> Result<()> {
        match terminator {
            Terminator::Assert {
                condition,
                expected,
                target,
            } => {
                let mut condition = self.operand_register(*condition)?;
                let ty = self.registers[condition as usize];
                if !ty.is_integer() {
                    return invalid(
                        "MIR assertion condition is not integer-like",
                    );
                }
                if !expected {
                    let zero = self.allocate(ty)?;
                    self.code.push(Instruction::constant(ty, zero, 0));
                    let inverted = self.allocate(ValueType::U32)?;
                    self.code.push(Instruction::binary(
                        Opcode::CompareEq,
                        ty,
                        inverted,
                        condition,
                        zero,
                    ));
                    condition = inverted;
                }
                self.push_branch_if(condition, *target);
                self.code.push(trap());
                Ok(())
            }
            Terminator::Call(call) => self.emit_call(call),
            Terminator::Goto(target) => {
                self.push_branch(*target);
                Ok(())
            }
            Terminator::Return => {
                if let Some(ty) = self.function.result {
                    let source = self.place_register(Place {
                        field: None,
                        local: 0,
                    })?;
                    self.code.push(Instruction::return_(ty, source));
                } else {
                    self.code.push(Instruction::return_void());
                }
                Ok(())
            }
            Terminator::Switch {
                cases,
                discriminator,
                otherwise,
            } => {
                let ty = self.operand_type(*discriminator)?;
                if !ty.is_integer() {
                    return invalid(
                        "MIR switch discriminator is not integer-like",
                    );
                }
                let discriminator = self.operand_register(*discriminator)?;
                for case in cases {
                    let expected = self.allocate(ty)?;
                    self.code.push(Instruction::constant(
                        ty,
                        expected,
                        case.value as i64,
                    ));
                    let equal = self.allocate(ValueType::U32)?;
                    self.code.push(Instruction::binary(
                        Opcode::CompareEq,
                        ty,
                        equal,
                        discriminator,
                        expected,
                    ));
                    self.push_branch_if(equal, case.target);
                }
                self.push_branch(*otherwise);
                Ok(())
            }
            Terminator::Trap => {
                self.code.push(trap());
                Ok(())
            }
        }
    }

    fn emit_call(&mut self, call: &Call) -> Result<()> {
        let callee = self
            .functions
            .iter()
            .position(|function| function.name == call.function)
            .ok_or_else(|| Error::message("MIR call target is not local"))?;
        let callee_index = self.indices[callee]
            .ok_or_else(|| Error::message("MIR call target is unreachable"))?;
        let signature = &self.functions[callee];
        if signature.parameters.len() != call.arguments.len() {
            return invalid(
                "MIR call argument count does not match its signature",
            );
        }
        let mut values = Vec::new();
        for (operand, expected) in
            call.arguments.iter().zip(&signature.parameters)
        {
            if self.operand_type(*operand)? != *expected {
                return invalid(
                    "MIR call argument type does not match its signature",
                );
            }
            values.push(self.operand_register(*operand)?);
        }
        let first_argument = if values.is_empty() {
            UNUSED_REGISTER
        } else {
            let first = self.allocate(signature.parameters[0])?;
            for ty in &signature.parameters[1..] {
                self.allocate(*ty)?;
            }
            for (offset, source) in values.into_iter().enumerate() {
                let destination =
                    first.checked_add(offset as u16).ok_or_else(|| {
                        Error::message("MIR call register overflow")
                    })?;
                let ty = signature.parameters[offset];
                self.code.push(Instruction::unary(
                    Opcode::Move,
                    ty,
                    destination,
                    source,
                ));
            }
            first
        };
        let (ty, destination) = match signature.result {
            Some(ty) => {
                let destination = self.place_register(call.destination)?;
                self.require_register_type(destination, ty)?;
                (ty, destination)
            }
            None => {
                if !matches!(
                    self.place_type(call.destination)?,
                    LocalType::Unit
                ) {
                    return invalid("void MIR call has a value destination");
                }
                (ValueType::I32, UNUSED_REGISTER)
            }
        };
        self.code.push(Instruction::call(
            ty,
            destination,
            first_argument,
            call.arguments.len() as u16,
            callee_index,
        ));
        self.push_branch(call.target);
        Ok(())
    }

    fn push_branch(&mut self, target: u32) {
        let instruction = self.code.len();
        self.code.push(Instruction::branch(0));
        self.patches.push(Patch {
            instruction,
            target,
        });
    }

    fn push_branch_if(&mut self, condition: u16, target: u32) {
        let instruction = self.code.len();
        self.code.push(Instruction::branch_if(condition, 0));
        self.patches.push(Patch {
            instruction,
            target,
        });
    }
}
