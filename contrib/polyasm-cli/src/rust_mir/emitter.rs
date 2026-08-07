mod arithmetic;
mod control;

use alloc::{vec, vec::Vec};

use polyasm::{
    Function as PolyFunction, Instruction, Module, Opcode, Register,
    UNUSED_REGISTER, ValueType,
};

use crate::{
    error::{Error, Result},
    rust_mir::model::{
        Constant, Function, LocalType, Operand, Place, Program, Rvalue,
    },
};

/// Emits the reachable rustc MIR graph as executable PolyASM.
pub(crate) fn emit(program: &Program) -> Result<Module> {
    let entry = select_entry(program)?;
    let reachable = reachable_functions(program, entry)?;
    let mut indices = vec![None; program.functions.len()];
    let mut next = 0_u32;
    for (index, reachable) in reachable.iter().copied().enumerate() {
        if reachable {
            indices[index] = Some(next);
            next = next.checked_add(1).ok_or_else(|| {
                Error::message("too many reachable MIR functions")
            })?;
        }
    }

    let mut module = Module::new(1);
    for (index, function) in program.functions.iter().enumerate() {
        if reachable[index] {
            module.push_function(
                FunctionEmitter::new(function, &program.functions, &indices)?
                    .emit()?,
            );
        }
    }
    module.set_entry(indices[entry].unwrap());
    polyasm::verify(&module).map_err(|error| {
        Error::message(alloc::format!("invalid MIR lowering: {error}"))
    })?;
    Ok(module)
}

fn select_entry(program: &Program) -> Result<usize> {
    program
        .functions
        .iter()
        .position(|function| function.name == "polyasm_entry")
        .or_else(|| {
            program.functions.iter().position(|function| {
                function.name != "main" && function.result.is_some()
            })
        })
        .or_else(|| {
            program
                .functions
                .iter()
                .position(|function| function.name == "main")
        })
        .or((!program.functions.is_empty()).then_some(0))
        .ok_or_else(|| Error::message("rustc MIR has no executable entry"))
}

fn reachable_functions(program: &Program, entry: usize) -> Result<Vec<bool>> {
    let mut reachable = vec![false; program.functions.len()];
    let mut pending = vec![entry];
    while let Some(index) = pending.pop() {
        if reachable[index] {
            continue;
        }
        reachable[index] = true;
        for callee in program.functions[index].callees() {
            let callee = program
                .functions
                .iter()
                .position(|function| function.name == callee)
                .ok_or_else(|| {
                    Error::message(alloc::format!(
                        "MIR call target {callee:?} is not a local supported function"
                    ))
                })?;
            pending.push(callee);
        }
    }
    Ok(reachable)
}

#[derive(Copy, Clone)]
struct Patch {
    instruction: usize,
    target: u32,
}

struct LocalRegisters {
    fields: Vec<Register>,
    ty: LocalType,
}

struct FunctionEmitter<'a> {
    code: Vec<Instruction>,
    function: &'a Function,
    functions: &'a [Function],
    indices: &'a [Option<u32>],
    labels: Vec<Option<u32>>,
    locals: Vec<Option<LocalRegisters>>,
    patches: Vec<Patch>,
    registers: Vec<ValueType>,
}

impl<'a> FunctionEmitter<'a> {
    fn new(
        function: &'a Function,
        functions: &'a [Function],
        indices: &'a [Option<u32>],
    ) -> Result<Self> {
        let mut emitter = Self {
            code: Vec::new(),
            function,
            functions,
            indices,
            labels: vec![None; function.blocks.len()],
            locals: (0..function.locals.len()).map(|_| None).collect(),
            patches: Vec::new(),
            registers: Vec::new(),
        };
        for (parameter, ty) in function.parameters.iter().copied().enumerate() {
            emitter.assign_local(parameter + 1, LocalType::Scalar(ty))?;
        }
        for (local, ty) in function.locals.iter().enumerate() {
            if local > 0 && local <= function.parameters.len() {
                continue;
            }
            if let Some(ty) = ty.clone() {
                emitter.assign_local(local, ty)?;
            }
        }
        Ok(emitter)
    }

    fn emit(mut self) -> Result<PolyFunction> {
        for block in &self.function.blocks {
            let pc = u32::try_from(self.code.len())
                .map_err(|_| Error::message("MIR function is too large"))?;
            self.labels[block.index as usize] = Some(pc);
            for assignment in &block.assignments {
                self.emit_assignment(
                    assignment.destination,
                    &assignment.value,
                )?;
            }
            self.emit_terminator(&block.terminator)?;
        }
        for patch in self.patches {
            let target = self
                .labels
                .get(patch.target as usize)
                .and_then(|target| *target)
                .ok_or_else(|| {
                    Error::message("MIR branch target does not exist")
                })?;
            self.code[patch.instruction].immediate = i64::from(target);
        }
        Ok(PolyFunction::new(
            self.function.name.clone(),
            self.function.parameters.clone(),
            self.function.result,
            self.registers,
            self.code,
        ))
    }

    fn assign_local(&mut self, local: usize, ty: LocalType) -> Result<()> {
        let mut fields = Vec::new();
        match &ty {
            LocalType::Scalar(ty) => fields.push(self.allocate(*ty)?),
            LocalType::Tuple(types) => {
                for ty in types {
                    fields.push(self.allocate(*ty)?);
                }
            }
            LocalType::Never | LocalType::Unit => {}
        }
        let destination = self.locals.get_mut(local).ok_or_else(|| {
            Error::message("MIR local index exceeds declarations")
        })?;
        if destination.is_some() {
            return invalid("MIR local was allocated twice");
        }
        *destination = Some(LocalRegisters { fields, ty });
        Ok(())
    }

    fn allocate(&mut self, ty: ValueType) -> Result<Register> {
        let register =
            Register::try_from(self.registers.len()).map_err(|_| {
                Error::message("MIR function requires too many registers")
            })?;
        self.registers.push(ty);
        Ok(register)
    }

    fn emit_assignment(
        &mut self,
        destination: Place,
        value: &Rvalue,
    ) -> Result<()> {
        match value {
            Rvalue::Binary(operation, lhs, rhs) => {
                self.emit_binary(destination, *operation, *lhs, *rhs)
            }
            Rvalue::Cast(operand, ty) => {
                let source_ty = self.operand_type(*operand)?;
                if source_ty != *ty {
                    return invalid(
                        "MIR cast requires an unsupported scalar conversion",
                    );
                }
                self.emit_use(destination, *operand)
            }
            Rvalue::CheckedBinary(operation, lhs, rhs) => {
                self.emit_checked_binary(destination, *operation, *lhs, *rhs)
            }
            Rvalue::Tuple(operands) => {
                let fields = self.place_fields(destination)?.to_vec();
                if fields.len() != operands.len() {
                    return invalid("MIR tuple assignment has the wrong arity");
                }
                for (field, operand) in fields.into_iter().zip(operands) {
                    self.emit_move(field, *operand)?;
                }
                Ok(())
            }
            Rvalue::Unary(operation, operand) => {
                let ty = self.operand_type(*operand)?;
                let destination = self.place_register(destination)?;
                self.require_register_type(destination, ty)?;
                let source = self.operand_register(*operand)?;
                self.code.push(Instruction::unary(
                    *operation,
                    ty,
                    destination,
                    source,
                ));
                Ok(())
            }
            Rvalue::Use(operand) => self.emit_use(destination, *operand),
        }
    }

    fn emit_use(&mut self, destination: Place, operand: Operand) -> Result<()> {
        let destination = self.place_register(destination)?;
        self.emit_move(destination, operand)
    }

    fn emit_move(
        &mut self,
        destination: Register,
        operand: Operand,
    ) -> Result<()> {
        let ty = self.operand_type(operand)?;
        self.require_register_type(destination, ty)?;
        match operand {
            Operand::Constant(constant) => {
                self.code.push(Instruction::constant(
                    constant.ty,
                    destination,
                    constant_immediate(constant),
                ));
            }
            Operand::Place(place) => {
                let source = self.place_register(place)?;
                self.code.push(Instruction::unary(
                    Opcode::Move,
                    ty,
                    destination,
                    source,
                ));
            }
        }
        Ok(())
    }

    fn matching_operand_type(
        &self,
        lhs: Operand,
        rhs: Operand,
    ) -> Result<ValueType> {
        let lhs = self.operand_type(lhs)?;
        let rhs = self.operand_type(rhs)?;
        if lhs == rhs {
            Ok(lhs)
        } else {
            invalid("MIR binary operands have different types")
        }
    }

    fn operand_register(&mut self, operand: Operand) -> Result<Register> {
        match operand {
            Operand::Constant(constant) => {
                let register = self.allocate(constant.ty)?;
                self.code.push(Instruction::constant(
                    constant.ty,
                    register,
                    constant_immediate(constant),
                ));
                Ok(register)
            }
            Operand::Place(place) => self.place_register(place),
        }
    }

    fn operand_type(&self, operand: Operand) -> Result<ValueType> {
        match operand {
            Operand::Constant(constant) => Ok(constant.ty),
            Operand::Place(place) => match self.place_type(place)? {
                LocalType::Scalar(ty) => Ok(ty),
                _ => invalid("MIR operand is not scalar"),
            },
        }
    }

    fn place_fields(&self, place: Place) -> Result<&[Register]> {
        if place.field.is_some() {
            return invalid("projected MIR place cannot name a tuple");
        }
        Ok(&self.local(place.local)?.fields)
    }

    fn place_register(&self, place: Place) -> Result<Register> {
        let local = self.local(place.local)?;
        match place.field {
            Some(field) => local.fields.get(field).copied().ok_or_else(|| {
                Error::message("MIR tuple projection is out of bounds")
            }),
            None if local.fields.len() == 1 => Ok(local.fields[0]),
            None => invalid("MIR scalar place has a non-scalar type"),
        }
    }

    fn place_type(&self, place: Place) -> Result<LocalType> {
        let local = self.local(place.local)?;
        match place.field {
            Some(field) => match &local.ty {
                LocalType::Tuple(types) => {
                    types.get(field).copied().map(LocalType::Scalar).ok_or_else(
                        || Error::message("MIR projection is out of bounds"),
                    )
                }
                _ => invalid("MIR projects a non-tuple local"),
            },
            None => Ok(local.ty.clone()),
        }
    }

    fn local(&self, local: usize) -> Result<&LocalRegisters> {
        self.locals
            .get(local)
            .and_then(Option::as_ref)
            .ok_or_else(|| Error::message("MIR uses an undeclared local"))
    }

    fn require_register_type(
        &self,
        register: Register,
        ty: ValueType,
    ) -> Result<()> {
        if self.registers.get(register as usize) == Some(&ty) {
            Ok(())
        } else {
            invalid("MIR assignment changes a local's type")
        }
    }
}

fn constant_immediate(constant: Constant) -> i64 {
    match constant.ty {
        ValueType::F32 | ValueType::U32 => constant.bits as u32 as i64,
        ValueType::I32 => constant.bits as u32 as i32 as i64,
        ValueType::F64 | ValueType::I64 | ValueType::U64 => {
            constant.bits as i64
        }
    }
}

fn trap() -> Instruction {
    Instruction::new(
        Opcode::Trap,
        ValueType::I32,
        UNUSED_REGISTER,
        UNUSED_REGISTER,
        UNUSED_REGISTER,
        0,
    )
}

fn invalid<T>(message: &str) -> Result<T> {
    Err(Error::message(message))
}

#[cfg(test)]
mod tests {
    use polyasm::Opcode;

    use crate::rust_mir::parser;

    use super::*;

    #[test]
    fn emits_control_flow_from_mir_blocks_and_not_rust_source() {
        let mir = r#"fn polyasm_entry() -> u32 {
    let mut _0: u32;
    let mut _1: bool;

    bb0: {
        _1 = Lt(const 2_u32, const 4_u32);
        switchInt(move _1) -> [0: bb2, otherwise: bb1];
    }

    bb1: {
        _0 = Add(const 40_u32, const 2_u32);
        goto -> bb3;
    }

    bb2: {
        _0 = const 0_u32;
        goto -> bb3;
    }

    bb3: {
        return;
    }
}
"#;
        let module = emit(&parser::parse(mir).unwrap()).unwrap();
        let code = module.functions()[0].code();
        assert!(
            code.iter()
                .any(|instruction| instruction.opcode == Opcode::BranchIf)
        );
        assert!(
            code.iter()
                .any(|instruction| instruction.opcode == Opcode::Add)
        );
        assert_eq!(
            module.functions()[module.entry() as usize].name(),
            "polyasm_entry"
        );
    }
}
