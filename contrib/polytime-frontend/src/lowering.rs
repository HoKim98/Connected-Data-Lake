extern crate alloc;

mod expression;

use alloc::{string::String, vec::Vec};

use polyasm::SourceLanguage;
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    ast::{
        Block, Expression, ExpressionKind, Function, Program, ScalarType,
        Statement, StatementKind, UnaryOperator,
    },
    hint::{BranchPrediction, LoweredHint},
    ir::{
        Instruction, LoweredFunction, LoweredParameter, LoweredProgram,
        Register,
    },
    loop_bound::{self, Counter},
};

#[derive(Clone)]
struct Signature {
    index: u32,
    name: String,
    parameters: Vec<ScalarType>,
    result: Option<ScalarType>,
}

/// The bytes one address-taken name reserves in the module-wide static frame.
///
/// Eight bytes keep every scalar naturally aligned, so a slot access is a
/// single fixed-address load or store on every lane.
const SLOT_BYTES: u32 = 8;

/// Type-checks and lowers all parsed functions into linked register graphs.
pub(crate) fn lower(
    program: Program,
    language: SourceLanguage,
) -> Result<LoweredProgram> {
    let mut signatures = Vec::new();
    for (index, function) in program.functions.iter().enumerate() {
        if signatures
            .iter()
            .any(|signature: &Signature| signature.name == function.name)
        {
            bail!(InvalidInput, "duplicate function {:?}", function.name)
        }
        signatures.push(Signature {
            index: u32::try_from(index).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "too many source functions"
                )
            })?,
            name: function.name.clone(),
            parameters: function
                .parameters
                .iter()
                .map(|parameter| parameter.ty)
                .collect(),
            result: function.result,
        });
    }

    let entry = signatures
        .iter()
        .find(|signature| signature.name == "main")
        .map_or(0, |signature| signature.index);
    let mut addressed = Vec::new();
    let mut callees = Vec::new();
    for function in &program.functions {
        let mut names = Vec::new();
        let mut calls = Vec::new();
        scan_block(&function.body, &mut names, &mut calls);
        addressed.push(names);
        callees.push(calls);
    }

    // The frame is static storage, not a stack, so a second activation of the
    // same function would alias the first one's slots. A function that takes
    // an address therefore may not reach itself through any call path.
    for (index, names) in addressed.iter().enumerate() {
        if !names.is_empty() && reaches_itself(index, &callees, &signatures) {
            bail!(
                InvalidInput,
                "function {:?} takes an address and can reach itself",
                signatures[index].name
            )
        }
    }

    let mut frame = SLOT_BYTES;
    let mut functions = Vec::new();
    for (function, names) in program.functions.into_iter().zip(addressed) {
        functions.push(
            FunctionLowerer::new(
                function,
                language,
                &signatures,
                names,
                &mut frame,
            )?
            .lower()?,
        );
    }
    Ok(LoweredProgram { entry, functions })
}

/// Reserves the next slot in the module-wide static frame.
///
/// Address zero is never handed out, so a taken address is never null.
fn take_slot(frame: &mut u32) -> Result<u32> {
    let address = *frame;
    let next = address
        .checked_add(SLOT_BYTES)
        .filter(|next| *next <= ::polyasm::PAGE_SIZE as u32)
        .ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "addressed locals exceed the fixed guest memory"
            )
        })?;
    *frame = next;
    Ok(address)
}

fn reaches_itself(
    index: usize,
    callees: &[Vec<String>],
    signatures: &[Signature],
) -> bool {
    let mut seen = ::alloc::vec![false; callees.len()];
    let mut pending = ::alloc::vec![index];
    while let Some(current) = pending.pop() {
        for name in &callees[current] {
            let Some(next) = signatures
                .iter()
                .find(|signature| signature.name == *name)
                .map(|signature| signature.index as usize)
            else {
                continue;
            };
            if next == index {
                return true;
            }
            if !seen[next] {
                seen[next] = true;
                pending.push(next);
            }
        }
    }
    false
}

fn scan_block(block: &Block, names: &mut Vec<String>, calls: &mut Vec<String>) {
    for statement in &block.statements {
        match &statement.kind {
            StatementKind::Assign { value, .. }
            | StatementKind::Expression(value)
            | StatementKind::Let { value, .. } => {
                scan_expression(value, names, calls)
            }
            StatementKind::If {
                condition,
                else_block,
                then_block,
            } => {
                scan_expression(condition, names, calls);
                scan_block(then_block, names, calls);
                if let Some(block) = else_block {
                    scan_block(block, names, calls);
                }
            }
            StatementKind::Return(value) => {
                if let Some(value) = value {
                    scan_expression(value, names, calls);
                }
            }
            StatementKind::While { body, condition } => {
                scan_expression(condition, names, calls);
                scan_block(body, names, calls);
            }
        }
    }
    if let Some(tail) = &block.tail {
        scan_expression(tail, names, calls);
    }
}

fn scan_expression(
    expression: &Expression,
    names: &mut Vec<String>,
    calls: &mut Vec<String>,
) {
    match &expression.kind {
        ExpressionKind::AddressOf { name, .. } => names.push(name.clone()),
        ExpressionKind::Binary { lhs, rhs, .. } => {
            scan_expression(lhs, names, calls);
            scan_expression(rhs, names, calls);
        }
        ExpressionKind::Call {
            arguments,
            function,
        } => {
            calls.push(function.clone());
            for argument in arguments {
                scan_expression(argument, names, calls);
            }
        }
        ExpressionKind::Deref(operand)
        | ExpressionKind::PointerCast {
            expression: operand,
            ..
        }
        | ExpressionKind::Unary {
            expression: operand,
            ..
        } => scan_expression(operand, names, calls),
        ExpressionKind::Select {
            condition,
            when_false,
            when_true,
        } => {
            scan_expression(condition, names, calls);
            scan_expression(when_false, names, calls);
            scan_expression(when_true, names, calls);
        }
        ExpressionKind::Float(_)
        | ExpressionKind::Integer(_)
        | ExpressionKind::Variable(_) => {}
    }
}

#[derive(Clone)]
struct Binding {
    constant: Option<u64>,
    mutable: bool,
    name: String,
    pointee: Option<ScalarType>,
    register: Register,
    scope: u32,
    slot: Option<u32>,
    ty: ScalarType,
}

#[derive(Copy, Clone)]
struct Value {
    pointee: Option<ScalarType>,
    register: Register,
    ty: ScalarType,
}

#[derive(Copy, Clone)]
struct Patch {
    instruction: usize,
    label: usize,
}

struct FunctionLowerer<'a> {
    addressed: Vec<String>,
    bindings: Vec<Binding>,
    body: Block,
    frame: &'a mut u32,
    function_offset: usize,
    hints: Vec<LoweredHint>,
    instructions: Vec<Instruction>,
    labels: Vec<Option<u32>>,
    language: SourceLanguage,
    name: String,
    parameters: Vec<LoweredParameter>,
    patches: Vec<Patch>,
    registers: Vec<ScalarType>,
    result: Option<ScalarType>,
    scope: u32,
    signatures: &'a [Signature],
    wrapped: bool,
}

impl<'a> FunctionLowerer<'a> {
    fn new(
        function: Function,
        language: SourceLanguage,
        signatures: &'a [Signature],
        addressed: Vec<String>,
        frame: &'a mut u32,
    ) -> Result<Self> {
        let Function {
            body,
            name,
            offset,
            parameters,
            result,
            wrapped,
        } = function;
        let mut bindings = Vec::new();
        let mut lowered_parameters = Vec::new();
        let mut registers = Vec::new();
        for (index, parameter) in parameters.into_iter().enumerate() {
            let register = Register(u32::try_from(index).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "too many function parameters"
                )
            })?);
            lowered_parameters.push(LoweredParameter {
                name: parameter.name.clone(),
                register,
                ty: parameter.ty,
            });
            let slot = if addressed.contains(&parameter.name) {
                Some(take_slot(frame)?)
            } else {
                None
            };
            bindings.push(Binding {
                constant: None,
                mutable: parameter.mutable,
                name: parameter.name,
                pointee: None,
                register,
                scope: 0,
                slot,
                ty: parameter.ty,
            });
            registers.push(parameter.ty);
        }
        Ok(Self {
            addressed,
            bindings,
            body,
            frame,
            function_offset: offset,
            hints: Vec::new(),
            instructions: Vec::new(),
            labels: Vec::new(),
            language,
            name,
            parameters: lowered_parameters,
            patches: Vec::new(),
            registers,
            result,
            scope: 0,
            signatures,
            wrapped,
        })
    }

    fn lower(mut self) -> Result<LoweredFunction> {
        for index in 0..self.bindings.len() {
            let binding = self.bindings[index].clone();
            if let Some(slot) = binding.slot {
                let offset = self.function_offset;
                self.store_slot(slot, binding.register, binding.ty, offset)?;
            }
        }
        let body = self.body.clone();
        if !self.lower_block(&body, true)? {
            bail!(
                InvalidInput,
                "function {:?} does not return on every reachable path",
                self.name
            )
        }
        self.resolve_labels()?;
        if self.wrapped {
            let end = u32::try_from(self.instructions.len()).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "function is too large"
                )
            })?;
            let index = self
                .signatures
                .iter()
                .find(|signature| signature.name == self.name)
                .map_or(0, |signature| signature.index);
            let hint =
                LoweredHint::runtime(end, index).ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidInput,
                        "wrapped function contains no instructions"
                    )
                })?;
            self.hints.push(hint);
        }
        Ok(LoweredFunction {
            hints: self.hints,
            instructions: self.instructions,
            name: self.name,
            parameters: self.parameters,
            registers: self.registers,
            result: self.result,
        })
    }

    fn lower_block(
        &mut self,
        block: &Block,
        tail_returns: bool,
    ) -> Result<bool> {
        self.scope = self.scope.checked_add(1).ok_or_else(|| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "scope depth overflow"
            )
        })?;
        let scope = self.scope;
        let mut terminated = false;
        for statement in &block.statements {
            if terminated {
                bail!(
                    InvalidInput,
                    "unreachable statement at source offset {}",
                    statement.offset
                )
            }
            terminated = self.lower_statement(statement)?;
        }
        if let Some(tail) = &block.tail {
            if terminated {
                bail!(
                    InvalidInput,
                    "unreachable tail expression at source offset {}",
                    tail.offset
                )
            }
            if tail_returns {
                let source = if let Some(result) = self.result {
                    let value = self.lower_expression(tail, Some(result))?;
                    self.require_type(value, result, "tail expression")?;
                    Some(value.register)
                } else {
                    self.lower_void_expression(tail)?;
                    None
                };
                self.instructions.push(Instruction::Return {
                    offset: tail.offset,
                    source,
                });
                terminated = true;
            } else {
                self.lower_expression_statement(tail)?;
            }
        }
        if tail_returns && !terminated && self.result.is_none() {
            self.instructions.push(Instruction::Return {
                offset: self.function_offset,
                source: None,
            });
            terminated = true;
        }
        self.bindings.retain(|binding| binding.scope != scope);
        self.scope -= 1;
        Ok(terminated)
    }

    fn lower_statement(&mut self, statement: &Statement) -> Result<bool> {
        match &statement.kind {
            StatementKind::Assign { name, value } => {
                self.lower_assignment(name, value, statement.offset)?;
                Ok(false)
            }
            StatementKind::Expression(expression) => {
                self.lower_expression_statement(expression)?;
                Ok(false)
            }
            StatementKind::If {
                condition,
                else_block,
                then_block,
            } => self.lower_if(
                condition,
                then_block,
                else_block.as_ref(),
                statement.offset,
            ),
            StatementKind::Let {
                mutable,
                name,
                ty,
                value,
            } => {
                self.lower_let(*mutable, name, *ty, value, statement.offset)?;
                Ok(false)
            }
            StatementKind::Return(expression) => {
                let source = match (self.result, expression) {
                    (Some(result), Some(expression)) => {
                        let value =
                            self.lower_expression(expression, Some(result))?;
                        self.require_type(value, result, "return expression")?;
                        Some(value.register)
                    }
                    (None, None) => None,
                    (Some(_), None) => bail!(
                        InvalidInput,
                        "value-returning function requires a return expression"
                    ),
                    (None, Some(_)) => bail!(
                        InvalidInput,
                        "void function cannot return a value"
                    ),
                };
                self.instructions.push(Instruction::Return {
                    offset: statement.offset,
                    source,
                });
                Ok(true)
            }
            StatementKind::While { body, condition } => {
                self.lower_while(condition, body, statement.offset)?;
                Ok(false)
            }
        }
    }

    fn lower_let(
        &mut self,
        mutable: bool,
        name: &str,
        declared: Option<ScalarType>,
        expression: &Expression,
        offset: usize,
    ) -> Result<()> {
        if self
            .bindings
            .iter()
            .any(|binding| binding.scope == self.scope && binding.name == name)
        {
            bail!(InvalidInput, "duplicate local variable {name:?}")
        }
        let ty = declared
            .or_else(|| self.expression_type(expression))
            .unwrap_or_else(|| expression::inferred_type(expression));
        let value = self.lower_expression(expression, Some(ty))?;
        self.require_type(value, ty, "local initializer")?;
        let destination = self.allocate_register(ty)?;
        self.instructions.push(Instruction::Move {
            destination,
            offset,
            source: value.register,
            ty,
        });
        let constant = self.constant_expression(expression);
        let slot = if self.addressed.iter().any(|taken| taken == name) {
            let slot = take_slot(self.frame)?;
            self.store_slot(slot, destination, ty, offset)?;
            Some(slot)
        } else {
            None
        };
        self.bindings.push(Binding {
            constant,
            mutable,
            name: name.into(),
            pointee: value.pointee,
            register: destination,
            scope: self.scope,
            slot,
            ty,
        });
        Ok(())
    }

    /// Writes one binding's register through to its static frame slot.
    ///
    /// A read still uses the register, and the subset has no store through a
    /// pointer, so the two copies can never disagree.
    fn store_slot(
        &mut self,
        slot: u32,
        source: Register,
        ty: ScalarType,
        offset: usize,
    ) -> Result<()> {
        let address = self.allocate_register(ScalarType::U32)?;
        self.instructions.push(Instruction::Constant {
            destination: address,
            offset,
            ty: ScalarType::U32,
            value: u64::from(slot),
        });
        self.instructions.push(Instruction::Store {
            address,
            offset,
            source,
            ty,
        });
        Ok(())
    }

    fn lower_assignment(
        &mut self,
        name: &str,
        expression: &Expression,
        offset: usize,
    ) -> Result<()> {
        let Some(index) = self.binding_index(name) else {
            bail!(InvalidInput, "unknown assignment variable {name:?}")
        };
        let binding = self.bindings[index].clone();
        if !binding.mutable {
            bail!(InvalidInput, "assignment to immutable variable {name:?}")
        }
        let constant = self.constant_expression(expression);
        let value = self.lower_expression(expression, Some(binding.ty))?;
        self.require_type(value, binding.ty, "assignment")?;
        self.instructions.push(Instruction::Move {
            destination: binding.register,
            offset,
            source: value.register,
            ty: binding.ty,
        });
        if let Some(slot) = binding.slot {
            self.store_slot(slot, binding.register, binding.ty, offset)?;
        }
        self.bindings[index].constant = constant;
        Ok(())
    }

    fn lower_if(
        &mut self,
        condition: &Expression,
        then_block: &Block,
        else_block: Option<&Block>,
        offset: usize,
    ) -> Result<bool> {
        let condition = self.lower_expression(condition, None)?;
        let snapshot = self.constants();
        let then_label = self.new_label();
        let join_label = self.new_label();
        self.branch_if(condition.register, then_label, offset, None)?;

        let else_terminated = if let Some(block) = else_block {
            self.lower_block(block, false)?
        } else {
            false
        };
        let else_constants = self.constants();
        if !else_terminated {
            self.branch(join_label, offset)?;
        }

        self.restore_constants(&snapshot);
        self.mark(then_label)?;
        let then_terminated = self.lower_block(then_block, false)?;
        let then_constants = self.constants();
        let terminated =
            else_block.is_some() && else_terminated && then_terminated;
        if !terminated {
            self.mark(join_label)?;
            let merged = match (else_terminated, then_terminated) {
                (true, false) => then_constants,
                (false, true) => else_constants,
                (false, false) => {
                    merge_constants(&else_constants, &then_constants)
                }
                (true, true) => snapshot,
            };
            self.restore_constants(&merged);
        }
        Ok(terminated)
    }

    fn lower_while(
        &mut self,
        condition: &Expression,
        body: &Block,
        offset: usize,
    ) -> Result<()> {
        let bound = self.prove_loop_bound(condition, body)?;
        let snapshot = self.constants();
        let start = u32::try_from(self.instructions.len()).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "function is too large"
            )
        })?;
        let loop_label = self.new_label();
        let body_label = self.new_label();
        let exit_label = self.new_label();
        self.mark(loop_label)?;
        let condition = self.lower_expression(condition, None)?;
        self.branch_if(
            condition.register,
            body_label,
            offset,
            Some(if bound > 1 {
                BranchPrediction::True
            } else {
                BranchPrediction::False
            }),
        )?;
        self.branch(exit_label, offset)?;
        self.mark(body_label)?;
        let body_terminated = self.lower_block(body, false)?;
        if !body_terminated {
            self.branch(loop_label, offset)?;
            let end = u32::try_from(self.instructions.len()).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "function is too large"
                )
            })?;
            let hint =
                LoweredHint::machine(start, end, bound).ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidInput,
                        "invalid finite loop hint"
                    )
                })?;
            self.hints.push(hint);
        }
        self.mark(exit_label)?;
        self.restore_constants(&snapshot);
        self.invalidate_assigned(body);
        Ok(())
    }

    fn prove_loop_bound(
        &self,
        condition: &Expression,
        body: &Block,
    ) -> Result<u64> {
        loop_bound::prove(condition, body, |name| {
            self.binding_index(name).map(|index| {
                let binding = &self.bindings[index];
                Counter {
                    initial: binding.constant,
                    mutable: binding.mutable,
                    ty: binding.ty,
                }
            })
        })
    }

    fn invalidate_assigned(&mut self, block: &Block) {
        for statement in &block.statements {
            match &statement.kind {
                StatementKind::Assign { name, .. } => {
                    if let Some(index) = self.binding_index(name) {
                        self.bindings[index].constant = None;
                    }
                }
                StatementKind::If {
                    else_block,
                    then_block,
                    ..
                } => {
                    self.invalidate_assigned(then_block);
                    if let Some(block) = else_block {
                        self.invalidate_assigned(block);
                    }
                }
                StatementKind::While { body, .. } => {
                    self.invalidate_assigned(body)
                }
                StatementKind::Expression(_)
                | StatementKind::Let { .. }
                | StatementKind::Return(_) => {}
            }
        }
    }

    fn constant_expression(&self, expression: &Expression) -> Option<u64> {
        match &expression.kind {
            ExpressionKind::Float(_) => None,
            ExpressionKind::Integer(literal) => Some(literal.value),
            ExpressionKind::Unary {
                expression,
                operator: UnaryOperator::Plus,
            } => self.constant_expression(expression),
            ExpressionKind::Variable(name) => self
                .binding_index(name)
                .and_then(|index| self.bindings[index].constant),
            _ => None,
        }
    }

    fn allocate_register(&mut self, ty: ScalarType) -> Result<Register> {
        let register =
            Register(u32::try_from(self.registers.len()).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "too many expression registers"
                )
            })?);
        self.registers.push(ty);
        Ok(register)
    }

    fn binding_index(&self, name: &str) -> Option<usize> {
        self.bindings
            .iter()
            .rposition(|binding| binding.name == name)
    }

    fn constants(&self) -> Vec<Option<u64>> {
        self.bindings
            .iter()
            .map(|binding| binding.constant)
            .collect()
    }

    fn restore_constants(&mut self, constants: &[Option<u64>]) {
        for (binding, constant) in self.bindings.iter_mut().zip(constants) {
            binding.constant = *constant;
        }
    }

    fn new_label(&mut self) -> usize {
        let label = self.labels.len();
        self.labels.push(None);
        label
    }

    fn mark(&mut self, label: usize) -> Result<()> {
        let pc = u32::try_from(self.instructions.len()).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "function is too large"
            )
        })?;
        if self.labels[label].replace(pc).is_some() {
            bail!(InvalidInput, "control-flow label was defined twice")
        }
        Ok(())
    }

    fn branch(&mut self, label: usize, offset: usize) -> Result<()> {
        let instruction = self.instructions.len();
        self.instructions
            .push(Instruction::Branch { offset, target: 0 });
        self.patches.push(Patch { instruction, label });
        Ok(())
    }

    fn branch_if(
        &mut self,
        condition: Register,
        label: usize,
        offset: usize,
        prediction: Option<BranchPrediction>,
    ) -> Result<()> {
        let instruction = self.instructions.len();
        self.instructions.push(Instruction::BranchIf {
            condition,
            offset,
            target: 0,
        });
        self.patches.push(Patch { instruction, label });
        if self.wrapped
            && let Some(prediction) = prediction
        {
            let instruction = u32::try_from(instruction).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "function is too large"
                )
            })?;
            let hint = LoweredHint::compiler(instruction, prediction)
                .ok_or_else(|| {
                    ::wasm_direct_core::error::error!(
                        InvalidInput,
                        "invalid branch hint"
                    )
                })?;
            self.hints.push(hint);
        }
        Ok(())
    }

    fn resolve_labels(&mut self) -> Result<()> {
        for patch in &self.patches {
            let target = self.labels[patch.label].ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "undefined control-flow label"
                )
            })?;
            if target as usize >= self.instructions.len() {
                bail!(
                    InvalidInput,
                    "control flow targets the end of a function"
                )
            }
            match &mut self.instructions[patch.instruction] {
                Instruction::Branch {
                    target: destination,
                    ..
                }
                | Instruction::BranchIf {
                    target: destination,
                    ..
                } => *destination = target,
                _ => bail!(InvalidInput, "control-flow patch is not a branch"),
            }
        }
        if self.instructions.is_empty() {
            bail!(
                InvalidInput,
                "function at source offset {} contains no code",
                self.function_offset
            )
        }
        Ok(())
    }

    fn require_type(
        &self,
        value: Value,
        expected: ScalarType,
        context: &str,
    ) -> Result<()> {
        if value.ty != expected {
            bail!(InvalidInput, "{context} has a mismatched integer type")
        }
        Ok(())
    }
}

fn merge_constants(
    lhs: &[Option<u64>],
    rhs: &[Option<u64>],
) -> Vec<Option<u64>> {
    lhs.iter()
        .zip(rhs)
        .map(|(lhs, rhs)| if lhs == rhs { *lhs } else { None })
        .collect()
}

#[cfg(test)]
mod tests {
    use polyasm::SourceLanguage;
    use wasm_direct_core::error::ErrorKind;

    use crate::parser::parse;

    use crate::ir::Instruction;

    use crate::lowering::lower;

    #[test]
    fn calls_branches_and_finite_loops_form_register_graphs() {
        let source = "fn run() -> i32 {\n\
            let mut x: i32 = 0;\n\
            while x < 4 { x = x + 1; }\n\
            if x == 4 { return twice(x); } else { return 0; }\n\
        }\n\
        fn twice(x: i32) -> i32 { x * 2 }";
        let program = lower(
            parse(source, SourceLanguage::Rust).unwrap(),
            SourceLanguage::Rust,
        )
        .unwrap();
        assert_eq!(program.functions.len(), 2);
        assert_eq!(program.functions[0].hints[0].value, 4);
        assert!(program.functions[0].instructions.iter().any(
            |instruction| matches!(
                instruction,
                Instruction::Call { function: 1, .. }
            )
        ));
        assert!(program.functions[0].instructions.iter().any(
            |instruction| matches!(instruction, Instruction::BranchIf { .. })
        ));
    }

    #[test]
    fn immutable_assignment_and_unbounded_loops_are_rejected() {
        let immutable = parse(
            "fn f() -> i32 { let x = 1; x = 2; x }",
            SourceLanguage::Rust,
        )
        .unwrap();
        assert_eq!(
            lower(immutable, SourceLanguage::Rust).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
        let unbounded = parse(
            "fn f(mut x: i32) -> i32 { while x < 4 { x = x + 1; } x }",
            SourceLanguage::Rust,
        )
        .unwrap();
        assert_eq!(
            lower(unbounded, SourceLanguage::Rust).unwrap_err().kind(),
            &ErrorKind::InvalidInput
        );
    }

    #[test]
    fn select_and_logical_not_are_typed() {
        let program = lower(
            parse(
                "int f(int c, int a, int b) { return !c ? a : b; }",
                SourceLanguage::C,
            )
            .unwrap(),
            SourceLanguage::C,
        )
        .unwrap();
        assert!(program.functions[0].instructions.iter().any(
            |instruction| matches!(instruction, Instruction::Select { .. })
        ));
    }
}
