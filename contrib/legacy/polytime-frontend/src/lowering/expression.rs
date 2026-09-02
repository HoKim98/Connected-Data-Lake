extern crate alloc;

use alloc::vec::Vec;

use polyasm::SourceLanguage;
use wasm_direct_core::{error::bail, result::Result};

use crate::{
    ast::{
        BinaryOperator, Expression, ExpressionKind, FloatLiteral,
        IntegerLiteral, ScalarType, UnaryOperator,
    },
    ir::{Instruction, Register},
};

use crate::lowering::{FunctionLowerer, Value};

impl FunctionLowerer<'_> {
    pub(super) fn lower_expression_statement(
        &mut self,
        expression: &Expression,
    ) -> Result<()> {
        if let ExpressionKind::Call {
            arguments: _,
            function,
        } = &expression.kind
        {
            let signature = self.signature(function)?;
            if signature.result.is_none() {
                return self.lower_void_expression(expression);
            }
        }
        self.lower_expression(expression, None)?;
        Ok(())
    }

    pub(super) fn lower_void_expression(
        &mut self,
        expression: &Expression,
    ) -> Result<()> {
        let ExpressionKind::Call {
            arguments,
            function,
        } = &expression.kind
        else {
            bail!(InvalidInput, "void tail expression must be a void call")
        };
        let signature = self.signature(function)?;
        if signature.result.is_some() {
            bail!(InvalidInput, "void tail expression returns a value")
        }
        let (first_argument, argument_count) =
            self.lower_call_arguments(&signature, arguments)?;
        self.instructions.push(Instruction::Call {
            argument_count,
            destination: None,
            first_argument,
            function: signature.index,
            offset: expression.offset,
            ty: None,
        });
        Ok(())
    }

    pub(super) fn lower_expression(
        &mut self,
        expression: &Expression,
        expected: Option<ScalarType>,
    ) -> Result<Value> {
        match &expression.kind {
            ExpressionKind::AddressOf { mutable, name } => {
                self.lower_address_of(*mutable, name, expression.offset)
            }
            ExpressionKind::Deref(operand) => {
                self.lower_deref(operand, expression.offset)
            }
            ExpressionKind::PointerCast {
                expression: operand,
                mutable,
                pointee,
            } => self.lower_pointer_cast(operand, *mutable, *pointee),
            ExpressionKind::Binary { lhs, operator, rhs } => self.lower_binary(
                lhs,
                expression.offset,
                *operator,
                rhs,
                expected,
            ),
            ExpressionKind::Call {
                arguments,
                function,
            } => self.lower_call(function, arguments, expression.offset),
            ExpressionKind::Float(literal) => {
                self.lower_float(literal, expression.offset, expected)
            }
            ExpressionKind::Integer(literal) => {
                self.lower_integer(*literal, expression.offset, expected)
            }
            ExpressionKind::Select {
                condition,
                when_false,
                when_true,
            } => self.lower_select(
                condition,
                when_true,
                when_false,
                expression.offset,
                expected,
            ),
            ExpressionKind::Unary {
                expression: operand,
                operator,
            } => self.lower_unary(
                operand,
                expression.offset,
                *operator,
                expected,
            ),
            ExpressionKind::Variable(name) => {
                let Some(index) = self.binding_index(name) else {
                    bail!(InvalidInput, "unknown expression variable {name:?}")
                };
                let binding = &self.bindings[index];
                Ok(Value {
                    pointee: binding.pointee,
                    register: binding.register,
                    ty: binding.ty,
                })
            }
        }
    }

    /// Materializes the static frame address one named place occupies.
    fn lower_address_of(
        &mut self,
        mutable: bool,
        name: &str,
        offset: usize,
    ) -> Result<Value> {
        let Some(index) = self.binding_index(name) else {
            bail!(InvalidInput, "unknown addressed variable {name:?}")
        };
        let binding = self.bindings[index].clone();
        if mutable && !binding.mutable {
            bail!(
                InvalidInput,
                "immutable variable {name:?} has no mutable address"
            )
        }
        let Some(slot) = binding.slot else {
            bail!(InvalidInput, "variable {name:?} reserved no address")
        };
        let destination = self.allocate_register(ScalarType::U32)?;
        self.instructions.push(Instruction::Constant {
            destination,
            offset,
            ty: ScalarType::U32,
            value: u64::from(slot),
        });
        Ok(Value {
            pointee: Some(binding.ty),
            register: destination,
            ty: ScalarType::U32,
        })
    }

    /// Reads the pointee out of guest memory: a real, typed, fixed-width load.
    fn lower_deref(
        &mut self,
        operand: &Expression,
        offset: usize,
    ) -> Result<Value> {
        let address = self.lower_expression(operand, None)?;
        let Some(ty) = address.pointee else {
            bail!(InvalidInput, "dereferenced value is not a raw pointer")
        };
        let destination = self.allocate_register(ty)?;
        self.instructions.push(Instruction::Load {
            address: address.register,
            destination,
            offset,
            ty,
        });
        Ok(Value {
            pointee: None,
            register: destination,
            ty,
        })
    }

    /// Retypes a reference as a raw pointer without changing its address.
    ///
    /// A shared reference cannot become a `*mut`, and no integer can become a
    /// pointer at all, so every pointer names a slot this function reserved.
    fn lower_pointer_cast(
        &mut self,
        operand: &Expression,
        mutable: bool,
        pointee: ScalarType,
    ) -> Result<Value> {
        if mutable
            && !matches!(
                operand.kind,
                ExpressionKind::AddressOf { mutable: true, .. }
            )
        {
            bail!(
                InvalidInput,
                "a shared reference cannot become a mutable raw pointer"
            )
        }
        let value = self.lower_expression(operand, None)?;
        if value.pointee != Some(pointee) {
            bail!(InvalidInput, "raw pointer cast changes the pointee type")
        }
        Ok(value)
    }

    fn lower_binary(
        &mut self,
        lhs: &Expression,
        offset: usize,
        operator: BinaryOperator,
        rhs: &Expression,
        expected: Option<ScalarType>,
    ) -> Result<Value> {
        let operand_type = self
            .expression_type(lhs)
            .or_else(|| self.expression_type(rhs))
            .or(if operator.is_comparison() {
                None
            } else {
                expected
            })
            .unwrap_or_else(|| default_type(lhs, rhs));
        if operand_type.is_float()
            && !operator.is_comparison()
            && !matches!(
                operator,
                BinaryOperator::Add
                    | BinaryOperator::Divide
                    | BinaryOperator::Multiply
                    | BinaryOperator::Subtract
            )
        {
            bail!(InvalidInput, "operation is not defined for floating point")
        }
        let lhs = self.lower_expression(lhs, Some(operand_type))?;
        let rhs = self.lower_expression(rhs, Some(operand_type))?;
        if lhs.ty != rhs.ty {
            bail!(InvalidInput, "binary operands have different scalar types")
        }
        let ty = if operator.is_comparison() {
            ScalarType::I32
        } else {
            lhs.ty
        };
        let destination = self.allocate_register(ty)?;
        self.instructions.push(Instruction::Binary {
            destination,
            lhs: lhs.register,
            offset,
            operator,
            rhs: rhs.register,
            ty: lhs.ty,
        });
        Ok(Value {
            pointee: None,
            register: destination,
            ty,
        })
    }

    fn lower_call(
        &mut self,
        function: &str,
        arguments: &[Expression],
        offset: usize,
    ) -> Result<Value> {
        let signature = self.signature(function)?;
        let Some(result) = signature.result else {
            bail!(
                InvalidInput,
                "void function {function:?} is used as a value"
            )
        };
        let (first_argument, argument_count) =
            self.lower_call_arguments(&signature, arguments)?;
        let destination = self.allocate_register(result)?;
        self.instructions.push(Instruction::Call {
            argument_count,
            destination: Some(destination),
            first_argument,
            function: signature.index,
            offset,
            ty: Some(result),
        });
        Ok(Value {
            pointee: None,
            register: destination,
            ty: result,
        })
    }

    fn lower_call_arguments(
        &mut self,
        signature: &super::Signature,
        arguments: &[Expression],
    ) -> Result<(Register, u16)> {
        if arguments.len() != signature.parameters.len() {
            bail!(
                InvalidInput,
                "call to {:?} has the wrong argument count",
                signature.name
            )
        }
        let mut values = Vec::new();
        for (argument, &ty) in arguments.iter().zip(&signature.parameters) {
            let value = self.lower_expression(argument, Some(ty))?;
            self.require_type(value, ty, "call argument")?;
            values.push((argument.offset, value));
        }
        let first_argument = if values.is_empty() {
            Register(u32::from(u16::MAX))
        } else {
            Register(u32::try_from(self.registers.len()).map_err(|_| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "too many call argument registers"
                )
            })?)
        };
        for (argument_offset, value) in values {
            let destination = self.allocate_register(value.ty)?;
            self.instructions.push(Instruction::Move {
                destination,
                offset: argument_offset,
                source: value.register,
                ty: value.ty,
            });
        }
        let count = u16::try_from(arguments.len()).map_err(|_| {
            ::wasm_direct_core::error::error!(
                InvalidInput,
                "too many call arguments"
            )
        })?;
        Ok((first_argument, count))
    }

    fn signature(&self, function: &str) -> Result<super::Signature> {
        self.signatures
            .iter()
            .find(|signature| signature.name == function)
            .cloned()
            .ok_or_else(|| {
                ::wasm_direct_core::error::error!(
                    InvalidInput,
                    "unknown source function {function:?}"
                )
            })
    }

    fn lower_select(
        &mut self,
        condition: &Expression,
        when_true: &Expression,
        when_false: &Expression,
        offset: usize,
        expected: Option<ScalarType>,
    ) -> Result<Value> {
        if !is_speculatable(when_true) || !is_speculatable(when_false) {
            bail!(
                InvalidInput,
                "select arms must be side-effect-free and non-trapping"
            )
        }
        let condition = self.lower_expression(condition, None)?;
        let ty = self
            .expression_type(when_true)
            .or_else(|| self.expression_type(when_false))
            .or(expected)
            .unwrap_or_else(|| default_type(when_true, when_false));
        let when_true = self.lower_expression(when_true, Some(ty))?;
        let when_false = self.lower_expression(when_false, Some(ty))?;
        self.require_type(when_true, ty, "select arm")?;
        self.require_type(when_false, ty, "select arm")?;
        let destination = self.allocate_register(ty)?;
        self.instructions.push(Instruction::Select {
            condition: condition.register,
            destination,
            offset,
            ty,
            when_false: when_false.register,
            when_true: when_true.register,
        });
        Ok(Value {
            pointee: None,
            register: destination,
            ty,
        })
    }

    fn lower_integer(
        &mut self,
        literal: IntegerLiteral,
        offset: usize,
        expected: Option<ScalarType>,
    ) -> Result<Value> {
        self.lower_integer_inner(literal, offset, expected, false)
    }

    fn lower_integer_inner(
        &mut self,
        literal: IntegerLiteral,
        offset: usize,
        expected: Option<ScalarType>,
        allow_signed_minimum: bool,
    ) -> Result<Value> {
        let ty = literal.ty.or(expected).unwrap_or(ScalarType::I32);
        if !ty.is_integer() {
            bail!(InvalidInput, "integer literal requires an integer type")
        }
        let fits = match ty {
            ScalarType::I32 => {
                literal.value
                    <= i32::MAX as u64 + u64::from(allow_signed_minimum)
            }
            ScalarType::I64 => {
                literal.value
                    <= i64::MAX as u64 + u64::from(allow_signed_minimum)
            }
            ScalarType::U32 => literal.value <= u32::MAX as u64,
            ScalarType::U64 => true,
            ScalarType::F32 | ScalarType::F64 => unreachable!(),
        };
        if !fits {
            bail!(InvalidInput, "integer literal does not fit inferred type")
        }
        let destination = self.allocate_register(ty)?;
        self.instructions.push(Instruction::Constant {
            destination,
            offset,
            ty,
            value: literal.value,
        });
        Ok(Value {
            pointee: None,
            register: destination,
            ty,
        })
    }

    fn lower_float(
        &mut self,
        literal: &FloatLiteral,
        offset: usize,
        expected: Option<ScalarType>,
    ) -> Result<Value> {
        let ty = literal.ty.or(expected).unwrap_or(ScalarType::F64);
        let value = match ty {
            ScalarType::F32 => literal.text.parse::<f32>().map_or_else(
                |_| None,
                |value| value.is_finite().then_some(value.to_bits() as u64),
            ),
            ScalarType::F64 => literal.text.parse::<f64>().map_or_else(
                |_| None,
                |value| value.is_finite().then_some(value.to_bits()),
            ),
            _ => None,
        };
        let Some(value) = value else {
            bail!(
                InvalidInput,
                "floating literal requires a finite float type"
            )
        };
        let destination = self.allocate_register(ty)?;
        self.instructions.push(Instruction::Constant {
            destination,
            offset,
            ty,
            value,
        });
        Ok(Value {
            pointee: None,
            register: destination,
            ty,
        })
    }

    fn lower_unary(
        &mut self,
        expression: &Expression,
        offset: usize,
        operator: UnaryOperator,
        expected: Option<ScalarType>,
    ) -> Result<Value> {
        let source = match &expression.kind {
            ExpressionKind::Integer(literal)
                if operator == UnaryOperator::Negate =>
            {
                self.lower_integer_inner(
                    *literal,
                    expression.offset,
                    expected,
                    true,
                )?
            }
            _ => self.lower_expression(expression, expected)?,
        };
        match operator {
            UnaryOperator::Plus => Ok(source),
            UnaryOperator::Negate => {
                if self.language == SourceLanguage::Rust
                    && source.ty.is_integer()
                    && !source.ty.is_signed()
                {
                    bail!(
                        InvalidInput,
                        "Rust cannot negate an unsigned integer"
                    )
                }
                let destination = self.allocate_register(source.ty)?;
                self.instructions.push(Instruction::Negate {
                    destination,
                    offset,
                    source: source.register,
                    ty: source.ty,
                });
                Ok(Value {
                    pointee: None,
                    register: destination,
                    ty: source.ty,
                })
            }
            UnaryOperator::BitNot => {
                if !source.ty.is_integer() {
                    bail!(InvalidInput, "bitwise not requires an integer")
                }
                let destination = self.allocate_register(source.ty)?;
                self.instructions.push(Instruction::Not {
                    destination,
                    offset,
                    source: source.register,
                    ty: source.ty,
                });
                Ok(Value {
                    pointee: None,
                    register: destination,
                    ty: source.ty,
                })
            }
            UnaryOperator::LogicalNot => {
                let destination_zero = self.allocate_register(source.ty)?;
                self.instructions.push(Instruction::Constant {
                    destination: destination_zero,
                    offset,
                    ty: source.ty,
                    value: 0,
                });
                let destination = self.allocate_register(ScalarType::I32)?;
                self.instructions.push(Instruction::Binary {
                    destination,
                    lhs: source.register,
                    offset,
                    operator: BinaryOperator::Equal,
                    rhs: destination_zero,
                    ty: source.ty,
                });
                Ok(Value {
                    pointee: None,
                    register: destination,
                    ty: ScalarType::I32,
                })
            }
        }
    }

    /// Returns the pointee one raw-pointer expression names, if it is one.
    fn pointee_type(&self, expression: &Expression) -> Option<ScalarType> {
        match &expression.kind {
            ExpressionKind::AddressOf { name, .. } => self
                .binding_index(name)
                .map(|index| self.bindings[index].ty),
            ExpressionKind::PointerCast { pointee, .. } => Some(*pointee),
            ExpressionKind::Variable(name) => self
                .binding_index(name)
                .and_then(|index| self.bindings[index].pointee),
            _ => None,
        }
    }

    pub(super) fn expression_type(
        &self,
        expression: &Expression,
    ) -> Option<ScalarType> {
        match &expression.kind {
            ExpressionKind::AddressOf { .. }
            | ExpressionKind::PointerCast { .. } => Some(ScalarType::U32),
            ExpressionKind::Deref(operand) => self.pointee_type(operand),
            ExpressionKind::Binary { lhs, operator, rhs } => {
                if operator.is_comparison() {
                    Some(ScalarType::I32)
                } else {
                    self.expression_type(lhs)
                        .or_else(|| self.expression_type(rhs))
                }
            }
            ExpressionKind::Call { function, .. } => self
                .signatures
                .iter()
                .find(|signature| signature.name == *function)
                .and_then(|signature| signature.result),
            ExpressionKind::Float(literal) => literal.ty,
            ExpressionKind::Integer(literal) => literal.ty,
            ExpressionKind::Select {
                when_false,
                when_true,
                ..
            } => self
                .expression_type(when_true)
                .or_else(|| self.expression_type(when_false)),
            ExpressionKind::Unary {
                expression,
                operator,
            } => {
                if *operator == UnaryOperator::LogicalNot {
                    Some(ScalarType::I32)
                } else {
                    self.expression_type(expression)
                }
            }
            ExpressionKind::Variable(name) => self
                .binding_index(name)
                .map(|index| self.bindings[index].ty),
        }
    }
}

fn is_speculatable(expression: &Expression) -> bool {
    match &expression.kind {
        ExpressionKind::AddressOf { .. } => true,
        ExpressionKind::Deref(_) => false,
        ExpressionKind::PointerCast { expression, .. } => {
            is_speculatable(expression)
        }
        ExpressionKind::Binary { lhs, operator, rhs } => {
            !matches!(
                operator,
                BinaryOperator::Divide | BinaryOperator::Remainder
            ) && is_speculatable(lhs)
                && is_speculatable(rhs)
        }
        ExpressionKind::Call { .. } => false,
        ExpressionKind::Float(_) => true,
        ExpressionKind::Select {
            condition,
            when_false,
            when_true,
        } => {
            is_speculatable(condition)
                && is_speculatable(when_false)
                && is_speculatable(when_true)
        }
        ExpressionKind::Unary { expression, .. } => is_speculatable(expression),
        ExpressionKind::Integer(_) | ExpressionKind::Variable(_) => true,
    }
}

fn default_type(lhs: &Expression, rhs: &Expression) -> ScalarType {
    if has_float_syntax(lhs) || has_float_syntax(rhs) {
        ScalarType::F64
    } else {
        ScalarType::I32
    }
}

pub(super) fn inferred_type(expression: &Expression) -> ScalarType {
    if has_float_syntax(expression) {
        ScalarType::F64
    } else {
        ScalarType::I32
    }
}

fn has_float_syntax(expression: &Expression) -> bool {
    match &expression.kind {
        ExpressionKind::AddressOf { .. }
        | ExpressionKind::Deref(_)
        | ExpressionKind::PointerCast { .. } => false,
        ExpressionKind::Binary { lhs, rhs, .. } => {
            has_float_syntax(lhs) || has_float_syntax(rhs)
        }
        ExpressionKind::Float(_) => true,
        ExpressionKind::Select {
            when_false,
            when_true,
            ..
        } => has_float_syntax(when_false) || has_float_syntax(when_true),
        ExpressionKind::Unary { expression, .. } => {
            has_float_syntax(expression)
        }
        ExpressionKind::Call { .. }
        | ExpressionKind::Integer(_)
        | ExpressionKind::Variable(_) => false,
    }
}
