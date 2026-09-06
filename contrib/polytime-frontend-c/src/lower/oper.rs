//! C's operators, and the one call spelling.
//!
//! # Pointer arithmetic is scaling, and scaling is the only difference
//!
//! C says `p + n` moves `n` objects and `i + n` moves `n`, and the whole of
//! that difference here is one shift or one multiply inserted before the add.
//! Everything after it (the add itself, the width the answer is brought back
//! to, where it is stored) is the same lowering, which is why there is one
//! arithmetic path and not two.
//!
//! # A call spills, because a call may write anything
//!
//! PolyASM's frame-save spellings can preserve the saved bank and nothing
//! else, so every temporary held when a call is reached would be lost. This
//! module asks the register file which temporaries are held, writes exactly
//! those into the frame's spill area, makes the call, and reads them back.
//! A record whose calls are statements rather than sub-expressions holds
//! nothing at the call and so spills nothing, which is the ordinary case.

use ::alloc::vec::Vec;
use ::polyasm_format::{
    bank::IntegerFile,
    executable::Opcode,
    operands::{self, OpCode},
    register::{Banked, Register},
    syscall,
};
use ::polytime_core::portable::abi::INTEGER_ARGUMENT_REGISTERS;
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    clang::{BinaryOperator, Cursor, CursorKind, TypeKind, UnaryOperator},
    layout::{Scalar, Shape, is_array, shape_of, stride_of},
    lower::{
        Callee,
        body::Body,
        expr::{Place, Value},
        frame_displacement,
        regs::Bank,
    },
};

impl Body<'_, '_> {
    /// Answers a value the caller may write over, given where it came from.
    ///
    /// A register-resident local is its own working register: an operator
    /// applied to one writes the answer straight back into it, and the store
    /// that follows is then a move of a register onto itself and emits
    /// nothing. Anything else is copied into a temporary first, because
    /// writing over it would change an object the C did not name.
    ///
    /// # Errors
    ///
    /// Answers `Err` where no temporary is free.
    pub fn working(&mut self, place: Place, value: Value) -> Result<Value> {
        if matches!(place, Place::Register { .. }) {
            return Ok(Value {
                register: value.register,
                scalar: value.scalar,
                owned: true,
            });
        }
        self.owned(value)
    }

    /// Writes one value into one place.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the place holds an aggregate, which no single
    /// register carries.
    pub fn write(&mut self, place: Place, value: Value) -> Result<()> {
        match place {
            Place::Register { register, scalar } => {
                let converted = self.convert(value, scalar)?;
                let bank = converted.bank();
                self.transfer(bank, register, converted.register)?;
                self.release(converted);
                Ok(())
            }
            Place::Memory {
                base,
                offset,
                shape,
                ..
            } => {
                let Some(scalar) = shape.scalar() else {
                    bail!(
                        Unsupported,
                        "an aggregate is assigned by copying, not by one \
                         store (line {})",
                        self.site.line,
                    )
                };
                let converted = self.convert(value, scalar)?;
                self.store(converted.register, base, offset, scalar)?;
                self.release(converted);
                Ok(())
            }
        }
    }

    /// Lowers one unary operator.
    ///
    /// The result type is shaped before any arm runs. No arm needs the shape
    /// itself, so the call is kept for the refusal alone: an operator whose
    /// result PolyASM has no shape for is turned away before an arm has spent
    /// a register on it.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an operator with no PolyASM spelling, and where the
    /// result type has no PolyASM shape.
    pub fn unary(&mut self, cursor: Cursor) -> Result<Value> {
        let operator = self.lowering.unit.unary_operator(cursor);
        let parts = self.lowering.unit.parts(cursor);
        let Some(operand) = parts.first().copied() else {
            bail!(InvalidData, "a unary operator with no operand")
        };
        shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?;
        match operator {
            UnaryOperator::Plus | UnaryOperator::Extension => {
                self.value(operand)
            }
            UnaryOperator::AddressOf => {
                let place = self.place(operand)?;
                self.address(place)
            }
            UnaryOperator::Dereference => {
                let place = self.place(cursor)?;
                let value = self.read(place)?;
                self.release_place(place);
                Ok(value)
            }
            UnaryOperator::Minus => {
                let value = self.value(operand)?;
                let owned = self.owned(value)?;
                let opcode = match owned.scalar {
                    Scalar::Single => Opcode::Fneg32,
                    Scalar::Double => Opcode::Fneg64,
                    _ => Opcode::Xneg64,
                };
                self.emit(
                    opcode,
                    Self::pack(&[owned.register, owned.register]),
                    0,
                    0,
                    None,
                )?;
                self.normalize(owned.register, owned.scalar)?;
                Ok(owned)
            }
            UnaryOperator::BitNot => {
                let value = self.value(operand)?;
                let owned = self.owned(value)?;
                self.emit(
                    Opcode::XBnot64,
                    Self::pack(&[owned.register, owned.register]),
                    0,
                    0,
                    None,
                )?;
                self.normalize(owned.register, owned.scalar)?;
                Ok(owned)
            }
            UnaryOperator::LogicalNot => {
                let value = self.value(operand)?;
                let value = self.truth(value)?;
                let owned = self.owned(value)?;
                let zero = self.registers.take(Bank::Integer)?;
                self.constant(zero, 0)?;
                self.emit(
                    Opcode::Xeq64,
                    Self::pack(&[owned.register, owned.register, zero]),
                    0,
                    0,
                    None,
                )?;
                self.registers.release(Bank::Integer, zero);
                Ok(Value {
                    register: owned.register,
                    scalar: crate::consts::PREDICATE,
                    owned: true,
                })
            }
            UnaryOperator::PreIncrement
            | UnaryOperator::PreDecrement
            | UnaryOperator::PostIncrement
            | UnaryOperator::PostDecrement => {
                let adding = matches!(
                    operator,
                    UnaryOperator::PreIncrement | UnaryOperator::PostIncrement
                );
                let after = matches!(
                    operator,
                    UnaryOperator::PreIncrement | UnaryOperator::PreDecrement
                );
                self.step_by_one(operand, adding, after)
            }
            other => bail!(
                Unsupported,
                "no PolyASM spelling for the unary operator `{other:?}` \
                 (line {})",
                self.site.line,
            ),
        }
    }

    /// Lowers `++` and `--`, in both their prefix and postfix forms.
    ///
    /// All four are one function because they differ in exactly two bits: which
    /// direction the step goes, and whether the answer is the value before or
    /// after. Writing them separately is how the postfix forms come to differ
    /// in some other way by accident.
    ///
    /// The postfix forms copy the value before stepping into a register of
    /// their own, because the place is overwritten by the step and the copy is
    /// the only thing that survives it. The prefix forms take no copy,
    /// which is why `held` is `None` there.
    fn step_by_one(
        &mut self,
        operand: Cursor,
        adding: bool,
        answer_after: bool,
    ) -> Result<Value> {
        let place = self.place(operand)?;
        let before = self.read(place)?;
        let before = self.working(place, before)?;
        let scalar = before.scalar;
        let held = if answer_after {
            None
        } else {
            let register = self.registers.take(before.bank())?;
            self.transfer(before.bank(), register, before.register)?;
            Some(Value {
                register,
                scalar,
                owned: true,
            })
        };
        let ty = self.lowering.unit.ty(operand);
        if matches!(self.lowering.unit.type_kind(ty), TypeKind::Pointer) {
            let stride = stride_of(self.lowering.unit, ty)?;
            let one = self.registers.take(Bank::Integer)?;
            self.constant(one, 1)?;
            let step = Value {
                register: one,
                scalar: Scalar::Pointer,
                owned: true,
            };
            self.scale(before.register, step, stride, adding)?;
        } else if scalar.floating() {
            let one = self.registers.take(Bank::Floating)?;
            let opcode = if scalar == Scalar::Single {
                Opcode::FConst32
            } else {
                Opcode::FConst64
            };
            if scalar == Scalar::Single {
                self.emit(
                    opcode,
                    Self::pack(&[one]),
                    0,
                    u32::from_le_bytes(1.0_f32.to_le_bytes()),
                    None,
                )?;
            } else {
                self.emit(
                    opcode,
                    Self::pack(&[one]),
                    i64::from_le_bytes(1.0_f64.to_le_bytes()),
                    0,
                    None,
                )?;
            }
            let opcode = match (scalar, adding) {
                (Scalar::Single, true) => Opcode::Fadd32,
                (Scalar::Single, false) => Opcode::Fsub32,
                (_, true) => Opcode::Fadd64,
                (_, false) => Opcode::Fsub64,
            };
            self.emit(
                opcode,
                Self::pack(&[before.register, before.register, one]),
                0,
                0,
                None,
            )?;
            self.registers.release(Bank::Floating, one);
        } else {
            let opcode = if adding {
                Opcode::Xadd64U8
            } else {
                Opcode::Xsub64U8
            };
            self.emit(
                opcode,
                Self::pack(&[before.register, before.register]),
                1,
                0,
                None,
            )?;
            self.normalize(before.register, scalar)?;
        }
        self.write(place, before)?;
        self.release_place(place);
        match held {
            None => Ok(before),
            Some(held) => {
                self.release(before);
                Ok(held)
            }
        }
    }

    /// Lowers one binary operator.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an operator with no PolyASM spelling.
    pub fn binary(&mut self, cursor: Cursor) -> Result<Value> {
        let operator = self.lowering.unit.binary_operator(cursor);
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "a binary operator with fewer than two parts")
        }
        let (left, right) = (parts[0], parts[1]);
        match operator {
            BinaryOperator::Assign => self.assign(left, right),
            BinaryOperator::Comma => {
                let discarded = self.value(left)?;
                self.release(discarded);
                self.value(right)
            }
            BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr => self
                .short_circuit(
                    left,
                    right,
                    operator == BinaryOperator::LogicalAnd,
                ),
            operator => self.arithmetic(cursor, operator, left, right),
        }
    }

    /// Lowers one compound assignment.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an operator with no PolyASM spelling.
    pub fn compound(&mut self, cursor: Cursor) -> Result<Value> {
        let BinaryOperator::AssignWith(operator) =
            self.lowering.unit.binary_operator(cursor)
        else {
            bail!(
                Unsupported,
                "a compound assignment clang did not name (line {})",
                self.site.line,
            )
        };
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "a compound assignment with no right operand")
        }
        let place = self.place(parts[0])?;
        let current = self.read(place)?;
        let current = self.working(place, current)?;
        let ty = self.lowering.unit.ty(parts[0]);
        let answer =
            if matches!(self.lowering.unit.type_kind(ty), TypeKind::Pointer)
                && matches!(
                    *operator,
                    BinaryOperator::Add | BinaryOperator::Subtract
                )
            {
                let stride = stride_of(self.lowering.unit, ty)?;
                let step = self.value(parts[1])?;
                self.scale(
                    current.register,
                    step,
                    stride,
                    *operator == BinaryOperator::Add,
                )?;
                current
            } else {
                let right = self.value(parts[1])?;
                let right = self.convert(right, current.scalar)?;
                self.apply(*operator, current, right, current.scalar)?
            };
        self.write(place, answer)?;
        self.release_place(place);
        Ok(answer)
    }

    /// Lowers `=`, for scalars and for aggregates alike.
    ///
    /// An aggregate is copied bytewise and answers its own address, because C's
    /// assignment yields the object assigned to and an aggregate has no
    /// register form. A scalar is converted to the destination's type first,
    /// the conversion belongs to the assignment, so `char c = 300;` truncates
    /// here rather than storing a wider value into a narrower home.
    fn assign(&mut self, left: Cursor, right: Cursor) -> Result<Value> {
        let place = self.place(left)?;
        if let Shape::Aggregate { bytes, align } = place.shape() {
            let source = self.place(right)?;
            self.copy(place, source, bytes, align)?;
            self.release_place(source);
            let answer = self.address(place)?;
            return Ok(answer);
        }
        let value = self.value(right)?;
        let value = match place.shape().scalar() {
            None => value,
            Some(scalar) => self.convert(value, scalar)?,
        };
        self.write(place, value)?;
        self.release_place(place);
        Ok(value)
    }

    /// Copies one aggregate into another, one register-wide store at a time.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the aggregate is wider than
    /// [`crate::Options::inline_copy_bytes`], which is refused rather than
    /// turned into a loop: a loop the frontend wrote would put instructions
    /// in a record that the C never spelled and that no cost model could
    /// attribute.
    pub fn copy(
        &mut self,
        into: Place,
        from: Place,
        bytes: u32,
        align: u32,
    ) -> Result<()> {
        if bytes > self.lowering.options.inline_copy_bytes {
            bail!(
                Unsupported,
                "a {bytes}-byte aggregate copy is past the inline limit \
                 (line {})",
                self.site.line,
            )
        }
        let (
            Place::Memory {
                base: into_base,
                offset: into_offset,
                ..
            },
            Place::Memory {
                base: from_base,
                offset: from_offset,
                ..
            },
        ) = (into, from)
        else {
            bail!(Other, "an aggregate copy between registers")
        };
        let width = if align >= 8 && bytes % 8 == 0 {
            8
        } else if align >= 4 && bytes % 4 == 0 {
            4
        } else if align >= 2 && bytes % 2 == 0 {
            2
        } else {
            1
        };
        let scalar = Scalar::Integer {
            bytes: width,
            signed: false,
        };
        let carrier = self.registers.take(Bank::Integer)?;
        let mut moved = 0_u32;
        while moved < bytes {
            let Ok(step) = i32::try_from(moved) else {
                bail!(
                    Unsupported,
                    "an inline copy reaches past the displacement a load can \
                     carry",
                )
            };
            let (Some(from), Some(into)) =
                (from_offset.checked_add(step), into_offset.checked_add(step))
            else {
                bail!(
                    Unsupported,
                    "an inline copy reaches past the displacement a load can \
                     carry",
                )
            };
            self.load(carrier, from_base, from, scalar)?;
            self.store(carrier, into_base, into, scalar)?;
            moved += width;
        }
        self.registers.release(Bank::Integer, carrier);
        Ok(())
    }

    /// Lowers `&&` and `||`, evaluating the right operand only when it matters.
    ///
    /// The two differ only in which way the early branch tests, which is the
    /// `conjunction` flag. That the right side is emitted *after* that branch
    /// is the whole semantics: C requires the second operand not to be
    /// evaluated when the first decides, and an operand with a side effect
    /// makes the difference observable.
    ///
    /// The answer is normalised to zero or one with a comparison rather than
    /// left as the operand's own value, because C says these yield `int` 0
    /// or 1 and not the operand.
    fn short_circuit(
        &mut self,
        left: Cursor,
        right: Cursor,
        conjunction: bool,
    ) -> Result<Value> {
        let answer = self.registers.take(Bank::Integer)?;
        let first = self.value(left)?;
        let first = self.truth(first)?;
        self.mov(answer, first.register)?;
        self.release(first);
        let decided = if conjunction {
            self.branch_if_zero(answer)?
        } else {
            self.branch_if_nonzero(answer)?
        };
        let second = self.value(right)?;
        let second = self.truth(second)?;
        let zero = self.registers.take(Bank::Integer)?;
        self.constant(zero, 0)?;
        self.emit(
            Opcode::Xneq64,
            Self::pack(&[answer, second.register, zero]),
            0,
            0,
            None,
        )?;
        self.registers.release(Bank::Integer, zero);
        self.release(second);
        self.land(decided)?;
        Ok(Value {
            register: answer,
            scalar: crate::consts::PREDICATE,
            owned: true,
        })
    }

    /// Lowers one `?:`.
    ///
    /// Two arms and a branch, because C promises that
    /// only the taken arm is evaluated and a select evaluates both.
    ///
    /// # Errors
    ///
    /// Answers `Err` where an arm has no PolyASM spelling.
    pub fn conditional(&mut self, cursor: Cursor) -> Result<Value> {
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 3 {
            bail!(InvalidData, "a `?:` with fewer than three parts")
        }
        let scalar =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?
                .scalar()
                .unwrap_or(Scalar::Pointer);
        let bank = if scalar.floating() {
            Bank::Floating
        } else {
            Bank::Integer
        };
        let answer = self.registers.take(bank)?;
        let condition = self.value(parts[0])?;
        let condition = self.truth(condition)?;
        let otherwise = self.branch_if_zero(condition.register)?;
        self.release(condition);
        let taken = self.value(parts[1])?;
        let taken = self.convert(taken, scalar)?;
        self.transfer(bank, answer, taken.register)?;
        self.release(taken);
        let joined = self.jump()?;
        self.land(otherwise)?;
        let untaken = self.value(parts[2])?;
        let untaken = self.convert(untaken, scalar)?;
        self.transfer(bank, answer, untaken.register)?;
        self.release(untaken);
        self.land(joined)?;
        Ok(Value {
            register: answer,
            scalar,
            owned: true,
        })
    }

    /// Lowers a binary arithmetic operator, pointer arithmetic included.
    ///
    /// Whether either side addresses is decided before anything is emitted,
    /// because pointer arithmetic scales by the pointee's stride and integer
    /// arithmetic does not, and the two are the same operator in the source. An
    /// array counts as addressing here for the same reason it does in a
    /// subscript: it decays.
    fn arithmetic(
        &mut self,
        cursor: Cursor,
        operator: BinaryOperator,
        left: Cursor,
        right: Cursor,
    ) -> Result<Value> {
        let left_type = self.lowering.unit.ty(left);
        let right_type = self.lowering.unit.ty(right);
        let left_addresses = matches!(
            self.lowering.unit.type_kind(left_type),
            TypeKind::Pointer
        ) || is_array(self.lowering.unit, left_type);
        let right_addresses = matches!(
            self.lowering.unit.type_kind(right_type),
            TypeKind::Pointer
        ) || is_array(self.lowering.unit, right_type);
        if left_addresses
            && right_addresses
            && operator == BinaryOperator::Subtract
        {
            return self.difference(left, right, left_type);
        }
        if (left_addresses || right_addresses)
            && matches!(
                operator,
                BinaryOperator::Add | BinaryOperator::Subtract
            )
        {
            let (holder, step, ty) = if left_addresses {
                (left, right, left_type)
            } else {
                (right, left, right_type)
            };
            let stride = stride_of(self.lowering.unit, ty)?;
            let base = self.value(holder)?;
            let base = self.owned(base)?;
            let offset = self.value(step)?;
            self.scale(
                base.register,
                offset,
                stride,
                operator == BinaryOperator::Add,
            )?;
            return Ok(Value {
                register: base.register,
                scalar: Scalar::Pointer,
                owned: true,
            });
        }
        let answer =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?
                .scalar()
                .unwrap_or(crate::consts::PREDICATE);
        let first = self.value(left)?;
        let second = self.value(right)?;
        let operand = if matches!(
            operator,
            BinaryOperator::Less
                | BinaryOperator::Greater
                | BinaryOperator::LessEqual
                | BinaryOperator::GreaterEqual
                | BinaryOperator::Equal
                | BinaryOperator::NotEqual
        ) {
            first.scalar
        } else {
            answer
        };
        let second = if matches!(
            operator,
            BinaryOperator::ShiftLeft | BinaryOperator::ShiftRight
        ) {
            second
        } else {
            self.convert(second, operand)?
        };
        self.apply(operator, first, second, operand)
    }

    /// Lowers pointer minus pointer, which answers a count of elements.
    ///
    /// The subtraction is done in bytes and then divided by the stride, which
    /// is what makes `p - q` the number of elements between them rather
    /// than the number of bytes. A power-of-two stride becomes a shift,
    /// since this is the one division C's semantics guarantee is exact.
    fn difference(
        &mut self,
        left: Cursor,
        right: Cursor,
        ty: crate::clang::Type,
    ) -> Result<Value> {
        let stride = stride_of(self.lowering.unit, ty)?;
        let first = self.value(left)?;
        let first = self.owned(first)?;
        let second = self.value(right)?;
        self.emit(
            Opcode::Xsub64,
            Self::pack(&[first.register, first.register, second.register]),
            0,
            0,
            None,
        )?;
        self.release(second);
        if stride > 1 {
            if stride.is_power_of_two() {
                let Ok(shift) = u8::try_from(stride.trailing_zeros()) else {
                    bail!(
                        Unsupported,
                        "an element stride wider than a shift can name",
                    )
                };
                self.emit(
                    Opcode::Xshr64SU6,
                    Self::pack(&[first.register, first.register]),
                    0,
                    u32::from(shift),
                    None,
                )?;
            } else {
                let divisor = self.registers.take(Bank::Integer)?;
                self.constant(divisor, i64::from(stride))?;
                self.emit(
                    Opcode::XDiv64S,
                    Self::pack(&[first.register, first.register, divisor]),
                    0,
                    0,
                    None,
                )?;
                self.registers.release(Bank::Integer, divisor);
            }
        }
        Ok(Value {
            register: first.register,
            scalar: Scalar::Integer {
                bytes: 8,
                signed: true,
            },
            owned: true,
        })
    }

    /// Applies one operator to two evaluated operands.
    ///
    /// `operand` is the type the comparison or the arithmetic is done in,
    /// which is not the type of the answer: a comparison of two `unsigned`
    /// answers an `int` and is still an unsigned comparison.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an operator with no PolyASM spelling.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per operator, and nothing else"
    )]
    pub fn apply(
        &mut self,
        operator: BinaryOperator,
        left: Value,
        right: Value,
        operand: Scalar,
    ) -> Result<Value> {
        let compares = matches!(
            operator,
            BinaryOperator::Less
                | BinaryOperator::Greater
                | BinaryOperator::LessEqual
                | BinaryOperator::GreaterEqual
                | BinaryOperator::Equal
                | BinaryOperator::NotEqual
        );
        let swap = matches!(
            operator,
            BinaryOperator::Greater | BinaryOperator::GreaterEqual
        );
        let (first, second) = if swap {
            (right.register, left.register)
        } else {
            (left.register, right.register)
        };
        if operand.floating() {
            let single = operand == Scalar::Single;
            let opcode = match operator {
                BinaryOperator::Add if single => Opcode::Fadd32,
                BinaryOperator::Add => Opcode::Fadd64,
                BinaryOperator::Subtract if single => Opcode::Fsub32,
                BinaryOperator::Subtract => Opcode::Fsub64,
                BinaryOperator::Multiply if single => Opcode::Fmul32,
                BinaryOperator::Multiply => Opcode::Fmul64,
                BinaryOperator::Divide if single => Opcode::Fdiv32,
                BinaryOperator::Divide => Opcode::Fdiv64,
                BinaryOperator::Equal if single => Opcode::Feq32,
                BinaryOperator::Equal => Opcode::Feq64,
                BinaryOperator::NotEqual if single => Opcode::Fneq32,
                BinaryOperator::NotEqual => Opcode::Fneq64,
                BinaryOperator::Less | BinaryOperator::Greater if single => {
                    Opcode::Flt32
                }
                BinaryOperator::Less | BinaryOperator::Greater => Opcode::Flt64,
                BinaryOperator::LessEqual | BinaryOperator::GreaterEqual
                    if single =>
                {
                    Opcode::Flteq32
                }
                BinaryOperator::LessEqual | BinaryOperator::GreaterEqual => {
                    Opcode::Flteq64
                }
                other => bail!(
                    Unsupported,
                    "no PolyASM spelling for `{other:?}` on a floating type \
                     (line {})",
                    self.site.line,
                ),
            };
            if compares {
                let answer = self.registers.take(Bank::Integer)?;
                self.emit(
                    opcode,
                    Self::pack(&[answer, first, second]),
                    0,
                    0,
                    None,
                )?;
                self.release(left);
                self.release(right);
                return Ok(Value {
                    register: answer,
                    scalar: crate::consts::PREDICATE,
                    owned: true,
                });
            }
            let destination = if left.owned {
                left.register
            } else {
                self.registers.take(Bank::Floating)?
            };
            self.emit(
                opcode,
                Self::pack(&[destination, first, second]),
                0,
                0,
                None,
            )?;
            self.release(right);
            return Ok(Value {
                register: destination,
                scalar: operand,
                owned: true,
            });
        }
        let signed = operand.signed();
        let opcode = match operator {
            BinaryOperator::Add => Opcode::Xadd64,
            BinaryOperator::Subtract => Opcode::Xsub64,
            BinaryOperator::Multiply => Opcode::XMul64,
            BinaryOperator::Divide if signed => Opcode::XDiv64S,
            BinaryOperator::Divide => Opcode::XDiv64U,
            BinaryOperator::Remainder if signed => Opcode::XRem64S,
            BinaryOperator::Remainder => Opcode::XRem64U,
            BinaryOperator::ShiftLeft => Opcode::Xshl64,
            BinaryOperator::ShiftRight if signed => Opcode::Xshr64S,
            BinaryOperator::ShiftRight => Opcode::Xshr64U,
            BinaryOperator::BitAnd => Opcode::XBand64,
            BinaryOperator::BitOr => Opcode::XBor64,
            BinaryOperator::BitXor => Opcode::XBxor64,
            BinaryOperator::Equal => Opcode::Xeq64,
            BinaryOperator::NotEqual => Opcode::Xneq64,
            BinaryOperator::Less | BinaryOperator::Greater if signed => {
                Opcode::Xslt64
            }
            BinaryOperator::Less | BinaryOperator::Greater => Opcode::Xult64,
            BinaryOperator::LessEqual | BinaryOperator::GreaterEqual
                if signed =>
            {
                Opcode::Xslteq64
            }
            BinaryOperator::LessEqual | BinaryOperator::GreaterEqual => {
                Opcode::Xulteq64
            }
            other => bail!(
                Unsupported,
                "no PolyASM spelling for `{other:?}` (line {})",
                self.site.line,
            ),
        };
        let destination = if left.owned {
            left.register
        } else {
            self.registers.take(Bank::Integer)?
        };
        self.emit(
            opcode,
            Self::pack(&[destination, first, second]),
            0,
            0,
            None,
        )?;
        self.release(right);
        if compares {
            return Ok(Value {
                register: destination,
                scalar: crate::consts::PREDICATE,
                owned: true,
            });
        }
        if matches!(
            operator,
            BinaryOperator::Add
                | BinaryOperator::Subtract
                | BinaryOperator::Multiply
                | BinaryOperator::ShiftLeft
        ) {
            self.normalize(destination, operand)?;
        }
        Ok(Value {
            register: destination,
            scalar: operand,
            owned: true,
        })
    }

    /// Lowers one call.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the callee is neither a record of this unit, a
    /// registered host operation, nor a function pointer.
    pub fn call(&mut self, cursor: Cursor) -> Result<Value> {
        let parts = self.lowering.unit.parts(cursor);
        let mut arguments: Vec<Cursor> = parts.clone();
        let mut receiver = None;
        let mut callee = None;
        if let Some(first) = parts.first().copied() {
            let stripped = self.strip(first);
            match self.lowering.unit.kind(stripped) {
                CursorKind::DeclRefExpr => {
                    if let Some(declaration) =
                        self.lowering.unit.referenced(stripped)
                        && matches!(
                            self.lowering.unit.kind(declaration),
                            CursorKind::FunctionDecl | CursorKind::CxxMethod
                        )
                    {
                        callee = Some(declaration);
                        arguments.remove(0);
                    }
                }
                CursorKind::MemberRefExpr => {
                    if let Some(declaration) =
                        self.lowering.unit.referenced(stripped)
                        && self.lowering.unit.kind(declaration)
                            == CursorKind::CxxMethod
                    {
                        callee = Some(declaration);
                        receiver =
                            self.lowering.unit.parts(stripped).first().copied();
                        arguments.remove(0);
                    }
                }
                _ => {}
            }
        }
        if callee.is_none()
            && let Some(declaration) = self.lowering.unit.referenced(cursor)
            && matches!(
                self.lowering.unit.kind(declaration),
                CursorKind::FunctionDecl | CursorKind::CxxMethod
            )
        {
            callee = Some(declaration);
        }
        let Some(declaration) = callee else {
            bail!(
                Unsupported,
                "an indirect call has no PolyASM spelling in this frontend \
                 (line {})",
                self.site.line,
            )
        };
        let name = self.lowering.name_of(declaration);
        let Some(resolved) = self.lowering.callees.get(&name).copied() else {
            bail!(
                Unsupported,
                "`{name}` is neither defined by this unit nor a registered \
                 host operation (line {})",
                self.site.line,
            )
        };
        let mut evaluated: Vec<Value> = Vec::new();
        if let Some(receiver) = receiver {
            let receiver_type = self.lowering.unit.ty(receiver);
            let value = if matches!(
                self.lowering.unit.type_kind(receiver_type),
                TypeKind::Pointer
            ) {
                self.value(receiver)?
            } else {
                let place = self.place(receiver)?;
                let address = self.address(place)?;
                address
            };
            evaluated.push(value);
        }
        for argument in &arguments {
            let value = self.value(*argument)?;
            evaluated.push(value);
        }
        if evaluated.len() > INTEGER_ARGUMENT_REGISTERS {
            bail!(
                Unsupported,
                "`{name}` is called with {} arguments and PolyASM carries \
                 {INTEGER_ARGUMENT_REGISTERS} (line {})",
                evaluated.len(),
                self.site.line,
            )
        }
        let answer =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?;
        match resolved {
            Callee::EpipeRunHost => {
                let [return_slot, command_pointer, command_length] =
                    evaluated.as_slice()
                else {
                    bail!(
                        InvalidData,
                        "an ePipe host run names {} operands rather than its \
                         return slot, command pointer, and command length \
                         (line {})",
                        evaluated.len(),
                        self.site.line,
                    )
                };
                let answer_scalar = match answer {
                    Shape::Scalar(scalar @ Scalar::Integer { .. }) => scalar,
                    _ => bail!(
                        InvalidData,
                        "an ePipe host run must answer one integer work ID \
                         (line {})",
                        self.site.line,
                    ),
                };
                if return_slot.bank() != Bank::Integer {
                    bail!(
                        InvalidData,
                        "an ePipe host run return slot must occupy one integer \
                         register (line {})",
                        self.site.line,
                    )
                }
                if command_pointer.bank() != Bank::Integer {
                    bail!(
                        InvalidData,
                        "an ePipe host run command pointer must occupy one \
                         integer register (line {})",
                        self.site.line,
                    )
                }
                if command_length.bank() != Bank::Integer {
                    bail!(
                        InvalidData,
                        "an ePipe host run command length must occupy one \
                         integer register (line {})",
                        self.site.line,
                    )
                }
                let answer_register = self.registers.take(Bank::Integer)?;
                if self
                    .lowering
                    .ir
                    .push_opcode(
                        &OpCode::EpipeRunHost(operands::EpipeRunHost {
                            answer: Banked {
                                register: answer_register,
                                file: IntegerFile,
                            },
                            return_slot: Banked {
                                register: return_slot.register,
                                file: IntegerFile,
                            },
                            command_pointer: Banked {
                                register: command_pointer.register,
                                file: IntegerFile,
                            },
                            command_length: Banked {
                                register: command_length.register,
                                file: IntegerFile,
                            },
                        }),
                        self.site,
                    )
                    .is_err()
                {
                    bail!(Other, "an ePipe host run could not be emitted")
                }
                for value in evaluated {
                    self.release(value);
                }
                return Ok(Value {
                    register: answer_register,
                    scalar: answer_scalar,
                    owned: true,
                });
            }
            Callee::RuntimeWorkRead => {
                if !evaluated.is_empty() {
                    bail!(
                        InvalidData,
                        "reading the current runtime work names {} operands \
                         rather than none (line {})",
                        evaluated.len(),
                        self.site.line,
                    )
                }
                let answer_scalar = match answer {
                    Shape::Scalar(scalar @ Scalar::Integer { .. }) => scalar,
                    _ => bail!(
                        InvalidData,
                        "reading the current runtime work must answer one \
                         integer work ID (line {})",
                        self.site.line,
                    ),
                };
                let answer_register = self.registers.take(Bank::Integer)?;
                if self
                    .lowering
                    .ir
                    .push_opcode(
                        &OpCode::RuntimeWorkRead(operands::RuntimeWorkRead {
                            answer: Banked {
                                register: answer_register,
                                file: IntegerFile,
                            },
                        }),
                        self.site,
                    )
                    .is_err()
                {
                    bail!(
                        Other,
                        "a current runtime work read could not be emitted"
                    )
                }
                return Ok(Value {
                    register: answer_register,
                    scalar: answer_scalar,
                    owned: true,
                });
            }
            Callee::RuntimeWorkAbort => {
                let [target] = evaluated.as_slice() else {
                    bail!(
                        InvalidData,
                        "aborting runtime work names {} operands rather than \
                         one target (line {})",
                        evaluated.len(),
                        self.site.line,
                    )
                };
                if answer != Shape::Void {
                    bail!(
                        InvalidData,
                        "aborting runtime work must answer no value (line {})",
                        self.site.line,
                    )
                }
                if target.bank() != Bank::Integer {
                    bail!(
                        InvalidData,
                        "an aborted runtime target must occupy one integer \
                         register (line {})",
                        self.site.line,
                    )
                }
                if self
                    .lowering
                    .ir
                    .push_opcode(
                        &OpCode::RuntimeWorkAbort(operands::RuntimeWorkAbort {
                            target: Banked {
                                register: target.register,
                                file: IntegerFile,
                            },
                        }),
                        self.site,
                    )
                    .is_err()
                {
                    bail!(Other, "a runtime work abort could not be emitted")
                }
                for value in evaluated {
                    self.release(value);
                }
                return Ok(Value {
                    register: self.lowering.options.result_register,
                    scalar: crate::consts::PREDICATE,
                    owned: false,
                });
            }
            Callee::RuntimeWorkWake => {
                let [target] = evaluated.as_slice() else {
                    bail!(
                        InvalidData,
                        "waking runtime work names {} operands rather than \
                         one target (line {})",
                        evaluated.len(),
                        self.site.line,
                    )
                };
                if answer != Shape::Void {
                    bail!(
                        InvalidData,
                        "waking runtime work must answer no value (line {})",
                        self.site.line,
                    )
                }
                if target.bank() != Bank::Integer {
                    bail!(
                        InvalidData,
                        "a woken runtime target must occupy one integer \
                         register (line {})",
                        self.site.line,
                    )
                }
                if self
                    .lowering
                    .ir
                    .push_opcode(
                        &OpCode::RuntimeWorkWake(operands::RuntimeWorkWake {
                            target: Banked {
                                register: target.register,
                                file: IntegerFile,
                            },
                        }),
                        self.site,
                    )
                    .is_err()
                {
                    bail!(Other, "a runtime work wake could not be emitted")
                }
                for value in evaluated {
                    self.release(value);
                }
                return Ok(Value {
                    register: self.lowering.options.result_register,
                    scalar: crate::consts::PREDICATE,
                    owned: false,
                });
            }
            Callee::RuntimeWorkWakeCurrent => {
                if !evaluated.is_empty() {
                    bail!(
                        InvalidData,
                        "waking the current runtime work names {} operands \
                         rather than none (line {})",
                        evaluated.len(),
                        self.site.line,
                    )
                }
                if answer != Shape::Void {
                    bail!(
                        InvalidData,
                        "waking the current runtime work must answer no value \
                         (line {})",
                        self.site.line,
                    )
                }
                if self
                    .lowering
                    .ir
                    .push_opcode(
                        &OpCode::RuntimeWorkWakeCurrent(
                            operands::RuntimeWorkWakeCurrent {},
                        ),
                        self.site,
                    )
                    .is_err()
                {
                    bail!(
                        Other,
                        "a current runtime work wake could not be emitted"
                    )
                }
                return Ok(Value {
                    register: self.lowering.options.result_register,
                    scalar: crate::consts::PREDICATE,
                    owned: false,
                });
            }
            Callee::Record(_) | Callee::Host(_) => {}
        }
        self.note_call();
        let held: Vec<(Bank, Register)> = self
            .registers
            .live()
            .into_iter()
            .filter(|(_, register)| {
                !evaluated.iter().any(|value| value.register == *register)
            })
            .collect();
        self.spill(&held, true)?;
        self.place_arguments(&evaluated)?;
        let Ok(arity) = u8::try_from(evaluated.len()) else {
            bail!(
                Unsupported,
                "a call carries more arguments than the register file names",
            )
        };
        match resolved {
            Callee::Record(ordinal) => {
                let opcode = match arity {
                    0 => Opcode::Call,
                    1 => Opcode::Call1,
                    2 => Opcode::Call2,
                    3 => Opcode::Call3,
                    _ => Opcode::Call4,
                };
                let named = arity.min(4);
                let registers: Vec<Register> = Register::EVERY
                    .iter()
                    .copied()
                    .take(usize::from(named))
                    .collect();
                self.emit(
                    opcode,
                    Self::pack(&registers),
                    i64::from(ordinal),
                    0,
                    None,
                )?;
            }
            Callee::Host(id) => {
                if syscall::by_id(id).is_none() {
                    bail!(
                        Unsupported,
                        "`{name}` names a host operation this build does \
                         not carry",
                    )
                }
                self.emit(
                    Opcode::CallIndirectHost,
                    [None; ::polyasm_format::SCHEMA_SLOTS],
                    0,
                    u32::from(id),
                    None,
                )?;
            }
            Callee::EpipeRunHost
            | Callee::RuntimeWorkRead
            | Callee::RuntimeWorkAbort
            | Callee::RuntimeWorkWake
            | Callee::RuntimeWorkWakeCurrent => bail!(
                InvalidData,
                "a dedicated operation reached the generic call path",
            ),
        }
        for value in evaluated {
            self.release(value);
        }
        let result = match answer.scalar() {
            None => {
                self.spill(&held, false)?;
                Value {
                    register: self.lowering.options.result_register,
                    scalar: crate::consts::PREDICATE,
                    owned: false,
                }
            }
            Some(scalar) => {
                let bank = if scalar.floating() {
                    Bank::Floating
                } else {
                    Bank::Integer
                };
                let register = self.registers.take(bank)?;
                self.transfer(
                    bank,
                    register,
                    self.lowering.options.result_register,
                )?;
                self.spill(&held, false)?;
                Value {
                    register,
                    scalar,
                    owned: true,
                }
            }
        };
        Ok(result)
    }

    /// Moves evaluated arguments into the registers the call convention names.
    ///
    /// Two paths, and the fast one is a real case:
    /// when no argument sits in a register another argument is destined
    /// for, the moves cannot clobber each other and each is a single
    /// transfer.
    ///
    /// Otherwise the arguments are spilled and reloaded. That is heavier than a
    /// cycle-breaking shuffle, but it is correct for every permutation
    /// including the cyclic ones, and a call site with that much register
    /// pressure pays for the frame.
    fn place_arguments(&mut self, evaluated: &[Value]) -> Result<()> {
        let direct = evaluated.iter().enumerate().all(|(index, value)| {
            usize::from(value.register.number()) >= evaluated.len()
                || usize::from(value.register.number()) == index
        });
        if direct {
            for (index, value) in evaluated.iter().enumerate() {
                let Some(into) = Register::EVERY.get(index).copied() else {
                    bail!(
                        Unsupported,
                        "a call carries more arguments than the register file \
                         names",
                    )
                };
                self.transfer(value.bank(), into, value.register)?;
            }
            return Ok(());
        }
        for value in evaluated {
            let Some(offset) = self.frame.spill(value.bank(), value.register)
            else {
                bail!(Other, "an argument register has no spill slot")
            };
            let stack = self.registers.stack();
            let displacement = frame_displacement(offset)?;
            self.store(value.register, stack, displacement, value.scalar)?;
        }
        for (index, value) in evaluated.iter().enumerate() {
            let Some(offset) = self.frame.spill(value.bank(), value.register)
            else {
                bail!(Other, "an argument register has no spill slot")
            };
            let stack = self.registers.stack();
            let displacement = frame_displacement(offset)?;
            let Some(into) = Register::EVERY.get(index).copied() else {
                bail!(
                    Unsupported,
                    "a call carries more arguments than the register file \
                     names",
                )
            };
            self.load(into, stack, displacement, value.scalar)?;
        }
        Ok(())
    }

    /// Writes the named registers into the frame, or reads them back.
    fn spill(&mut self, held: &[(Bank, Register)], out: bool) -> Result<()> {
        for (bank, register) in held {
            let Some(offset) = self.frame.spill(*bank, *register) else {
                continue;
            };
            let stack = self.registers.stack();
            let displacement = frame_displacement(offset)?;
            let scalar = match bank {
                Bank::Integer => Scalar::Integer {
                    bytes: 8,
                    signed: false,
                },
                Bank::Floating => Scalar::Double,
            };
            if out {
                self.store(*register, stack, displacement, scalar)?;
            } else {
                self.load(*register, stack, displacement, scalar)?;
            }
        }
        Ok(())
    }
}
