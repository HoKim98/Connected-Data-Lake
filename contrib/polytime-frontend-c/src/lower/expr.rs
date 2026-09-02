//! C and C++ expressions, lowered into PolyASM steps.
//!
//! # Every arithmetic spelling is the wide one
//!
//! PolyASM carries a thirty-two bit and a sixty-four bit spelling of most
//! operations. This lowering uses the wide one for every integer type and
//! brings the answer back to the type's width with one extension, which is
//! [`crate::layout`]'s register invariant. That is one instruction more than
//! the narrow spelling for a narrow type and it is what removes an entire
//! class of mistake: a `short` and an `unsigned char` and an `int` are then
//! the same lowering with a different extension, rather than three
//! lowerings that have to agree.
//!
//! # An lvalue is a [`Place`] and never a value
//!
//! C's assignment, its compound assignment, its increment and its `&` all
//! need the *location* an expression names rather than the value at it, and
//! a lowering that computed the value first would have to un-compute it.
//! [`Body::place`] answers the location and [`Body::value`] answers the
//! value, and every operator that needs both asks for the location once.

use ::polyasm_format::executable::Opcode;
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    clang::{Cursor, CursorKind, Type, TypeKind, UnaryOperator},
    consts::THIS,
    layout::{Scalar, Shape, is_array, shape_of, stride_of},
    lower::{
        body::{Body, Local},
        regs::Bank,
    },
};

/// One evaluated C value, held in a register.
#[derive(Copy, Clone, Debug)]
pub struct Value {
    /// The register carrying it.
    pub register: u8,

    /// What the register holds.
    pub scalar: Scalar,

    /// Whether the register is a temporary this value owns.
    ///
    /// A local's home register is answered directly rather than copied, and
    /// answering it with `owned` clear is what stops the caller writing over
    /// a variable while computing something else.
    pub owned: bool,
}

impl Value {
    /// Answers which bank this value lives in.
    #[inline]
    #[must_use]
    pub const fn bank(self) -> Bank {
        if self.scalar.floating() {
            Bank::Floating
        } else {
            Bank::Integer
        }
    }
}

/// One location a C expression names.
#[derive(Copy, Clone, Debug)]
pub enum Place {
    /// A local kept in a register for the whole of its record.
    Register {
        /// The register carrying it.
        register: u8,

        /// What it holds.
        scalar: Scalar,
    },

    /// An object in memory, at a register plus a displacement.
    Memory {
        /// The register holding the base address.
        base: u8,

        /// The displacement from that address.
        offset: i32,

        /// Whether the base register is a temporary this place owns.
        owned: bool,

        /// What lives there.
        shape: Shape,
    },
}

impl Place {
    /// Answers what this place holds.
    #[inline]
    #[must_use]
    pub const fn shape(self) -> Shape {
        match self {
            Self::Register { scalar, .. } => Shape::Scalar(scalar),
            Self::Memory { shape, .. } => shape,
        }
    }
}

impl Body<'_, '_> {
    /// Gives one owned temporary back.
    #[inline]
    pub fn release(&mut self, value: Value) {
        if value.owned {
            self.registers.release(value.bank(), value.register);
        }
    }

    /// Gives back whatever temporary a place holds.
    pub fn release_place(&mut self, place: Place) {
        if let Place::Memory {
            base, owned: true, ..
        } = place
        {
            self.registers.release(Bank::Integer, base);
        }
    }

    /// Answers the same value in a register the caller owns.
    ///
    /// # Errors
    ///
    /// Answers `Err` where no temporary is free.
    pub fn owned(&mut self, value: Value) -> Result<Value> {
        if value.owned {
            return Ok(value);
        }
        let bank = value.bank();
        let register = self.registers.take(bank)?;
        self.transfer(bank, register, value.register)?;
        Ok(Value {
            register,
            scalar: value.scalar,
            owned: true,
        })
    }

    /// Reads one expression's value.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an expression with no PolyASM spelling, naming what
    /// it was and the line it was written on.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per clang expression kind, and nothing else"
    )]
    pub fn value(&mut self, cursor: Cursor) -> Result<Value> {
        self.site = self.lowering.unit.site(cursor);
        let kind = self.lowering.unit.kind(cursor);
        match kind {
            CursorKind::ParenExpr => {
                let parts = self.lowering.unit.parts(cursor);
                match parts.first() {
                    None => bail!(InvalidData, "an empty parenthesis"),
                    Some(child) => self.value(*child),
                }
            }
            CursorKind::UnexposedExpr
            | CursorKind::CStyleCastExpr
            | CursorKind::CxxStaticCastExpr
            | CursorKind::CxxReinterpretCastExpr
            | CursorKind::CxxConstCastExpr
            | CursorKind::CxxFunctionalCastExpr => self.conversion(cursor),
            CursorKind::IntegerLiteral
            | CursorKind::CharacterLiteral
            | CursorKind::CxxBoolLiteralExpr
            | CursorKind::UnaryExpr => self.literal(cursor),
            CursorKind::CxxNullPtrLiteralExpr => {
                let register = self.registers.take(Bank::Integer)?;
                self.constant(register, 0)?;
                Ok(Value {
                    register,
                    scalar: Scalar::Pointer,
                    owned: true,
                })
            }
            CursorKind::FloatingLiteral => self.floating(cursor),
            CursorKind::StringLiteral => self.string(cursor),
            CursorKind::InitListExpr => bail!(
                Unsupported,
                "a braced initialiser is only a value where it initialises \
                 an object (line {})",
                self.site.line,
            ),
            CursorKind::UnaryOperator => self.unary(cursor),
            CursorKind::BinaryOperator => self.binary(cursor),
            CursorKind::CompoundAssignOperator => self.compound(cursor),
            CursorKind::ConditionalOperator => self.conditional(cursor),
            CursorKind::CallExpr => self.call(cursor),
            CursorKind::DeclRefExpr
            | CursorKind::MemberRefExpr
            | CursorKind::ArraySubscriptExpr
            | CursorKind::CxxThisExpr => {
                let place = self.place(cursor)?;
                let value = self.read(place)?;
                self.release_place(place);
                Ok(value)
            }
            other => bail!(
                Unsupported,
                "no PolyASM spelling for the expression `{:?}` (line {})",
                other,
                self.site.line,
            ),
        }
    }

    /// Reads the value at one place.
    ///
    /// An array's place answers its own address, because that is what C says
    /// an array is worth wherever it is read as a value.
    ///
    /// The place is left intact, so a caller that means to read one and then
    /// write it back -- every compound assignment and every increment --
    /// computes its address once. A caller that is finished with a place
    /// hands it to [`Body::release_place`].
    ///
    /// # Errors
    ///
    /// Answers `Err` where the place holds an aggregate that is not an
    /// array, which C reads only by copying and PolyASM has no register for.
    pub fn read(&mut self, place: Place) -> Result<Value> {
        match place {
            Place::Register { register, scalar } => Ok(Value {
                register,
                scalar,
                owned: false,
            }),
            Place::Memory {
                base,
                offset,
                owned,
                shape,
            } => match shape {
                Shape::Scalar(scalar) => {
                    let bank = if scalar.floating() {
                        Bank::Floating
                    } else {
                        Bank::Integer
                    };
                    let _ = owned;
                    let register = self.registers.take(bank)?;
                    self.load(register, base, offset, scalar)?;
                    Ok(Value {
                        register,
                        scalar,
                        owned: true,
                    })
                }
                Shape::Void | Shape::Aggregate { .. } => self.address(place),
            },
        }
    }

    /// Answers the address of one place.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the place is a register, which has no address --
    /// which is exactly why a declaration whose address is taken never gets
    /// one.
    pub fn address(&mut self, place: Place) -> Result<Value> {
        match place {
            Place::Register { .. } => bail!(
                Other,
                "the address of a register-resident object was asked for, \
                 which the escape analysis should have prevented",
            ),
            Place::Memory {
                base,
                offset,
                owned,
                ..
            } => {
                let register = if owned {
                    base
                } else {
                    self.registers.take(Bank::Integer)?
                };
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "a place's displacement is never negative"
                )]
                self.displace(register, base, offset.max(0) as u32)?;
                Ok(Value {
                    register,
                    scalar: Scalar::Pointer,
                    owned: true,
                })
            }
        }
    }

    /// Reads the location one expression names.
    ///
    /// # Errors
    ///
    /// Answers `Err` for an expression that names no location.
    pub fn place(&mut self, cursor: Cursor) -> Result<Place> {
        self.site = self.lowering.unit.site(cursor);
        match self.lowering.unit.kind(cursor) {
            CursorKind::ParenExpr | CursorKind::UnexposedExpr => {
                let parts = self.lowering.unit.parts(cursor);
                match parts.first() {
                    None => bail!(InvalidData, "an empty parenthesis"),
                    Some(child) => self.place(*child),
                }
            }
            CursorKind::DeclRefExpr => self.named(cursor),
            CursorKind::StringLiteral => {
                let address = self.string(cursor)?;
                let shape = shape_of(
                    self.lowering.unit,
                    self.lowering.unit.ty(cursor),
                )?;
                Ok(Place::Memory {
                    base: address.register,
                    offset: 0,
                    owned: true,
                    shape,
                })
            }
            CursorKind::CxxThisExpr => {
                let value = self.this()?;
                Ok(Place::Register {
                    register: value.register,
                    scalar: value.scalar,
                })
            }
            CursorKind::MemberRefExpr => self.member(cursor),
            CursorKind::ArraySubscriptExpr => self.subscript(cursor),
            CursorKind::UnaryOperator
                if self.lowering.unit.unary_operator(cursor)
                    == UnaryOperator::Dereference =>
            {
                let parts = self.lowering.unit.parts(cursor);
                let Some(operand) = parts.first() else {
                    bail!(InvalidData, "a dereference with no operand")
                };
                let pointer = self.value(*operand)?;
                let shape = shape_of(
                    self.lowering.unit,
                    self.lowering.unit.ty(cursor),
                )?;
                let pointer = self.owned(pointer)?;
                Ok(Place::Memory {
                    base: pointer.register,
                    offset: 0,
                    owned: true,
                    shape,
                })
            }
            other => bail!(
                Unsupported,
                "the expression `{:?}` names no location (line {})",
                other,
                self.site.line,
            ),
        }
    }

    /// Answers the object a member function was entered with.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is not a member function, which is a
    /// `this` clang would not have accepted.
    pub fn this(&mut self) -> Result<Value> {
        let Some(local) = self.locals.get(&THIS).copied() else {
            bail!(Other, "`this` was named outside a member function")
        };
        match local {
            Local::Register { register, scalar } => Ok(Value {
                register,
                scalar,
                owned: false,
            }),
            Local::Slot { offset, .. } => {
                let register = self.registers.take(Bank::Integer)?;
                let stack = self.registers.stack();
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "a frame offset is bounded by the frame"
                )]
                let displacement = offset as i32;
                self.load(register, stack, displacement, Scalar::Pointer)?;
                Ok(Value {
                    register,
                    scalar: Scalar::Pointer,
                    owned: true,
                })
            }
        }
    }

    /// Answers the place one object reached through a held address names.
    ///
    /// This is the whole of how a C++ reference is lowered. Clang gives a
    /// reference parameter the type `T &` at its declaration and the type
    /// `T` at every use of it, which says exactly what a reference is: an
    /// address that is stored once and dereferenced on every read and every
    /// write. So the local holds a pointer and every use of it is a place in
    /// memory rather than a place in a register.
    fn through(&mut self, local: Local, shape: Shape) -> Result<Place> {
        match local {
            Local::Register { register, .. } => Ok(Place::Memory {
                base: register,
                offset: 0,
                owned: false,
                shape,
            }),
            Local::Slot { offset, .. } => {
                let base = self.registers.take(Bank::Integer)?;
                let stack = self.registers.stack();
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "a frame offset is bounded by the frame"
                )]
                let displacement = offset as i32;
                self.load(base, stack, displacement, Scalar::Pointer)?;
                Ok(Place::Memory {
                    base,
                    offset: 0,
                    owned: true,
                    shape,
                })
            }
        }
    }

    /// Resolves a name to the place it denotes.
    ///
    /// An enum constant is folded to a literal here rather than treated as a
    /// variable, because it has no storage at all -- looking for a home for one
    /// would find nothing and the reference would resolve to a register that
    /// was never written.
    fn named(&mut self, cursor: Cursor) -> Result<Place> {
        let Some(declaration) = self.lowering.unit.referenced(cursor) else {
            bail!(InvalidData, "a name that resolves to no declaration")
        };
        let kind = self.lowering.unit.kind(declaration);
        if kind == CursorKind::EnumConstantDecl {
            let value = self.lowering.unit.enumerator(declaration);
            let register = self.registers.take(Bank::Integer)?;
            self.constant(register, value)?;
            let scalar =
                shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?
                    .scalar()
                    .unwrap_or(crate::consts::PREDICATE);
            return Ok(Place::Register { register, scalar });
        }
        let identity = self.lowering.unit.identity(declaration);
        let declared = self.lowering.unit.ty(declaration);
        let referring = matches!(
            self.lowering.unit.type_kind(declared),
            TypeKind::LValueReference | TypeKind::RValueReference
        );
        if let Some(local) = self.locals.get(&identity).copied() {
            if referring {
                let shape = shape_of(
                    self.lowering.unit,
                    self.lowering.unit.ty(cursor),
                )?;
                return self.through(local, shape);
            }
            return Ok(match local {
                Local::Register { register, scalar } => {
                    Place::Register { register, scalar }
                }
                Local::Slot { offset, shape } => Place::Memory {
                    base: self.registers.stack(),
                    #[expect(
                        clippy::cast_possible_wrap,
                        reason = "a frame offset is bounded by the frame"
                    )]
                    offset: offset as i32,
                    owned: false,
                    shape,
                },
            });
        }
        let name = self.lowering.name_of(declaration);
        if let Some(global) = self.lowering.globals.get(&name).copied() {
            let base = self.registers.take(Bank::Integer)?;
            #[expect(
                clippy::cast_possible_wrap,
                reason = "an interned address is bounded by the constants"
            )]
            let address = (self.lowering.options.constants_base
                + u64::from(global.offset)) as i64;
            self.constant(base, address)?;
            return Ok(Place::Memory {
                base,
                offset: 0,
                owned: true,
                shape: global.shape,
            });
        }
        bail!(
            Unsupported,
            "`{}` is neither a local, a global nor an enumerator of this \
             unit (line {})",
            self.lowering.unit.spelling(declaration),
            self.site.line,
        )
    }

    /// Answers the place one member access names.
    ///
    /// A member written with no object at all -- `held` inside a member
    /// function rather than `this->held` -- reaches here with no child,
    /// because clang leaves the implicit `this` out of the AST rather than
    /// writing one in. That absence is the signal, and it is the only thing
    /// that tells an implicit member access from an explicit one.
    fn member(&mut self, cursor: Cursor) -> Result<Place> {
        let parts = self.lowering.unit.parts(cursor);
        let base = match parts.first().copied() {
            None => self.this()?,
            Some(owner) => {
                let owner_type = self.lowering.unit.ty(owner);
                if matches!(
                    self.lowering.unit.type_kind(owner_type),
                    TypeKind::Pointer
                ) {
                    self.value(owner)?
                } else {
                    let place = self.place(owner)?;
                    self.address(place)?
                }
            }
        };
        let Some(field) = self.lowering.unit.referenced(cursor) else {
            bail!(InvalidData, "a member that resolves to no field")
        };
        let bits = self.lowering.unit.field_offset_bits(field);
        if bits < 0 || bits % 8 != 0 || self.lowering.unit.is_bit_field(field) {
            bail!(
                Unsupported,
                "`{}` is a bit-field, which PolyASM has no access spelling \
                 for (line {})",
                self.lowering.unit.spelling(field),
                self.site.line,
            )
        }
        let shape =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?;
        let base = self.owned(base)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "clang bounds a field offset by the record's size"
        )]
        let offset = (bits / 8) as i32;
        Ok(Place::Memory {
            base: base.register,
            offset,
            owned: true,
            shape,
        })
    }

    /// Lowers `a[i]`, whichever way round it was written.
    ///
    /// C defines `a[i]` as `*(a + i)`, so `i[a]` is legal and means the same
    /// thing. The operand that addresses -- a pointer or an array -- is
    /// taken as the base whichever position it holds, which is why the two
    /// are sorted by [`Self::addresses`] rather than by index.
    ///
    /// The stride comes from the base's pointee type, so scaling is right for
    /// an array of structs as well as of bytes.
    fn subscript(&mut self, cursor: Cursor) -> Result<Place> {
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "a subscript with no index")
        }
        let (holder, index) = if self.addresses(parts[0]) {
            (parts[0], parts[1])
        } else {
            (parts[1], parts[0])
        };
        let stride = stride_of(self.lowering.unit, self.holding(holder))?;
        let base = self.value(holder)?;
        let base = self.owned(base)?;
        let offset = self.value(index)?;
        self.scale(base.register, offset, stride, true)?;
        let shape =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?;
        Ok(Place::Memory {
            base: base.register,
            offset: 0,
            owned: true,
            shape,
        })
    }

    /// The type of what a cursor denotes.
    ///
    /// Named rather than spelled inline because the surrounding code reads
    /// better asking what an operand holds than reaching through the unit
    /// for its type, and there is one place to change if the question ever
    /// needs the canonical type instead.
    #[inline]
    fn holding(&self, cursor: Cursor) -> Type {
        self.lowering.unit.ty(cursor)
    }

    /// Whether an operand can be the base of a subscript.
    ///
    /// An array counts as well as a pointer, because an array decays to one in
    /// this position -- testing for a pointer alone would send `a[i]` down
    /// the reversed path and scale by the wrong operand's stride.
    #[inline]
    fn addresses(&self, cursor: Cursor) -> bool {
        let ty = self.lowering.unit.ty(cursor);
        matches!(self.lowering.unit.type_kind(ty), TypeKind::Pointer)
            || is_array(self.lowering.unit, ty)
    }

    /// Adds `offset` scaled by `stride` to `base`, or subtracts it.
    ///
    /// # Errors
    ///
    /// Answers `Err` where no temporary is free.
    pub fn scale(
        &mut self,
        base: u8,
        offset: Value,
        stride: u32,
        adding: bool,
    ) -> Result<()> {
        let scaled = self.owned(offset)?;
        if stride != 1 {
            if stride.is_power_of_two() {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "a power of two below 2^32 has a shift below 32"
                )]
                let shift = stride.trailing_zeros() as u8;
                self.emit(
                    Opcode::Xshl64U6,
                    Self::pack(&[scaled.register, scaled.register, shift]),
                    0,
                    0,
                    None,
                )?;
            } else {
                self.emit(
                    Opcode::Xmul64S32,
                    Self::pack(&[scaled.register, scaled.register]),
                    0,
                    stride,
                    None,
                )?;
            }
        }
        let opcode = if adding {
            Opcode::Xadd64
        } else {
            Opcode::Xsub64
        };
        self.emit(
            opcode,
            Self::pack(&[base, base, scaled.register]),
            0,
            0,
            None,
        )?;
        self.release(scaled);
        Ok(())
    }

    /// Materialises an integer literal from clang's own folding.
    ///
    /// Clang is asked for the value rather than the token being re-parsed here:
    /// the literal may be an expression clang already evaluated, and a
    /// second parser would have to agree with it about every promotion rule
    /// in C. A literal it folded nothing for is refused with its line,
    /// since that is the only thing that identifies it to a reader.
    fn literal(&mut self, cursor: Cursor) -> Result<Value> {
        let Some(value) = self.lowering.unit.constant(cursor) else {
            bail!(
                Unsupported,
                "clang folded no value for this literal (line {})",
                self.site.line,
            )
        };
        let scalar =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?
                .scalar()
                .unwrap_or(crate::consts::PREDICATE);
        let register = self.registers.take(Bank::Integer)?;
        self.constant(register, value)?;
        self.normalize(register, scalar)?;
        Ok(Value {
            register,
            scalar,
            owned: true,
        })
    }

    /// Materialises a floating literal, asked of clang for the same reason as
    /// [`Self::literal`] -- and more strongly, since decimal-to-binary rounding
    /// is where an independent parser would differ in the last bit.
    fn floating(&mut self, cursor: Cursor) -> Result<Value> {
        let Some(value) = self.lowering.unit.constant_double(cursor) else {
            bail!(
                Unsupported,
                "clang folded no value for this floating literal (line {})",
                self.site.line,
            )
        };
        let scalar =
            shape_of(self.lowering.unit, self.lowering.unit.ty(cursor))?
                .scalar()
                .unwrap_or(Scalar::Double);
        let register = self.registers.take(Bank::Floating)?;
        if scalar == Scalar::Single {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a `float` literal is a `float`"
            )]
            let narrowed = value as f32;
            self.emit(
                Opcode::FConst32,
                Self::pack(&[register]),
                0,
                u32::from_le_bytes(narrowed.to_le_bytes()),
                None,
            )?;
        } else {
            self.emit(
                Opcode::FConst64,
                Self::pack(&[register]),
                i64::from_le_bytes(value.to_le_bytes()),
                0,
                None,
            )?;
        }
        Ok(Value {
            register,
            scalar,
            owned: true,
        })
    }

    /// Interns a string literal and answers its address.
    ///
    /// The bytes come from clang already unescaped, so the escape rules are not
    /// reimplemented here. What is produced is an address rather than a value,
    /// because a string literal in C is an array and every use of one is a
    /// reference to its storage.
    fn string(&mut self, cursor: Cursor) -> Result<Value> {
        let Some(mut bytes) = self.lowering.unit.literal_bytes(cursor) else {
            bail!(
                Unsupported,
                "clang folded no bytes for this string (line {})",
                self.site.line,
            )
        };
        bytes.push(0);
        let offset = self.lowering.ir.intern(&bytes, 1);
        let register = self.registers.take(Bank::Integer)?;
        #[expect(
            clippy::cast_possible_wrap,
            reason = "an interned address is bounded by the constants"
        )]
        let address =
            (self.lowering.options.constants_base + u64::from(offset)) as i64;
        self.constant(register, address)?;
        Ok(Value {
            register,
            scalar: Scalar::Pointer,
            owned: true,
        })
    }

    /// Lowers one conversion, whether clang named it or left it implicit.
    ///
    /// A conversion with no operand at all is a default argument: clang
    /// records that one was supplied but leaves the expression it stands for
    /// in the declaration rather than at the call, so what is left here is a
    /// node with a type and a folded value and no child. Reading the folded
    /// value is the whole of supporting default arguments.
    fn conversion(&mut self, cursor: Cursor) -> Result<Value> {
        let parts = self.lowering.unit.parts(cursor);
        let Some(operand) = parts.last().copied() else {
            return self.literal(cursor);
        };
        let from_type = self.lowering.unit.ty(operand);
        let into_type = self.lowering.unit.ty(cursor);
        let into = shape_of(self.lowering.unit, into_type)?;
        if is_array(self.lowering.unit, from_type)
            && matches!(into, Shape::Scalar(Scalar::Pointer))
        {
            let place = self.place(operand)?;
            return self.address(place);
        }
        let value = self.value(operand)?;
        match into {
            Shape::Void => Ok(value),
            Shape::Aggregate { .. } => Ok(value),
            Shape::Scalar(scalar) => self.convert(value, scalar),
        }
    }

    /// Converts one value to the named scalar.
    ///
    /// # Errors
    ///
    /// Answers `Err` where no PolyASM conversion joins the two.
    pub fn convert(&mut self, value: Value, into: Scalar) -> Result<Value> {
        if value.scalar == into {
            return Ok(value);
        }
        match (value.scalar.floating(), into.floating()) {
            (false, false) => {
                let owned = self.owned(value)?;
                self.normalize(owned.register, into)?;
                Ok(Value {
                    register: owned.register,
                    scalar: into,
                    owned: true,
                })
            }
            (false, true) => {
                let opcode = match (into, value.scalar.signed()) {
                    (Scalar::Single, true) => Opcode::F32FromX64S,
                    (Scalar::Single, false) => Opcode::F32FromX64U,
                    (_, true) => Opcode::F64FromX64S,
                    (_, false) => Opcode::F64FromX64U,
                };
                let register = self.registers.take(Bank::Floating)?;
                self.emit(
                    opcode,
                    Self::pack(&[register, value.register]),
                    0,
                    0,
                    None,
                )?;
                self.release(value);
                Ok(Value {
                    register,
                    scalar: into,
                    owned: true,
                })
            }
            (true, false) => {
                let opcode = if value.scalar == Scalar::Single {
                    if into.signed() {
                        Opcode::X64FromF32S
                    } else {
                        Opcode::X64FromF32U
                    }
                } else if into.signed() {
                    Opcode::X64FromF64S
                } else {
                    Opcode::X64FromF64U
                };
                let register = self.registers.take(Bank::Integer)?;
                self.emit(
                    opcode,
                    Self::pack(&[register, value.register]),
                    0,
                    0,
                    None,
                )?;
                self.release(value);
                self.normalize(register, into)?;
                Ok(Value {
                    register,
                    scalar: into,
                    owned: true,
                })
            }
            (true, true) => {
                let opcode = if into == Scalar::Single {
                    Opcode::F32FromF64
                } else {
                    Opcode::F64FromF32
                };
                let owned = self.owned(value)?;
                self.emit(
                    opcode,
                    Self::pack(&[owned.register, owned.register]),
                    0,
                    0,
                    None,
                )?;
                Ok(Value {
                    register: owned.register,
                    scalar: into,
                    owned: true,
                })
            }
        }
    }

    /// Reduces one value to zero or one.
    ///
    /// # Errors
    ///
    /// Answers `Err` where no temporary is free.
    pub fn truth(&mut self, value: Value) -> Result<Value> {
        if value.scalar.floating() {
            let zero = self.registers.take(Bank::Floating)?;
            self.emit(Opcode::FConst64, Self::pack(&[zero]), 0, 0, None)?;
            let answer = self.registers.take(Bank::Integer)?;
            let opcode = if value.scalar == Scalar::Single {
                Opcode::Fneq32
            } else {
                Opcode::Fneq64
            };
            self.emit(
                opcode,
                Self::pack(&[answer, value.register, zero]),
                0,
                0,
                None,
            )?;
            self.registers.release(Bank::Floating, zero);
            self.release(value);
            return Ok(Value {
                register: answer,
                scalar: crate::consts::PREDICATE,
                owned: true,
            });
        }
        Ok(Value {
            register: value.register,
            scalar: value.scalar,
            owned: value.owned,
        })
    }
}
