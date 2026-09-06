//! One C or C++ function, lowered into one record.
//!
//! This module is the spelling layer and the frame: every PolyASM
//! instruction this frontend can emit is emitted from exactly one method
//! here, so the operand order of a schema is written down once and a reader
//! checking it against the specification has one place to look.
//! [`super::stmt`] and [`super::expr`] decide *what* to emit and never *how*.
//!
//! # The prologue is staged, not predicted
//!
//! A record's frame is not known until its last local is seen, and its
//! saved-register mask is not known until its last local is given a
//! home, but both belong at the top of the record. Rather than emit
//! placeholders and hope the count is right, the body is lowered first and
//! the prologue is handed to
//! [`::polyasm_format::ir::Program::stage`] at index zero once it is known.
//! Nothing moves until [`::polyasm_format::ir::Program::commit`], which the
//! unit calls once when every record is finished, and which repairs every
//! step index and every [`Step::target`] the insertions displaced.
//!
//! This is the trait's own staged-insertion machinery used for the thing it
//! is designed for, and it is why a record that needs no frame carries no
//! step saying so, and no `Nop` where one would have gone.

use ::alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};
use ::polyasm_format::{
    SCHEMA_SLOTS,
    executable::Opcode,
    ir::{Program, Site as IrSite},
    operands::{OpCode, carried},
    register::Register,
};
use ::polytime_core::portable::abi::INTEGER_ARGUMENT_REGISTERS;
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    clang::{Cursor, CursorKind, Identity, Site, UnaryOperator},
    ir::{Step, entered},
    layout::{Scalar, Shape, shape_of},
    lower::{
        Callee, Defined, Lowering,
        regs::{Bank, Frame, Registers},
    },
};

/// Where one C object of a record lives.
#[derive(Copy, Clone, Debug)]
pub enum Local {
    /// In one register, for the whole of the record.
    Register {
        /// The register that carries it.
        register: Register,

        /// What it holds.
        scalar: Scalar,
    },

    /// In the record's frame, at an offset from the stack pointer.
    Slot {
        /// The offset from the stack pointer.
        offset: u32,

        /// What it holds.
        shape: Shape,
    },
}

/// One enclosing loop or `switch`, and the transfers waiting on it.
#[derive(Clone, Debug, Default)]
pub struct Enclosing {
    /// Steps that jump to whatever follows this construct.
    pub breaks: Vec<u32>,

    /// Steps that jump to this construct's next iteration.
    pub continues: Vec<u32>,

    /// Whether `continue` reaches this construct at all.
    pub loops: bool,
}

/// One record under construction.
pub struct Body<'a, 'u> {
    /// The unit-wide state this record is lowered into.
    pub lowering: &'a mut Lowering<'u>,

    /// The register file this record is lowered against.
    pub registers: Registers,

    /// The frame this record allocates.
    pub frame: Frame,

    /// Where each of this record's own objects lives.
    pub locals: BTreeMap<Identity, Local>,

    /// The declarations whose address this record takes.
    pub escaping: BTreeSet<Identity>,

    /// The loops and switches this lowering is inside, innermost last.
    pub enclosing: Vec<Enclosing>,

    /// The `switch` arms this lowering is inside, innermost last.
    pub arms: Vec<crate::lower::stmt::Arms>,

    /// Steps that jump to this record's epilogue.
    pub returns: Vec<u32>,

    /// Where each label of this record landed.
    pub labels: BTreeMap<String, u32>,

    /// Steps that jump to a label, and the label they name.
    pub gotos: Vec<(String, u32, Site)>,

    /// What this record answers.
    pub result: Shape,

    /// Whether this record reaches a call.
    pub calls: bool,

    /// Where in the source the step being emitted came from.
    pub site: Site,
}

impl<'a, 'u> Body<'a, 'u> {
    /// Lowers one function definition into the record opened last.
    ///
    /// # Errors
    ///
    /// Answers `Err` at the first construct with no PolyASM spelling.
    pub fn lower(
        lowering: &'a mut Lowering<'u>,
        function: &Defined,
    ) -> Result<()> {
        let registers = Registers::new(lowering.options)?;
        let frame = Frame::new(&registers, lowering.options);
        let result =
            shape_of(lowering.unit, lowering.unit.result(function.cursor))?;
        let site = lowering.unit.site(function.cursor);
        let mut body = Self {
            lowering,
            registers,
            frame,
            locals: BTreeMap::new(),
            escaping: BTreeSet::new(),
            enclosing: Vec::new(),
            arms: Vec::new(),
            returns: Vec::new(),
            labels: BTreeMap::new(),
            gotos: Vec::new(),
            result,
            calls: false,
            site,
        };
        body.run(function)
    }

    /// Lowers one function definition end to end.
    ///
    /// The body is found by searching the cursor's parts *backwards* for the
    /// compound statement: a definition's children are its return type, its
    /// parameters and then its body, and a forward search would stop at a
    /// parameter whose own type is a compound construct.
    fn run(&mut self, function: &Defined) -> Result<()> {
        let parts = self.lowering.unit.parts(function.cursor);
        let Some(block) = parts
            .iter()
            .rev()
            .find(|part| {
                self.lowering.unit.kind(**part) == CursorKind::CompoundStmt
            })
            .copied()
        else {
            bail!(
                InvalidData,
                "`{}` is declared a definition with no body",
                function.name,
            )
        };
        self.mark_escaping(block);
        self.calls = self.reaches_call(block);
        self.home_parameters(function)?;
        self.statement(block)?;
        self.emit_epilogue()?;
        self.settle_gotos()?;
        self.settle_transfers()?;
        self.stage_prologue()?;
        let frame = self.frame.bytes();
        self.lowering.ir.set_frame(frame);
        self.lowering.ir.set_calls(self.calls);
        Ok(())
    }

    /// Collects every declaration whose address this body takes.
    ///
    /// A C object whose address is never taken can live in a register for
    /// the whole of a record; one whose address is taken has to be
    /// addressable, and no amount of later analysis can undo that. Reading
    /// it in one pass before anything is emitted is what lets the decision
    /// be made once, at the declaration, rather than revisited at every use.
    fn mark_escaping(&mut self, cursor: Cursor) {
        if self.lowering.unit.kind(cursor) == CursorKind::UnaryOperator
            && self.lowering.unit.unary_operator(cursor)
                == UnaryOperator::AddressOf
        {
            let parts = self.lowering.unit.parts(cursor);
            if let Some(operand) = parts.first() {
                let stripped = self.strip(*operand);
                if self.lowering.unit.kind(stripped) == CursorKind::DeclRefExpr
                    && let Some(declaration) =
                        self.lowering.unit.referenced(stripped)
                {
                    self.escaping
                        .insert(self.lowering.unit.identity(declaration));
                }
            }
        }
        for child in self.lowering.unit.parts(cursor) {
            self.mark_escaping(child);
        }
    }

    /// Answers whether one sub-tree reaches a call.
    ///
    /// Asked before anything is emitted, because whether a record calls
    /// decides where its locals live: a record that calls has to keep them
    /// in the bank PolyASM's frame-save spellings can preserve, and a record
    /// that does not may keep them in the cheaper caller-saved registers and
    /// pay for no save at all.
    #[must_use]
    pub fn reaches_call(&self, cursor: Cursor) -> bool {
        if self.lowering.unit.kind(cursor) == CursorKind::CallExpr {
            let parts = self.lowering.unit.parts(cursor);
            let declaration =
                self.lowering.unit.referenced(cursor).or_else(|| {
                    let first = parts.first().copied()?;
                    self.lowering.unit.referenced(self.strip(first))
                });
            let dedicated = declaration
                .map(|held| self.lowering.name_of(held))
                .and_then(|name| self.lowering.callees.get(&name).copied())
                .is_some_and(|callee| {
                    matches!(
                        callee,
                        Callee::EpipeRunHost
                            | Callee::RuntimeWorkRead
                            | Callee::RuntimeWorkAbort
                            | Callee::RuntimeWorkWake
                            | Callee::RuntimeWorkWakeCurrent
                    )
                });
            if !dedicated {
                return true;
            }
            return parts.into_iter().any(|child| self.reaches_call(child));
        }
        self.lowering
            .unit
            .parts(cursor)
            .into_iter()
            .any(|child| self.reaches_call(child))
    }

    /// Answers one expression with every transparent wrapper removed.
    ///
    /// A parenthesis and an implicit conversion clang did not name are both
    /// one child deep and change nothing about which object is named, so a
    /// question about *what* is named looks through them; a question about
    /// what *type* is answered does not, and that is why this is a separate
    /// method rather than something the expression lowering does everywhere.
    #[must_use]
    pub fn strip(&self, cursor: Cursor) -> Cursor {
        let mut carried = cursor;
        loop {
            let kind = self.lowering.unit.kind(carried);
            if !matches!(
                kind,
                CursorKind::ParenExpr | CursorKind::UnexposedExpr
            ) {
                return carried;
            }
            let parts = self.lowering.unit.parts(carried);
            match parts.first() {
                None => return carried,
                Some(child) => carried = *child,
            }
        }
    }

    /// Answers whether this record needs a frame at all.
    ///
    /// One that neither places an object nor calls does not: it has nothing
    /// to spill and no return address to keep, so it allocates nothing and
    /// pushes nothing.
    #[inline]
    #[must_use]
    pub const fn framed(&self) -> bool {
        self.frame.occupied() || self.calls
    }

    /// Emits the single exit every `return` in the body branches to.
    ///
    /// One landing for every `return`, so the frame teardown
    /// and the register restore are written once however many returns the
    /// body has. That is also why the returns are collected during lowering
    /// and retargeted here: their destination does not exist until the body
    /// is finished.
    ///
    /// The frame is emitted only when one is actually taken, so a body whose
    /// locals all stayed in registers pays no prologue and no epilogue.
    fn emit_epilogue(&mut self) -> Result<()> {
        let landing = self.here();
        for index in ::core::mem::take(&mut self.returns) {
            self.retarget(index, landing)?;
        }
        let frame = self.frame.bytes();
        let framed = self.framed();
        let mask = self.registers.saved_mask();
        if framed {
            self.emit(
                Opcode::StackFree32,
                [None; SCHEMA_SLOTS],
                0,
                frame,
                None,
            )?;
        }
        if self.registers.saves() {
            self.emit(
                Opcode::PopFrameRestore,
                [None; SCHEMA_SLOTS],
                0,
                mask,
                None,
            )?;
        }
        if framed {
            self.plain(Opcode::PopFrame, &[])?;
        }
        self.plain(Opcode::Ret, &[])?;
        Ok(())
    }

    /// Hands this record's prologue to the program, to be inserted on
    /// commit.
    fn stage_prologue(&mut self) -> Result<()> {
        let ordinal = self.lowering.ir.records().saturating_sub(1);
        let framed = self.framed();
        let mask = self.registers.saved_mask();
        let frame = self.frame.bytes();
        if framed {
            if Program::stage(
                &mut self.lowering.ir,
                IrSite {
                    record: ordinal,
                    index: 0,
                },
                &OpCode::PushFrame(carried::PushFrame {}),
            )
            .is_err()
            {
                bail!(Other, "a frame entry could not be staged")
            }
        }
        if self.registers.saves() {
            if Program::stage(
                &mut self.lowering.ir,
                IrSite {
                    record: ordinal,
                    index: 0,
                },
                &OpCode::PushFrameSave(carried::PushFrameSave {
                    extent: None,
                    preserved: mask,
                }),
            )
            .is_err()
            {
                bail!(Other, "a saved-register entry could not be staged")
            }
        }
        if framed {
            if Program::stage(
                &mut self.lowering.ir,
                IrSite {
                    record: ordinal,
                    index: 0,
                },
                &OpCode::StackAlloc32(carried::StackAlloc32 { word: frame }),
            )
            .is_err()
            {
                bail!(Other, "a stack allocation could not be staged")
            }
        }
        Ok(())
    }

    /// Resolves every forward `goto` once the whole body is walked.
    ///
    /// Deferred because a `goto` may name a label that appears later, so the
    /// target is unknown when the branch is emitted. A label the body never
    /// declares is refused here rather than left as a branch to nowhere,
    /// and the site is carried alongside so the diagnostic names the `goto`
    /// and not the end of the function.
    fn settle_gotos(&mut self) -> Result<()> {
        for (name, index, site) in ::core::mem::take(&mut self.gotos) {
            let Some(target) = self.labels.get(&name).copied() else {
                bail!(
                    InvalidData,
                    "a `goto` names the label `{name}`, which this body \
                     never declares (line {})",
                    site.line,
                )
            };
            self.retarget(index, target)?;
        }
        Ok(())
    }

    /// Turns every transfer that reaches the step after it into a `Nop`.
    ///
    /// Emission runs forward and cannot know that the step a branch is aimed at
    /// will turn out to be the one after it, the `return` that closes a body
    /// reaches the epilogue, and the epilogue is what follows it. This is the
    /// one peephole that removes them, and it rewrites rather than deletes
    /// because deleting would move every index and every target in the record.
    fn settle_transfers(&mut self) -> Result<()> {
        let ordinal = self.lowering.ir.records().saturating_sub(1);
        let steps = self.lowering.ir.length(ordinal);
        for index in 0..steps {
            let Some(step) = self.lowering.ir.at(IrSite {
                record: ordinal,
                index,
            }) else {
                continue;
            };
            if matches!(
                step,
                OpCode::Jump(carried::Jump { target }) if target == index + 1
            ) {
                self.rewrite_nop(index)?;
            }
        }
        Ok(())
    }

    /// Moves the incoming arguments to wherever their locals live.
    ///
    /// An implicit `this` is homed first and consumes argument register zero,
    /// which is what makes a method's declared parameters start at one.
    /// Doing it here rather than in the caller keeps the register numbering
    /// in one place.
    fn home_parameters(&mut self, function: &Defined) -> Result<()> {
        let parameters = self.lowering.unit.parameters(function.cursor);
        let mut argument = 0_usize;
        if function.member {
            let home = self.take_home(Shape::Scalar(Scalar::Pointer))?;
            self.settle_parameter(home, Register::R0)?;
            self.locals.insert(Identity::This, home);
            argument += 1;
        }
        for parameter in parameters {
            if argument >= INTEGER_ARGUMENT_REGISTERS {
                bail!(
                    Unsupported,
                    "a record taking more than {INTEGER_ARGUMENT_REGISTERS} \
                     arguments has no PolyASM calling spelling",
                )
            }
            let ty = self.lowering.unit.ty(parameter);
            let shape = shape_of(self.lowering.unit, ty)?;
            if matches!(shape, Shape::Aggregate { .. }) {
                bail!(
                    Unsupported,
                    "`{}` is passed by value, and PolyASM's calling \
                     spellings carry only registers",
                    self.lowering.unit.spelling(parameter),
                )
            }
            let identity = self.lowering.unit.identity(parameter);
            let escapes = self.escaping.contains(&identity);
            let home = if escapes {
                self.slot(shape)?
            } else {
                self.take_home(shape)?
            };
            let Some(register) = Register::EVERY.get(argument).copied() else {
                bail!(
                    Unsupported,
                    "an argument position names no PolyASM register",
                )
            };
            self.settle_parameter(home, register)?;
            self.locals.insert(identity, home);
            argument += 1;
        }
        Ok(())
    }

    /// Moves one argument from the register it arrived in to its local's home.
    ///
    /// The move is emitted even when the two are the same register, because the
    /// argument registers are reused as temporaries later in the body: leaving
    /// a parameter in its arrival register would let the first expression
    /// that needs a temporary overwrite it.
    ///
    /// The bank is chosen from the local's own scalar type, not from the
    /// argument position, since the two banks number their argument
    /// registers separately.
    fn settle_parameter(
        &mut self,
        home: Local,
        arriving: Register,
    ) -> Result<()> {
        match home {
            Local::Register { register, scalar } => {
                if scalar.floating() {
                    self.emit(
                        Opcode::Fmov,
                        Self::pack(&[register, arriving]),
                        0,
                        0,
                        None,
                    )?;
                } else {
                    self.mov(register, arriving)?;
                }
                Ok(())
            }
            Local::Slot { offset, shape } => {
                let Some(scalar) = shape.scalar() else {
                    bail!(
                        Unsupported,
                        "an aggregate argument has no register to arrive in",
                    )
                };
                let stack = self.registers.stack();
                let Ok(displacement) = i32::try_from(offset) else {
                    bail!(
                        Unsupported,
                        "a parameter's frame slot sits past the displacement \
                         a store can carry",
                    )
                };
                self.store(arriving, stack, displacement, scalar)
            }
        }
    }

    /// Gives one object a home, in a register where it is eligible.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the frame overflows.
    pub fn take_home(&mut self, shape: Shape) -> Result<Local> {
        let limit = self.lowering.options.register_locals;
        let leaf = !self.calls;
        if let Some(scalar) = shape.scalar()
            && scalar.bytes() <= self.lowering.options.register_object_bytes
        {
            let bank = if scalar.floating() {
                Bank::Floating
            } else {
                Bank::Integer
            };
            if let Some(register) = self.registers.home(limit, bank, leaf) {
                return Ok(Local::Register { register, scalar });
            }
        }
        self.slot(shape)
    }

    /// Gives one object a frame slot.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the frame overflows.
    #[inline]
    pub fn slot(&mut self, shape: Shape) -> Result<Local> {
        let offset = self.frame.place(shape.bytes(), shape.align())?;
        Ok(Local::Slot { offset, shape })
    }

    /// Answers the index the step after this one takes.
    #[inline]
    #[must_use]
    pub fn here(&self) -> u32 {
        self.lowering.ir.pending()
    }

    /// Packs a register list into the fixed-width array a [`Step`] carries.
    #[must_use]
    #[inline]
    pub fn pack(registers: &[Register]) -> [Option<Register>; SCHEMA_SLOTS] {
        let mut carried = [None; SCHEMA_SLOTS];
        for (slot, register) in carried.iter_mut().zip(registers.iter()) {
            *slot = Some(*register);
        }
        carried
    }

    /// Emits one step and answers its index in the record.
    ///
    /// Every instruction this frontend produces goes through here, so the
    /// operand conventions of a [`Step`] (`registers[0]` is the destination,
    /// `registers[1]` and `registers[2]` are the sources, a signed operand is
    /// `immediate` and an unsigned one is `auxiliary`) are honoured in one
    /// place.
    pub fn emit(
        &mut self,
        opcode: Opcode,
        registers: [Option<Register>; SCHEMA_SLOTS],
        immediate: i64,
        auxiliary: u32,
        target: Option<u32>,
    ) -> Result<u32> {
        let step = Step {
            opcode,
            registers,
            immediate,
            auxiliary,
            step: 0,
            mask: 0,
            landing: target.or_else(|| entered(opcode, immediate)),
            callee: entered(opcode, immediate),
            address: 0,
            target_index: 0,
            target_offset: 0,
            stated_site: 0,
        };
        let Ok(index) = self.lowering.ir.push(step, self.site) else {
            bail!(Other, "a step is emitted before any record is opened")
        };
        Ok(index)
    }

    /// Emits one step naming only registers.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    #[inline]
    pub fn plain(
        &mut self,
        opcode: Opcode,
        registers: &[Register],
    ) -> Result<u32> {
        self.emit(opcode, Self::pack(registers), 0, 0, None)
    }

    /// Overwrites one emitted step.
    ///
    /// This is how a forward branch gets its destination: the step is emitted
    /// with a placeholder and rewritten once the target is known. It goes
    /// through `replace_step`, which cannot change the step count, so every
    /// index handed out stays valid, staging an insertion here would
    /// invalidate the very indices being repaired.
    fn rewrite_nop(&mut self, index: u32) -> Result<()> {
        let ordinal = self.lowering.ir.records().saturating_sub(1);
        if Program::replace(
            &mut self.lowering.ir,
            IrSite {
                record: ordinal,
                index,
            },
            &OpCode::Nop(carried::Nop {}),
        )
        .is_err()
        {
            bail!(Other, "a prologue step could not be rewritten")
        }
        Ok(())
    }

    /// Points one emitted transfer at a step.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the index names no step of this record.
    #[inline]
    pub fn retarget(&mut self, index: u32, target: u32) -> Result<()> {
        if self.lowering.ir.patch(index, target).is_err() {
            bail!(Other, "a transfer could not be pointed at its target")
        }
        Ok(())
    }

    /// Points one emitted transfer at whatever comes next.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the index names no step of this record.
    #[inline]
    pub fn land(&mut self, index: u32) -> Result<()> {
        let here = self.here();
        self.retarget(index, here)
    }

    /// Emits an unconditional transfer to be pointed at later.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    #[inline]
    pub fn jump(&mut self) -> Result<u32> {
        self.emit(Opcode::Jump, [None; SCHEMA_SLOTS], 0, 0, None)
    }

    /// Emits a transfer taken when `register` is zero, to be pointed at
    /// later.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    pub fn branch_if_zero(&mut self, register: Register) -> Result<u32> {
        self.emit(Opcode::BrIfNot, Self::pack(&[register]), 0, 0, None)
    }

    /// Emits a transfer taken when `register` is non-zero, to be pointed at
    /// later.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    #[inline]
    pub fn branch_if_nonzero(&mut self, register: Register) -> Result<u32> {
        self.emit(Opcode::BrIf, Self::pack(&[register]), 0, 0, None)
    }

    /// Materialises one integer constant into a register.
    ///
    /// The narrowest spelling that carries the value, because the width of
    /// the spelling is what the operand costs and nothing downstream can
    /// narrow it afterwards without knowing the value again.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    pub fn constant(&mut self, register: Register, value: i64) -> Result<()> {
        let one = Self::pack(&[register]);
        match value {
            0 => self.emit(Opcode::Xzero, one, 0, 0, None)?,
            1 => self.emit(Opcode::Xone, one, 0, 0, None)?,
            value if i8::try_from(value).is_ok() => {
                self.emit(Opcode::Xconst8, one, value, 0, None)?
            }
            value if i16::try_from(value).is_ok() => {
                self.emit(Opcode::Xconst16, one, value, 0, None)?
            }
            value if i32::try_from(value).is_ok() => {
                self.emit(Opcode::Xconst32, one, value, 0, None)?
            }
            value => self.emit(Opcode::Xconst64, one, value, 0, None)?,
        };
        Ok(())
    }

    /// Moves one integer register into another, emitting nothing where they
    /// are the same.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    #[inline]
    pub fn mov(&mut self, into: Register, from: Register) -> Result<()> {
        if into == from {
            return Ok(());
        }
        self.emit(Opcode::Xmov, Self::pack(&[into, from]), 0, 0, None)?;
        Ok(())
    }

    /// Moves one register of the named bank into another.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    pub fn transfer(
        &mut self,
        bank: Bank,
        into: Register,
        from: Register,
    ) -> Result<()> {
        if into == from {
            return Ok(());
        }
        let opcode = match bank {
            Bank::Integer => Opcode::Xmov,
            Bank::Floating => Opcode::Fmov,
        };
        self.emit(opcode, Self::pack(&[into, from]), 0, 0, None)?;
        Ok(())
    }

    /// Brings a register back to the invariant its C type promises.
    ///
    /// Every arithmetic spelling this frontend emits is the sixty-four bit
    /// one, so a narrower type's result carries whatever the operation left
    /// above its width; this is the single extension that removes it. A
    /// full-width type needs nothing, which is why the common case emits no
    /// instruction at all.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    pub fn normalize(
        &mut self,
        register: Register,
        scalar: Scalar,
    ) -> Result<()> {
        if scalar.whole() || scalar.floating() {
            return Ok(());
        }
        let opcode = match (scalar.bytes(), scalar.signed()) {
            (1, true) => Opcode::Sext8,
            (1, false) => Opcode::Zext8,
            (2, true) => Opcode::Sext16,
            (2, false) => Opcode::Zext16,
            (4, true) => Opcode::Sext32,
            (4, false) => Opcode::Zext32,
            (bytes, _) => bail!(
                Unsupported,
                "no PolyASM extension brings a {bytes}-byte value to a \
                 register",
            ),
        };
        self.emit(opcode, Self::pack(&[register, register]), 0, 0, None)?;
        Ok(())
    }

    /// Loads one scalar from `base` plus `offset`.
    ///
    /// The spelling is chosen by width and signedness and is always followed
    /// by [`Body::normalize`], because PolyASM's narrow loads extend to
    /// thirty-two bits and the register invariant is sixty-four.
    ///
    /// # Errors
    ///
    /// Answers `Err` for a scalar with no load spelling.
    pub fn load(
        &mut self,
        into: Register,
        base: Register,
        offset: i32,
        scalar: Scalar,
    ) -> Result<()> {
        let opcode = match scalar {
            Scalar::Single => Opcode::Fload32LeO32,
            Scalar::Double => Opcode::Fload64LeO32,
            Scalar::Pointer => Opcode::XLoad64LeO32,
            Scalar::Integer { bytes, signed } => match (bytes, signed) {
                (1, false) => Opcode::XLoad8U32O32,
                (1, true) => Opcode::XLoad8S32O32,
                (2, false) => Opcode::XLoad16LeU32O32,
                (2, true) => Opcode::XLoad16LeS32O32,
                (4, _) => Opcode::XLoad32LeO32,
                (8, _) => Opcode::XLoad64LeO32,
                (bytes, _) => bail!(
                    Unsupported,
                    "no PolyASM load reads a {bytes}-byte value",
                ),
            },
        };
        self.emit(
            opcode,
            Self::pack(&[into, base]),
            i64::from(offset),
            0,
            None,
        )?;
        self.normalize(into, scalar)
    }

    /// Stores one scalar to `base` plus `offset`.
    ///
    /// # Errors
    ///
    /// Answers `Err` for a scalar with no store spelling.
    pub fn store(
        &mut self,
        from: Register,
        base: Register,
        offset: i32,
        scalar: Scalar,
    ) -> Result<()> {
        let opcode = match scalar {
            Scalar::Single => Opcode::Fstore32LeO32,
            Scalar::Double => Opcode::Fstore64LeO32,
            Scalar::Pointer => Opcode::XStore64LeO32,
            Scalar::Integer { bytes, .. } => match bytes {
                1 => Opcode::XStore8O32,
                2 => Opcode::XStore16LeO32,
                4 => Opcode::XStore32LeO32,
                8 => Opcode::XStore64LeO32,
                bytes => bail!(
                    Unsupported,
                    "no PolyASM store writes a {bytes}-byte value",
                ),
            },
        };
        self.emit(
            opcode,
            Self::pack(&[from, base]),
            i64::from(offset),
            0,
            None,
        )?;
        Ok(())
    }

    /// Adds an unsigned displacement to a register.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the record is full.
    pub fn displace(
        &mut self,
        into: Register,
        base: Register,
        offset: u32,
    ) -> Result<()> {
        if offset == 0 {
            return self.mov(into, base);
        }
        self.emit(
            Opcode::Xadd64U32,
            Self::pack(&[into, base]),
            0,
            offset,
            None,
        )?;
        Ok(())
    }

    /// Says that this record reaches a call.
    #[inline]
    pub fn note_call(&mut self) {
        self.calls = true;
    }
}
