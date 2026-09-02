//! C and C++ statements, lowered into PolyASM steps.
//!
//! # Why the source bytes are read here
//!
//! Clang's index API answers a `for` statement's children as a flat list and
//! will not say which clause each came from, so `for (; i < n; )` and
//! `for (i = 0; ; )` are indistinguishable by shape alone. The one thing
//! that does distinguish them is where the header's two semicolons are, and
//! clang answers a byte offset for every cursor, so [`Body::for_clauses`]
//! finds the semicolons in the caller's own source and sorts the children by
//! the region they fall in. It is the only place this frontend looks at
//! characters rather than at the AST, and it looks at exactly two of them.
//!
//! # `switch` is dispatched after its body
//!
//! A `case` label is a position inside a body that has not been lowered yet,
//! so the dispatch cannot be emitted before it. The body is lowered first,
//! recording where each arm landed, and the dispatch is emitted after it and
//! reached by a jump from the top. That is also what makes a jump table
//! possible at all: the arms are known, as indices, before a single one of
//! them has to be spelled.

use ::alloc::vec::Vec;
use ::polyasm_format::{executable::Opcode, ir::NO_STEP};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::{
    clang::{Cursor, CursorKind},
    layout::{Shape, shape_of},
    lower::{
        body::{Body, Enclosing, Local},
        expr::Place,
        regs::Bank,
    },
};

/// Where the arms of one `switch` landed.
#[derive(Clone, Debug, Default)]
pub struct Arms {
    /// One `case` value and the step it reaches.
    pub cases: Vec<(i64, u32)>,

    /// The step a `default` reaches, where there is one.
    pub default: Option<u32>,
}

impl Body<'_, '_> {
    /// Lowers one statement.
    ///
    /// # Errors
    ///
    /// Answers `Err` for a statement with no PolyASM spelling.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per clang statement kind, and nothing else"
    )]
    pub fn statement(&mut self, cursor: Cursor) -> Result<()> {
        self.site = self.lowering.unit.site(cursor);
        match self.lowering.unit.kind(cursor) {
            CursorKind::CompoundStmt | CursorKind::UnexposedStmt => {
                for child in self.lowering.unit.parts(cursor) {
                    self.statement(child)?;
                }
                Ok(())
            }
            CursorKind::NullStmt => Ok(()),
            CursorKind::DeclStmt => {
                for child in self.lowering.unit.parts(cursor) {
                    if self.lowering.unit.kind(child) == CursorKind::VarDecl {
                        self.declare_local(child)?;
                    }
                }
                Ok(())
            }
            CursorKind::ReturnStmt => self.answer(cursor),
            CursorKind::IfStmt => self.branch(cursor),
            CursorKind::WhileStmt => self.repeat_while(cursor),
            CursorKind::DoStmt => self.repeat_until(cursor),
            CursorKind::ForStmt => self.repeat_for(cursor),
            CursorKind::SwitchStmt => self.dispatch(cursor),
            CursorKind::CaseStmt => {
                let parts = self.lowering.unit.parts(cursor);
                if parts.is_empty() {
                    bail!(InvalidData, "a `case` with no value")
                }
                let Some(value) = self.lowering.unit.constant(parts[0]) else {
                    bail!(
                        Unsupported,
                        "clang folded no value for this `case` (line {})",
                        self.site.line,
                    )
                };
                let here = self.here();
                match self.arms.last_mut() {
                    None => bail!(
                        InvalidData,
                        "a `case` outside any `switch` (line {})",
                        self.site.line,
                    ),
                    Some(arms) => arms.cases.push((value, here)),
                }
                for part in parts.iter().skip(1) {
                    self.statement(*part)?;
                }
                Ok(())
            }
            CursorKind::DefaultStmt => {
                let here = self.here();
                match self.arms.last_mut() {
                    None => bail!(
                        InvalidData,
                        "a `default` outside any `switch` (line {})",
                        self.site.line,
                    ),
                    Some(arms) => arms.default = Some(here),
                }
                for part in self.lowering.unit.parts(cursor) {
                    self.statement(part)?;
                }
                Ok(())
            }
            CursorKind::BreakStmt => {
                let index = self.jump()?;
                match self.enclosing.last_mut() {
                    None => bail!(
                        InvalidData,
                        "a `break` outside any loop or `switch` (line {})",
                        self.site.line,
                    ),
                    Some(enclosing) => enclosing.breaks.push(index),
                }
                Ok(())
            }
            CursorKind::ContinueStmt => {
                let index = self.jump()?;
                let Some(enclosing) = self
                    .enclosing
                    .iter_mut()
                    .rev()
                    .find(|enclosing| enclosing.loops)
                else {
                    bail!(
                        InvalidData,
                        "a `continue` outside any loop (line {})",
                        self.site.line,
                    )
                };
                enclosing.continues.push(index);
                Ok(())
            }
            CursorKind::LabelStmt => {
                let name = self.lowering.unit.spelling(cursor);
                let here = self.here();
                self.labels.insert(name, here);
                for part in self.lowering.unit.parts(cursor) {
                    self.statement(part)?;
                }
                Ok(())
            }
            CursorKind::GotoStmt => {
                let Some(label) = self.lowering.unit.referenced(cursor) else {
                    bail!(InvalidData, "a `goto` naming no label")
                };
                let name = self.lowering.unit.spelling(label);
                let index = self.jump()?;
                let site = self.site;
                self.gotos.push((name, index, site));
                Ok(())
            }
            _ => {
                let value = self.value(cursor)?;
                self.release(value);
                Ok(())
            }
        }
    }

    /// Gives one local a home, in a register or in the frame.
    ///
    /// A local whose address is taken must live in the frame, because a
    /// register has no address to hand out. That is why escape analysis
    /// runs before this rather than a local being promoted afterwards --
    /// the decision has to be made before the first reference is lowered.
    fn declare_local(&mut self, cursor: Cursor) -> Result<()> {
        let ty = self.lowering.unit.ty(cursor);
        let shape = shape_of(self.lowering.unit, ty)?;
        let identity = self.lowering.unit.identity(cursor);
        let escapes = self.escaping.contains(&identity)
            || self.lowering.unit.is_volatile(ty);
        let home = if escapes {
            self.slot(shape)?
        } else {
            self.take_home(shape)?
        };
        self.locals.insert(identity, home);
        let Some(initialiser) = self.lowering.unit.initialiser(cursor) else {
            return Ok(());
        };
        let place = match home {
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
        };
        if let Shape::Aggregate { bytes, align } = shape {
            return self.initialise_aggregate(
                cursor,
                initialiser,
                place,
                bytes,
                align,
            );
        }
        let value = self.value(initialiser)?;
        self.write(place, value)?;
        self.release(value);
        Ok(())
    }

    /// Initialises one aggregate from bytes clang folded.
    ///
    /// The braced initialiser is folded to bytes, interned beside the
    /// program's other constants, and copied in. An initialiser clang cannot
    /// fold -- one naming a local, or a call -- is refused rather than
    /// half-applied.
    fn initialise_aggregate(
        &mut self,
        declaration: Cursor,
        initialiser: Cursor,
        place: Place,
        bytes: u32,
        align: u32,
    ) -> Result<()> {
        if !matches!(
            self.lowering.unit.kind(initialiser),
            CursorKind::InitListExpr | CursorKind::StringLiteral
        ) {
            bail!(
                Unsupported,
                "an aggregate initialised by anything but braces or a \
                 string literal has no PolyASM spelling (line {})",
                self.site.line,
            )
        }
        let shape = Shape::Aggregate { bytes, align };
        let folded = self.lowering.initial_bytes(declaration, shape)?;
        let offset = self.lowering.ir.intern(&folded, align);
        let base = self.registers.take(Bank::Integer)?;
        #[expect(
            clippy::cast_possible_wrap,
            reason = "an interned address is bounded by the constants"
        )]
        let address =
            (self.lowering.options.constants_base + u64::from(offset)) as i64;
        self.constant(base, address)?;
        let source = Place::Memory {
            base,
            offset: 0,
            owned: true,
            shape,
        };
        self.copy(place, source, bytes, align)?;
        self.registers.release(Bank::Integer, base);
        Ok(())
    }

    /// Lowers a `return`, converting to the declared result type.
    ///
    /// The conversion happens here rather than at the epilogue because each
    /// return carries its own expression and its own type; converting at
    /// the single exit would need the type of whichever return reached it.
    /// A bare `return` in a non-void function leaves the result register
    /// untouched, which is what C leaves undefined.
    fn answer(&mut self, cursor: Cursor) -> Result<()> {
        let parts = self.lowering.unit.parts(cursor);
        if let Some(expression) = parts.first().copied() {
            let value = self.value(expression)?;
            let value = match self.result.scalar() {
                None => value,
                Some(scalar) => self.convert(value, scalar)?,
            };
            let bank = value.bank();
            let result = self.lowering.options.result_register;
            self.transfer(bank, result, value.register)?;
            self.release(value);
        }
        let index = self.jump()?;
        self.returns.push(index);
        Ok(())
    }

    /// Lowers `if`, with or without an `else`.
    ///
    /// The condition is reduced to a truth value first, because C admits any
    /// scalar where a condition is expected and the emitted branch tests
    /// against zero. Without that a pointer or a float would be branched on
    /// as raw bits.
    fn branch(&mut self, cursor: Cursor) -> Result<()> {
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "an `if` with no consequence")
        }
        let condition = self.value(parts[0])?;
        let condition = self.truth(condition)?;
        let otherwise = self.branch_if_zero(condition.register)?;
        self.release(condition);
        self.statement(parts[1])?;
        if parts.len() > 2 {
            let joined = self.jump()?;
            self.land(otherwise)?;
            self.statement(parts[2])?;
            self.land(joined)?;
        } else {
            self.land(otherwise)?;
        }
        Ok(())
    }

    /// Lowers `while`, testing before the body.
    ///
    /// The condition is re-emitted at the top of each turn rather than the loop
    /// being rotated, so a `continue` has one place to branch to and the shape
    /// matches what the source says.
    fn repeat_while(&mut self, cursor: Cursor) -> Result<()> {
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "a `while` with no body")
        }
        let top = self.here();
        let condition = self.value(parts[0])?;
        let condition = self.truth(condition)?;
        let leaving = self.branch_if_zero(condition.register)?;
        self.release(condition);
        self.enclosing.push(Enclosing {
            loops: true,
            ..Enclosing::default()
        });
        self.statement(parts[1])?;
        let enclosing = self.enclosing.pop().unwrap_or_default();
        for index in enclosing.continues {
            self.retarget(index, top)?;
        }
        let again = self.jump()?;
        self.retarget(again, top)?;
        self.land(leaving)?;
        for index in enclosing.breaks {
            self.land(index)?;
        }
        Ok(())
    }

    /// Lowers `do`/`while`, testing after the body.
    ///
    /// The enclosing frame is pushed before the body is walked, so a `break` or
    /// `continue` inside it resolves against this loop. The body always runs
    /// once, which is the whole difference from [`Self::repeat_while`].
    fn repeat_until(&mut self, cursor: Cursor) -> Result<()> {
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "a `do` with no condition")
        }
        let top = self.here();
        self.enclosing.push(Enclosing {
            loops: true,
            ..Enclosing::default()
        });
        self.statement(parts[0])?;
        let enclosing = self.enclosing.pop().unwrap_or_default();
        let testing = self.here();
        let condition = self.value(parts[1])?;
        let condition = self.truth(condition)?;
        let again = self.branch_if_nonzero(condition.register)?;
        self.release(condition);
        self.retarget(again, top)?;
        for index in enclosing.continues {
            self.retarget(index, testing)?;
        }
        for index in enclosing.breaks {
            self.land(index)?;
        }
        Ok(())
    }

    /// Lowers `for`, including the forms that omit clauses.
    ///
    /// An absent condition is an unconditional loop rather than an error, which
    /// is how `for (;;)` is written. The step clause is emitted at the
    /// point `continue` branches to, not at the end of the body -- a
    /// `continue` must run it, and placing it after the body's last
    /// statement would skip it.
    fn repeat_for(&mut self, cursor: Cursor) -> Result<()> {
        let clauses = self.for_clauses(cursor)?;
        for part in &clauses.initial {
            self.statement(*part)?;
        }
        let top = self.here();
        let leaving = match clauses.condition {
            None => None,
            Some(condition) => {
                let value = self.value(condition)?;
                let value = self.truth(value)?;
                let index = self.branch_if_zero(value.register)?;
                self.release(value);
                Some(index)
            }
        };
        self.enclosing.push(Enclosing {
            loops: true,
            ..Enclosing::default()
        });
        if let Some(body) = clauses.body {
            self.statement(body)?;
        }
        let enclosing = self.enclosing.pop().unwrap_or_default();
        let stepping = self.here();
        for index in enclosing.continues {
            self.retarget(index, stepping)?;
        }
        for part in &clauses.increment {
            self.statement(*part)?;
        }
        let again = self.jump()?;
        self.retarget(again, top)?;
        if let Some(index) = leaving {
            self.land(index)?;
        }
        for index in enclosing.breaks {
            self.land(index)?;
        }
        Ok(())
    }

    /// Lowers `switch`, as a jump table where the arms are dense enough and as
    /// a chain of comparisons otherwise.
    ///
    /// The control value is materialised into a register it owns, because the
    /// table index is computed from it by subtracting the low bound --
    /// doing that in place would clobber a value the fallback chain still
    /// needs.
    fn dispatch(&mut self, cursor: Cursor) -> Result<()> {
        let parts = self.lowering.unit.parts(cursor);
        if parts.len() < 2 {
            bail!(InvalidData, "a `switch` with no body")
        }
        let control = self.value(parts[0])?;
        let control = self.owned(control)?;
        let entering = self.jump()?;
        self.enclosing.push(Enclosing::default());
        self.arms.push(Arms::default());
        self.statement(parts[1])?;
        let arms = self.arms.pop().unwrap_or_default();
        let enclosing = self.enclosing.pop().unwrap_or_default();
        let leaving = self.jump()?;
        self.land(entering)?;
        let missed = self.emit_dispatch(control.register, &arms)?;
        self.release(control);
        self.land(leaving)?;
        for index in missed {
            self.land(index)?;
        }
        for index in enclosing.breaks {
            self.land(index)?;
        }
        Ok(())
    }

    /// Emits one `switch`'s dispatch and answers the transfers that miss it.
    ///
    /// A dense set of arms becomes one `BrTable32` and everything else
    /// becomes a chain of compare-and-branch, because a table over a sparse
    /// range would be an arm per unnamed value and the limit that stops that
    /// is [`crate::Options::jump_table_limit`].
    fn emit_dispatch(&mut self, control: u8, arms: &Arms) -> Result<Vec<u32>> {
        let mut missed = Vec::new();
        if arms.cases.is_empty() {
            return match arms.default {
                None => {
                    let index = self.jump()?;
                    missed.push(index);
                    Ok(missed)
                }
                Some(target) => {
                    let index = self.jump()?;
                    self.retarget(index, target)?;
                    Ok(missed)
                }
            };
        }
        let low = arms.cases.iter().map(|(value, _)| *value).min();
        let high = arms.cases.iter().map(|(value, _)| *value).max();
        if let (Some(low), Some(high)) = (low, high)
            && let Some(span) = high
                .checked_sub(low)
                .and_then(|span| u32::try_from(span).ok()?.checked_add(1))
            && span <= self.lowering.options.jump_table_limit
            && arms.cases.len() * 2 >= span as usize
        {
            return self.emit_table(control, arms, low, span);
        }
        for (value, target) in &arms.cases {
            let index = if i64::from(*value as i32) == *value {
                #[expect(
                    clippy::cast_sign_loss,
                    clippy::cast_possible_truncation,
                    reason = "the value was checked to fit thirty-two bits"
                )]
                let carried = *value as i32 as u32;
                self.emit(
                    Opcode::BrIfXeq64I32,
                    Self::pack(&[control]),
                    0,
                    carried,
                    None,
                )?
            } else {
                let held = self.registers.take(Bank::Integer)?;
                self.constant(held, *value)?;
                let index = self.emit(
                    Opcode::BrIfXeq64,
                    Self::pack(&[control, held]),
                    0,
                    0,
                    None,
                )?;
                self.registers.release(Bank::Integer, held);
                index
            };
            self.retarget(index, *target)?;
        }
        let index = self.jump()?;
        match arms.default {
            None => missed.push(index),
            Some(target) => self.retarget(index, target)?,
        }
        Ok(missed)
    }

    /// Emits the jump table itself and answers the arms that fell outside it.
    ///
    /// The control value is biased by `low` so the table starts at zero, which
    /// is what lets a switch over a narrow range of large values cost a
    /// table of `span` entries rather than of the values themselves.
    ///
    /// The returned misses are the cases the table could not hold; the caller
    /// emits those as comparisons, so a switch that is mostly dense still
    /// pays a chain only for its outliers.
    fn emit_table(
        &mut self,
        control: u8,
        arms: &Arms,
        low: i64,
        span: u32,
    ) -> Result<Vec<u32>> {
        let mut missed = Vec::new();
        let index = self.registers.take(Bank::Integer)?;
        self.mov(index, control)?;
        if low != 0 {
            let base = self.registers.take(Bank::Integer)?;
            self.constant(base, low)?;
            self.emit(
                Opcode::Xsub64,
                Self::pack(&[index, index, base]),
                0,
                0,
                None,
            )?;
            self.registers.release(Bank::Integer, base);
        }
        let fallback = self.emit(
            Opcode::BrIfXugteq64U32,
            Self::pack(&[index]),
            0,
            span,
            None,
        )?;
        let default_step = arms.default;
        let landing: Vec<u32> = (0..span)
            .map(|slot| {
                let value = low + i64::from(slot);
                arms.cases
                    .iter()
                    .find(|(carried, _)| *carried == value)
                    .map(|(_, target)| *target)
                    .or(default_step)
                    .unwrap_or(NO_STEP)
            })
            .collect();
        let table = self.emit(
            Opcode::BrTable32,
            Self::pack(&[index]),
            0,
            span,
            None,
        )?;
        self.registers.release(Bank::Integer, index);
        if self.lowering.ir.attach_table(table, &landing).is_err() {
            bail!(Other, "a jump table could not be attached to its step")
        }
        for (slot, target) in landing.iter().enumerate() {
            if *target == NO_STEP {
                continue;
            }
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the span was checked against the table limit"
            )]
            let arm = slot as u32;
            if self.lowering.ir.patch_arm(table, arm, *target).is_err() {
                bail!(Other, "a jump-table arm could not be pointed")
            }
        }
        let escape = self.jump()?;
        match default_step {
            None => {
                missed.push(fallback);
                missed.push(escape);
            }
            Some(target) => {
                self.retarget(fallback, target)?;
                self.retarget(escape, target)?;
            }
        }
        Ok(missed)
    }

    /// Sorts one `for` header's children into the clauses they came from.
    ///
    /// # Errors
    ///
    /// Answers `Err` where the header carries no two semicolons, which is a
    /// `for` clang would not have accepted.
    pub fn for_clauses(&self, cursor: Cursor) -> Result<Clauses> {
        let (start, _) = self.lowering.unit.extent(cursor);
        let source = self.lowering.source;
        let mut position = start.offset as usize;
        while position < source.len() && source[position] != b'(' {
            position += 1;
        }
        let mut depth = 0_i32;
        let mut semicolons: Vec<usize> = Vec::new();
        let mut closing = source.len();
        let mut scan = position;
        while scan < source.len() {
            match source[scan] {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        closing = scan;
                        break;
                    }
                }
                b';' if depth == 1 => semicolons.push(scan),
                b'"' | b'\'' => {
                    let quote = source[scan];
                    scan += 1;
                    while scan < source.len() && source[scan] != quote {
                        scan += if source[scan] == b'\\' { 2 } else { 1 };
                    }
                }
                _ => {}
            }
            scan += 1;
        }
        if semicolons.len() < 2 {
            bail!(
                InvalidData,
                "a `for` header carrying no two semicolons (line {})",
                start.line,
            )
        }
        let first = semicolons[0];
        let second = semicolons[1];
        let mut clauses = Clauses::default();
        for child in self.lowering.unit.parts(cursor) {
            let at = self.lowering.unit.site(child).offset as usize;
            if at < first {
                clauses.initial.push(child);
            } else if at < second {
                clauses.condition = Some(child);
            } else if at < closing {
                clauses.increment.push(child);
            } else {
                clauses.body = Some(child);
            }
        }
        Ok(clauses)
    }
}

/// One `for` header, sorted into its clauses.
#[derive(Clone, Debug, Default)]
pub struct Clauses {
    /// Everything before the first semicolon.
    pub initial: Vec<Cursor>,

    /// The controlling expression, where there is one.
    pub condition: Option<Cursor>,

    /// Everything between the second semicolon and the closing parenthesis.
    pub increment: Vec<Cursor>,

    /// The body, where there is one.
    pub body: Option<Cursor>,
}
