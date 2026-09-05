//! One emission method per registry row, written out of the registry.
//!
//! `polytime_core::machine::Emitter` carries one method per row of the PolyASM
//! opcode registry, and this machine's target *is* PolyASM, so every row is
//! written back out as itself. That is what makes this the crate where the
//! whole surface is derived rather than typed: a row's method name is the row,
//! `Opcode::$name` is the instruction, and the row's own operand schema says
//! which bytes follow the tag.
//!
//! Nothing here reads an opcode tag out of an argument. The row *is* the
//! method, so a machine that spells three of a family and declines the fourth
//! says exactly that, and a row added to `polyasm-format` arrives here as a
//! method with a body rather than as a `match` arm nobody wrote.
//!
//! # Where each half comes from
//!
//! **What a row carries** is `polyasm-format`'s, read through
//! [`::polyasm_format::operand_signature`]: it hands over one parameter list
//! per row, the same list `polytime-core` declares the trait method from, so
//! this crate holds no second reading of any row's operands and a signature
//! that changes cannot change here differently.
//!
//! **How a schema is spelled on the wire** is this crate's, and it is the one
//! thing the signature cannot say. `Xadd32` and `MemoryCopy` carry the same
//! three registers and are written as one packed halfword and as three plain
//! bytes; a consumer handed only the parameter list has nothing to tell them
//! apart with. So [`emitted`] walks the rows itself, matches each row's
//! **schema**, and names the writer that spells it; the parameters arrive from
//! the signature and are handed to that writer in the order the signature
//! states them.
//!
//! # The eight rows named ahead of their schema
//!
//! Four because the signature names them apart, and four because this machine
//! has a spelling choice their schema does not carry.
//!
//! * `Trap` carries the guest program counter and its schema carries nothing,
//!   `Call` reaches a record where every other `Target` row reaches a step, and
//!   `PushFrameSave` and `PopFrameRestore` read their one word as two halves.
//!   Each of the four is named in `polyasm-format`'s signature table for the
//!   same reason it is named here.
//! * `Xconst8`, `Xconst16`, `Xconst32` and `Xconst64` are four spellings of one
//!   value, and which one is written is
//!   [`crate::options::PolyasmMachineOptions`]'s answer. `FConst64` shares
//!   `Xconst64`'s schema and is *not* named here: narrowing it would place a
//!   shorter integer spelling into the floating file.
//!
//! # Why a body is one call and never a block
//!
//! Each arm names a writer and nothing else. `macro_rules` gives a local name
//! written in one arm a scope of its own, so a body written beside the
//! parameter list can reach the parameters and a body written anywhere else
//! cannot: the two `self`s would be two different `self`s. Naming the writer
//! keeps the parameter list and everything that reads it in one expansion,
//! which is why [`spelled`] has one method-writing rule and every writer takes
//! the opcode and then the row's parameters in signature order.

/// Writes one operand of one row into the selection that carries it.
///
/// One arm per source `polyasm-format`'s signature table names, and no arm
/// answering for two: a source the table gains reaches no arm here and is
/// named where it is added rather than swallowed by a rule that guessed.
///
/// `(arms)` writes nothing. A jump table's landings are a slice and a
/// selection is a `Copy` value with no room for one, which is why
/// [`crate::select::length`] answers no length for that schema and
/// [`crate::select::encode`] refuses it before a byte is written. The
/// landings reach the wire through [`crate::emit::PolyasmMachine`]'s own
/// arena instead, which is where a table has always been written.
macro_rules! carried {
    ($selected:ident, $value:expr, (register $slot:literal)) => {
        $selected.registers[$slot] = Some($value.register);
    };
    ($selected:ident, $value:expr, (signed)) => {
        $selected.immediate = i64::from($value);
    };
    ($selected:ident, $value:expr, (unsigned)) => {
        $selected.auxiliary = u32::from($value);
    };
    ($selected:ident, $value:expr, (wide)) => {
        $selected.mask = $value;
    };
    ($selected:ident, $value:expr, (step)) => {
        $selected.step = Some($value);
    };
    ($selected:ident, $value:expr, (extent)) => {
        $selected.extent = $value;
    };
    ($selected:ident, $value:expr, (target)) => {
        $selected.target = Some($value);
    };
    ($selected:ident, $value:expr, (record)) => {
        $selected.entered = Some($value);
    };
    ($selected:ident, $value:expr, (address)) => {
        $selected.address = Some($value);
    };
    ($selected:ident, $value:expr, (target_index)) => {
        $selected.target_index = $value;
    };
    ($selected:ident, $value:expr, (target_offset)) => {
        $selected.target_offset = $value;
    };
    ($selected:ident, $value:expr, (pc)) => {
        $selected.pc = $value;
    };
    ($selected:ident, $value:expr, (arms)) => {};
}
pub(crate) use carried;

/// Answers the flat selection one row's operands become.
///
/// The row arrives as the struct `polyasm-format` hands over, one field per
/// operand under the name the signature table gives it, and this reads each
/// field into the place [`crate::select::encode`] reads it back out of. What
/// is carried in is the binding the match arm gave the row, so the fields and
/// everything that reads them stay in one expansion.
macro_rules! flattened {
    ([$row:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*] []) => {{
        let ::polyasm_format::operands::$name { .. } = $row;
        Selected {
            operation: Opcode::$name,
            ..Selected::default()
        }
    }};

    ([$row:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let mut selected = Selected {
            operation: Opcode::$name,
            ..Selected::default()
        };
        $($crate::rows::carried!(selected, $row.$parameter, $source);)*
        selected
    }};
}
pub(crate) use flattened;

/// Writes the reading that turns any row of the registry into a selection.
///
/// One arm per row, written from the one row list, so a row joining
/// `polyasm-format` is read here without anything being added by hand and a
/// row whose schema this machine has no rule for is named by the compiler.
macro_rules! flattened_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => [$($banks:tt)*] => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        /// Answers the flat selection one instruction's operands become.
        ///
        /// Every operand the row carries and nothing the row does not: a
        /// selection says what an instruction names, and which opcode spells
        /// it is [`crate::emit::PolyasmMachine`]'s own decision, taken after
        /// this answers.
        #[inline]
        pub fn flattened(opcode: &OpCode<'_>) -> Selected {
            match opcode {
                $(
                    OpCode::$name(row) => {
                        ::polyasm_format::operand_signature! {
                            [$crate::rows::flattened] [row] []
                            $name $layout $(($named))?
                            $([$family $($declared)*])?
                        }
                    }
                )+
            }
        }
    };
}
pub(crate) use flattened_rows;
