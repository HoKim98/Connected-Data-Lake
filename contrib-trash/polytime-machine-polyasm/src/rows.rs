//! Projects each named opcode operand into its selection field.
//!
//! Register names, immediates, private slots and relocations retain distinct
//! fields. Each required emitter implementation is written in its machine.

/// Writes one operand of one row into the selection that carries it.
///
/// One arm per source `polyasm-format`'s signature table names, and no arm
/// answering for two: a source the table gains reaches no arm here and is
/// named where it is added rather than swallowed by a rule that guessed.
///
/// `(arms)` writes nothing. A jump table's landings are a slice and a
/// selection is a `Copy` value with no room for one, which is why
/// [`crate::select::length`] answers no length for that schema and
/// [`crate::select::encode`] stops at it before a byte is written. The
/// landings reach the wire through [`crate::emit::PolyasmMachine`]'s own
/// arena instead, which is where a table has always been written.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro carried {
    ($selected:ident, $value:expr, (register $slot:literal)) => {
        $selected.registers[$slot] = Some($value.register);
    },
    ($selected:ident, $value:expr, (signed)) => {
        $selected.immediate = i64::from($value);
    },
    ($selected:ident, $value:expr, (unsigned)) => {
        $selected.auxiliary = u32::from($value);
    },
    ($selected:ident, $value:expr, (spill_slot)) => {
        $selected.spill_slot = Some($value);
    },
    ($selected:ident, $value:expr, (wide)) => {
        $selected.mask = $value;
    },
    ($selected:ident, $value:expr, (step)) => {
        $selected.step = Some($value);
    },
    ($selected:ident, $value:expr, (extent)) => {
        $selected.extent = $value;
    },
    ($selected:ident, $value:expr, (target)) => {
        $selected.target = Some($value);
    },
    ($selected:ident, $value:expr, (record)) => {
        $selected.entered = Some($value);
    },
    ($selected:ident, $value:expr, (address)) => {
        $selected.address = Some($value);
    },
    ($selected:ident, $value:expr, (target_index)) => {
        $selected.target_index = $value;
    },
    ($selected:ident, $value:expr, (target_offset)) => {
        $selected.target_offset = $value;
    },
    ($selected:ident, $value:expr, (pc)) => {
        $selected.pc = $value;
    },
    ($selected:ident, $value:expr, (arms)) => {},
}

/// Answers the flat selection one row's operands become.
///
/// The row arrives as the struct `polyasm-format` hands over, one field per
/// operand under the name the signature table gives it, and this reads each
/// field into the place [`crate::select::encode`] reads it back out of. What
/// is carried in is the binding the match arm gave the row, so the fields and
/// everything that reads them stay in one expansion.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro flattened {
    ([$row:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*] []) => {{
        let ::polyasm_format::operands::$name { .. } = $row;
        Selected {
            operation: Opcode::$name,
            ..Selected::default()
        }
    }},

    ([$row:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let mut selected = Selected {
            operation: Opcode::$name,
            ..Selected::default()
        };
        $($crate::rows::carried!(selected, $row.$parameter, $source);)*
        selected
    }},
}

/// Writes the reading that turns any row of the registry into a selection.
///
/// One arm per row, written from the one row list, so a row joining
/// `polyasm-format` is read here without anything being added by hand and a
/// row whose schema this machine has no rule for is named by the compiler.
#[rustc_macro_transparency = "semiopaque"]
pub(crate) macro flattened_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => [$($banks:tt)*] => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        /// Answers the flat selection one instruction's operands become.
        ///
        /// Every operand the row carries and nothing beyond them: a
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
    },
}
