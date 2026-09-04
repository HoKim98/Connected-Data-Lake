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
    ($selected:ident, $value:expr, (target)) => {
        $selected.target = Some($value);
    };
    ($selected:ident, $value:expr, (record)) => {
        $selected.entered = Some($value);
    };
    ($selected:ident, $value:expr, (address)) => {
        $selected.address = Some($value);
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
            operation: u32::from(Opcode::$name.tag()),
            ..Selected::default()
        }
    }};

    ([$row:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {{
        let mut selected = Selected {
            operation: u32::from(Opcode::$name.tag()),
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

/// Writes one emission method out of one row's signature.
///
/// The rule every schema arm of [`emitted`] ends at. What is carried in is the
/// writer this machine spells the schema with, and the parameters are
/// `polyasm-format`'s own: this restates neither, so a signature that gains a
/// parameter reaches the body by expansion and a writer that has not gained
/// one is named by the compiler at the call.
macro_rules! spelled {
    ([row_nothing] $name:ident [$($banks:tt)*] [$($attribute:tt)*] []) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let ::polyasm_format::operands::$name { .. } = row;
            self.write(Opcode::$name, &[])?;
            self.stepped()
        }
    };

    ([row_site] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$site:ident: $site_kind:ty = $site_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "PolyASM's refusal carries no operand, so the guest program \
             counter the registry names arrives here and is dropped: there \
             is nowhere on the wire to put it, and inventing a place would \
             be spelling an instruction the ISA has not got."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let $site = row.$site;
            let _unwritten: $site_kind = $site;
            self.write(Opcode::$name, &[])?;
            self.stepped()
        }
    };

    ([row_register] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[row.$first.register.number()])?;
            self.stepped()
        }
    };

    ([row_ordinal] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$ordinal:ident: $ordinal_kind:ty = $ordinal_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[row.$ordinal])?;
            self.stepped()
        }
    };

    ([row_two_registers] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
            ])?;
            self.stepped()
        }
    };

    ([row_three_registers] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
            ])?;
            self.stepped()
        }
    };

    ([row_four_registers] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt,
         $fourth:ident: $fourth_kind:ty = $fourth_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
                row.$fourth.register.number(),
            ])?;
            self.stepped()
        }
    };

    ([row_six_registers] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt,
         $fourth:ident: $fourth_kind:ty = $fourth_source:tt,
         $fifth:ident: $fifth_kind:ty = $fifth_source:tt,
         $sixth:ident: $sixth_kind:ty = $sixth_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
                row.$fourth.register.number(),
                row.$fifth.register.number(),
                row.$sixth.register.number(),
            ])?;
            self.stepped()
        }
    };

    ([row_packed] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let packed = self.packed([
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
            ])?;
            self.write(Opcode::$name, &packed.to_le_bytes())?;
            self.stepped()
        }
    };

    ([row_packed_shift] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $by:ident: $by_kind:ty = $by_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let packed = self.packed_shift(
                [row.$first.register.number(), row.$second.register.number()],
                row.$by,
            )?;
            self.write(Opcode::$name, &packed.to_le_bytes())?;
            self.stepped()
        }
    };

    ([row_register_signed] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt
         $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "How many bytes the immediate takes is the width of the type \
             the signature names it at, so the value's own sign is already \
             in the bytes kept and the bytes past that width carry nothing \
             the narrower spelling loses."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let opcode = Opcode::$name;
            let widened = i64::from(row.$immediate);
            let bytes = widened.to_le_bytes();
            let Some(carried) = bytes.get(..size_of::<$immediate_kind>())
            else {
                bail!(
                    InvalidData,
                    "{opcode:?} spells an immediate wider than the eight \
                     bytes a step carries"
                )
            };
            self.write_runs(
                opcode,
                &[&[row.$first.register.number()], carried],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_register_word] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $value:ident: $value_kind:ty = $value_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[&[row.$first.register.number()], &row.$value.to_le_bytes()],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_register_wide] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $value:ident: $value_kind:ty = $value_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[&[row.$first.register.number()], &row.$value.to_le_bytes()],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_two_registers_byte] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt
         $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
                row.$immediate,
            ])?;
            self.stepped()
        }
    };

    ([row_two_registers_signed] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt
         $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
                row.$immediate.cast_unsigned(),
            ])?;
            self.stepped()
        }
    };

    ([row_two_registers_word] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt
         $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$first.register.number(), row.$second.register.number()],
                    &row.$immediate.to_le_bytes(),
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_three_registers_byte] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt
         $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write(Opcode::$name, &[
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
                row.$immediate,
            ])?;
            self.stepped()
        }
    };

    ([row_three_registers_wide] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt,
         $mask:ident: $mask_kind:ty = $mask_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[
                        row.$first.register.number(),
                        row.$second.register.number(),
                        row.$third.register.number(),
                    ],
                    &row.$mask.to_le_bytes(),
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_frame_saved] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$extent:ident: $extent_kind:ty = $extent_source:tt,
         $preserved:ident: $preserved_kind:ty = $preserved_source:tt
         $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The extent and the bank are two numbers and the wire carries \
             one, and which half is which is `polyasm-format`'s answer \
             rather than this machine's."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let opcode = Opcode::$name;
            let extent = row.$extent;
            let preserved = row.$preserved;
            let Some(word) = carried(FrameSave {
                extent_bytes: extent,
                preserved_mask: preserved,
            }) else {
                bail!(
                    InvalidInput,
                    "{opcode:?} carries an extent of {extent} beside the \
                     bank {preserved:#x}, and its word holds neither"
                )
            };
            self.write(opcode, &word.to_le_bytes())?;
            self.stepped()
        }
    };

    ([row_reservation] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$bytes:ident: $bytes_kind:ty = $bytes_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "A reservation of zero bytes moves the stack by nothing, and \
             whether one is written at all is \
             [`crate::options::PolyasmMachineOptions::elide_empty_reservations`]. \
             The step is counted either way: it is a step the backend \
             directed, and a landing that names it names the counter the \
             next instruction is fetched at."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            if row.$bytes != 0 || !self.options.elide_empty_reservations {
                self.write(Opcode::$name, &row.$bytes.to_le_bytes())?;
            }
            self.stepped()
        }
    };

    ([row_address_offset_load] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$value:ident: $value_kind:ty = $value_source:tt,
         $base:ident: $base_kind:ty = $base_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "A load names the register it defines before the address it \
             reads, which is the one thing that separates this from the \
             store beside it."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$value.register.number()],
                    &[row.$base.register.number()],
                    &row.$displacement.to_le_bytes(),
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_address_offset_store] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$value:ident: $value_kind:ty = $value_source:tt,
         $base:ident: $base_kind:ty = $base_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "A store names the register it reads last, so its value trails \
             the word rather than leading it."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$base.register.number()],
                    &row.$displacement.to_le_bytes(),
                    &[row.$value.register.number()],
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_address_indexed_load] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$value:ident: $value_kind:ty = $value_source:tt,
         $base:ident: $base_kind:ty = $base_source:tt,
         $index:ident: $index_kind:ty = $index_source:tt,
         $scale:ident: $scale_kind:ty = $scale_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The order is the decoder's: three registers, the scale byte, \
             then the signed word."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$value.register.number()],
                    &[row.$base.register.number()],
                    &[row.$index.register.number()],
                    &[row.$scale],
                    &row.$displacement.to_le_bytes(),
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_address_indexed_store] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$value:ident: $value_kind:ty = $value_source:tt,
         $base:ident: $base_kind:ty = $base_source:tt,
         $index:ident: $index_kind:ty = $index_source:tt,
         $scale:ident: $scale_kind:ty = $scale_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The value register trails the address it is written through."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$base.register.number()],
                    &[row.$index.register.number()],
                    &[row.$scale],
                    &row.$displacement.to_le_bytes(),
                    &[row.$value.register.number()],
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_address_guarded_load] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$value:ident: $value_kind:ty = $value_source:tt,
         $memory:ident: $memory_kind:ty = $memory_source:tt,
         $bound:ident: $bound_kind:ty = $bound_source:tt,
         $address:ident: $address_kind:ty = $address_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The value register leads the packed word the three address \
             registers ride inside."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let opcode = Opcode::$name;
            let displacement = row.$displacement;
            let Ok(immediate) = u16::try_from(displacement) else {
                bail!(
                    InvalidInput,
                    "{opcode:?} carries sixteen bits beside its registers \
                     and is given {displacement}"
                )
            };
            let named = GuardedRegisters {
                address: row.$address.register,
                base: row.$memory.register,
                bound: row.$bound.register,
            };
            let Some(word) = named.into_word(immediate) else {
                bail!(
                    InvalidInput,
                    "{opcode:?} names a register the guarded word cannot \
                     hold"
                )
            };
            self.write_runs(
                opcode,
                &[&[row.$value.register.number()], &word.to_le_bytes()],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_address_guarded_store] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$value:ident: $value_kind:ty = $value_source:tt,
         $memory:ident: $memory_kind:ty = $memory_source:tt,
         $bound:ident: $bound_kind:ty = $bound_source:tt,
         $address:ident: $address_kind:ty = $address_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The value register trails the packed word the three address \
             registers ride inside."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let opcode = Opcode::$name;
            let displacement = row.$displacement;
            let Ok(immediate) = u16::try_from(displacement) else {
                bail!(
                    InvalidInput,
                    "{opcode:?} carries sixteen bits beside its registers \
                     and is given {displacement}"
                )
            };
            let named = GuardedRegisters {
                address: row.$address.register,
                base: row.$memory.register,
                bound: row.$bound.register,
            };
            let Some(word) = named.into_word(immediate) else {
                bail!(
                    InvalidInput,
                    "{opcode:?} names a register the guarded word cannot \
                     hold"
                )
            };
            self.write_runs(
                opcode,
                &[&word.to_le_bytes(), &[row.$value.register.number()]],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_atomic_load] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$into:ident: $into_kind:ty = $into_source:tt,
         $base:ident: $base_kind:ty = $base_source:tt,
         $displacement:ident: $displacement_kind:ty
             = $displacement_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "An indivisible load names no source."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$into.register.number(), row.$base.register.number()],
                    &row.$displacement.to_le_bytes(),
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_atomic_store] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$base:ident: $base_kind:ty = $base_source:tt,
         $displacement:ident: $displacement_kind:ty = $displacement_source:tt,
         $operand:ident: $operand_kind:ty = $operand_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "An indivisible store names no destination."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$base.register.number()],
                    &row.$displacement.to_le_bytes(),
                    &[row.$operand.register.number()],
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_atomic_modify] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$into:ident: $into_kind:ty = $into_source:tt,
         $base:ident: $base_kind:ty = $base_source:tt,
         $displacement:ident: $displacement_kind:ty = $displacement_source:tt,
         $operand:ident: $operand_kind:ty = $operand_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "An indivisible read-modify-write names both a destination and \
             a source."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.write_runs(
                Opcode::$name,
                &[
                    &[row.$into.register.number(), row.$base.register.number()],
                    &row.$displacement.to_le_bytes(),
                    &[row.$operand.register.number()],
                ],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([row_target] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$target:ident: $target_kind:ty = $target_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The four distance bytes are left zero and noted, because the \
             step named may not be directed yet; the notes are walked once \
             every landing in the record is known."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let origin = self.pc;
            let at =
                self.write_runs(Opcode::$name, &[], DISPLACEMENT_BYTES)?;
            self.note(Noting {
                at,
                origin,
                step: row.$target,
            })?;
            self.stepped()
        }
    };

    ([row_register_target] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $target:ident: $target_kind:ty = $target_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "One register leads the four distance bytes, which are left \
             zero and noted."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [row.$first.register.number()];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.note(Noting {
                at: at.saturating_add(named.len()),
                origin,
                step: row.$target,
            })?;
            self.stepped()
        }
    };

    ([row_two_registers_target] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $target:ident: $target_kind:ty = $target_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "Two compared registers lead the four distance bytes, which are \
             left zero and noted."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [row.$first.register.number(), row.$second.register.number()];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.note(Noting {
                at: at.saturating_add(named.len()),
                origin,
                step: row.$target,
            })?;
            self.stepped()
        }
    };

    ([row_byte_target] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt,
         $target:ident: $target_kind:ty = $target_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "A register and the one byte it is compared against lead the \
             four distance bytes, which are left zero and noted."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [row.$first.register.number(), row.$immediate];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.note(Noting {
                at: at.saturating_add(named.len()),
                origin,
                step: row.$target,
            })?;
            self.stepped()
        }
    };

    ([row_word_target] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $immediate:ident: $immediate_kind:ty = $immediate_source:tt,
         $target:ident: $target_kind:ty = $target_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "A register and the word it is compared against lead the four \
             distance bytes, which are left zero and noted."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let head = [row.$first.register.number()];
            let compared = row.$immediate.to_le_bytes();
            let named = head.len().saturating_add(compared.len());
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&head, &compared],
                DISPLACEMENT_BYTES,
            )?;
            self.note(Noting {
                at: at.saturating_add(named),
                origin,
                step: row.$target,
            })?;
            self.stepped()
        }
    };

    ([row_called] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$record:ident: $record_kind:ty = $record_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "A record cannot place another record, so the four bytes are \
             left zero and a call is recorded against whoever owes them."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let origin = self.pc;
            let at =
                self.write_runs(Opcode::$name, &[], DISPLACEMENT_BYTES)?;
            self.relocate(Relocating {
                at,
                origin,
                record: row.$record,
            })?;
            self.stepped()
        }
    };

    ([row_called_one] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $record:ident: $record_kind:ty = $record_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "One argument register leads the four bytes a linker owes."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [row.$first.register.number()];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.relocate(Relocating {
                at,
                origin,
                record: row.$record,
            })?;
            self.stepped()
        }
    };

    ([row_called_two] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $record:ident: $record_kind:ty = $record_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "Two argument registers lead the four bytes a linker owes."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [row.$first.register.number(), row.$second.register.number()];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.relocate(Relocating {
                at,
                origin,
                record: row.$record,
            })?;
            self.stepped()
        }
    };

    ([row_called_three] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt,
         $record:ident: $record_kind:ty = $record_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "Three argument registers lead the four bytes a linker owes."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
            ];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.relocate(Relocating {
                at,
                origin,
                record: row.$record,
            })?;
            self.stepped()
        }
    };

    ([row_called_four] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $second:ident: $second_kind:ty = $second_source:tt,
         $third:ident: $third_kind:ty = $third_source:tt,
         $fourth:ident: $fourth_kind:ty = $fourth_source:tt,
         $record:ident: $record_kind:ty = $record_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "Four argument registers lead the four bytes a linker owes."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let named = [
                row.$first.register.number(),
                row.$second.register.number(),
                row.$third.register.number(),
                row.$fourth.register.number(),
            ];
            let origin = self.pc;
            let at = self.write_runs(
                Opcode::$name,
                &[&named],
                DISPLACEMENT_BYTES,
            )?;
            self.relocate(Relocating {
                at,
                origin,
                record: row.$record,
            })?;
            self.stepped()
        }
    };

    ([row_jump_table] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$index:ident: $index_kind:ty = $index_source:tt,
         $arms:ident: $arms_kind:ty = $arms_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The register, the arm count and one distance per arm, each \
             measured from its own four bytes rather than from the \
             instruction, which is where the decoder reads each of them \
             from."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let opcode = Opcode::$name;
            let arms = row.$arms;
            let Some(count) = u32::try_from_usize(arms.len()) else {
                bail!(
                    InvalidInput,
                    "{opcode:?} names more arms than it counts"
                )
            };
            if arms.is_empty() {
                bail!(InvalidInput, "{opcode:?} names no arm at all")
            }
            let counted = count.to_le_bytes();
            let header = size_of::<u8>().saturating_add(counted.len());
            let Some(header_pc) = u32::try_from_usize(header) else {
                bail!(
                    InvalidData,
                    "{opcode:?} spells a header no counter holds"
                )
            };
            let origin = self.pc;
            let at = self.write_runs(
                opcode,
                &[&[row.$index.register.number()], &counted],
                DISPLACEMENT_BYTES.saturating_mul(arms.len()),
            )?;
            let arm_origin = origin
                .saturating_add(u32::from(Self::operand_offset()))
                .saturating_add(header_pc);
            for (index, arm) in arms.iter().enumerate() {
                let Some(step) = arm else {
                    bail!(
                        InvalidData,
                        "{opcode:?} names arm {index} with no landing"
                    )
                };
                let taken = DISPLACEMENT_BYTES.saturating_mul(index);
                let Some(reached) = u32::try_from_usize(taken) else {
                    bail!(
                        InvalidData,
                        "{opcode:?} names more arms than it holds"
                    )
                };
                self.note(Noting {
                    at: at.saturating_add(header).saturating_add(taken),
                    origin: arm_origin.saturating_add(reached),
                    step: *step,
                })?;
            }
            self.stepped()
        }
    };

    ([row_constant] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$first:ident: $first_kind:ty = $first_source:tt,
         $value:ident: $value_kind:ty = $value_source:tt $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`.\n\n",
            "The one place this machine departs from the row it is \
             directed: a value of zero or one has an instruction of its own \
             and a value that fits in fewer bytes has a narrower spelling, \
             and both are the same value written shorter. Which one is \
             written is [`crate::options::PolyasmMachineOptions`]'s answer, \
             so a caller comparing two emissions can turn the choice off \
             and see the spelling it directed.\n\n",
            "It only ever narrows. Widening a directed row would be this \
             machine answering a row with a different row of the same \
             family, which is the one thing the identity case may not do."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let opcode = Opcode::$name;
            let register = row.$first.register.number();
            let widened = i64::from(row.$value);
            if self.options.special_constants {
                if widened == 0 {
                    self.write(Opcode::Xzero, &[register])?;
                    return self.stepped();
                }
                if widened == 1 {
                    self.write(Opcode::Xone, &[register])?;
                    return self.stepped();
                }
            }
            if self.options.narrow_constants {
                if let Ok(narrow) = i8::try_from(widened) {
                    self.write_runs(
                        Opcode::Xconst8,
                        &[&[register], &narrow.to_le_bytes()],
                        NOTHING_RESERVED,
                    )?;
                    return self.stepped();
                }
                if let Ok(narrow) = i16::try_from(widened) {
                    self.write_runs(
                        Opcode::Xconst16,
                        &[&[register], &narrow.to_le_bytes()],
                        NOTHING_RESERVED,
                    )?;
                    return self.stepped();
                }
                if let Ok(narrow) = i32::try_from(widened) {
                    self.write_runs(
                        Opcode::Xconst32,
                        &[&[register], &narrow.to_le_bytes()],
                        NOTHING_RESERVED,
                    )?;
                    return self.stepped();
                }
            }
            let bytes = widened.to_le_bytes();
            let Some(carried) = bytes.get(..size_of::<$value_kind>()) else {
                bail!(
                    InvalidData,
                    "{opcode:?} spells an immediate wider than the eight \
                     bytes a step carries"
                )
            };
            self.write_runs(
                opcode,
                &[&[register], carried],
                NOTHING_RESERVED,
            )?;
            self.stepped()
        }
    };

    ([$writer:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*] []) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            let ::polyasm_format::operands::$name { .. } = row;
            self.$writer(Opcode::$name)
        }
    };

    ([$writer:ident] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),* $(,)?]) => {
        #[doc = concat!(
            "Writes the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        fn ${concat(emit_, $name)}(
            &mut self,
            row: &::polyasm_format::operands::carried::$name<'_>,
        ) -> Result<()> {
            self.$writer(Opcode::$name $(, row.$parameter)*)
        }
    };
}
pub(crate) use spelled;

/// Names the writer that spells every row of the registry.
///
/// One arm per operand schema and no arm that answers for a schema nobody
/// wrote, so a schema joining `polyasm-format` fails to expand here and is
/// named where it is added rather than swallowed by a body that guessed.
macro_rules! emitted {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => [$($banks:tt)*] => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        $($crate::rows::emitted!(
            @row $name $layout $(($named))?
            $([$family $($declared)*])?
        );)+
    };

    (@spell $writer:ident $name:ident $layout:ident $(($named:tt))?
        $([$family:ident $($declared:tt)*])?) => {
        ::polyasm_format::operand_signature! {
            [$crate::rows::spelled] [$writer] []
            $name $layout $(($named))?
            $([$family $($declared)*])?
        }
    };

    (@row $name:ident Site $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_site $name Site);
    };
    (@row $name:ident Record $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_called $name Record);
    };
    (@row $name:ident TwoU16 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_frame_saved $name TwoU16);
    };

    (@row Xconst8 RegisterI8 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_constant Xconst8 RegisterI8);
    };
    (@row Xconst16 RegisterI16 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_constant Xconst16 RegisterI16);
    };
    (@row Xconst32 RegisterI32 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_constant Xconst32 RegisterI32);
    };
    (@row Xconst64 RegisterI64 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_constant Xconst64 RegisterI64);
    };

    (@row $name:ident AtomicLoad $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_atomic_load $name AtomicLoad);
    };
    (@row $name:ident AtomicStore $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_atomic_store $name AtomicStore);
    };
    (@row $name:ident Atomic $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_atomic_modify $name Atomic);
    };

    (@row $name:ident RegisterU32 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_word $name RegisterU32);
    };
    (@row $name:ident AddressGuardedLoad $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_address_guarded_load $name AddressGuardedLoad
        );
    };
    (@row $name:ident AddressGuardedStore $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_address_guarded_store $name AddressGuardedStore
        );
    };
    (@row $name:ident AddressOffsetLoad $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_address_offset_load $name AddressOffsetLoad
        );
    };
    (@row $name:ident AddressOffsetStore $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_address_offset_store $name AddressOffsetStore
        );
    };
    (@row $name:ident AddressIndexedLoad $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_address_indexed_load $name AddressIndexedLoad
        );
    };
    (@row $name:ident AddressIndexedStore $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_address_indexed_store $name AddressIndexedStore
        );
    };

    (@row $name:ident None $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_nothing $name None);
    };
    (@row $name:ident Target $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_target $name Target);
    };
    (@row $name:ident OneRegisterRecord $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_one $name OneRegisterRecord
        );
    };
    (@row $name:ident TwoRegistersRecord $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_two $name TwoRegistersRecord
        );
    };
    (@row $name:ident ThreeRegistersRecord $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_three $name ThreeRegistersRecord
        );
    };
    (@row $name:ident FourRegistersRecord $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_four $name FourRegistersRecord
        );
    };
    (@row $name:ident Register $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register $name Register);
    };
    (@row $name:ident RegisterTarget $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_register_target $name RegisterTarget
        );
    };
    (@row $name:ident RegisterDisplacement $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_register_target $name RegisterDisplacement
        );
    };
    (@row $name:ident TwoRegistersTarget $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_two_registers_target $name TwoRegistersTarget
        );
    };
    (@row $name:ident RegisterImmediate8Target $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_byte_target $name RegisterImmediate8Target
        );
    };
    (@row $name:ident RegisterImmediate32Target $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_word_target $name RegisterImmediate32Target
        );
    };
    (@row $name:ident JumpTable $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_jump_table $name JumpTable);
    };
    (@row $name:ident TwoRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_two_registers $name TwoRegisters);
    };
    (@row $name:ident RegisterI8 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_signed $name RegisterI8);
    };
    (@row $name:ident RegisterI16 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_signed $name RegisterI16);
    };
    (@row $name:ident RegisterI32 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_signed $name RegisterI32);
    };
    (@row $name:ident RegisterI64 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_signed $name RegisterI64);
    };
    (@row $name:ident RegisterF64 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_signed $name RegisterF64);
    };
    (@row $name:ident PackedRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_packed $name PackedRegisters);
    };
    (@row $name:ident PackedU6 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_packed_shift $name PackedU6);
    };
    (@row $name:ident TwoRegistersU8 $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_two_registers_byte $name TwoRegistersU8
        );
    };
    (@row $name:ident TwoRegistersI8 $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_two_registers_signed $name TwoRegistersI8
        );
    };
    (@row $name:ident TwoRegistersU32 $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_two_registers_word $name TwoRegistersU32
        );
    };
    (@row $name:ident ThreeRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_three_registers $name ThreeRegisters
        );
    };
    (@row $name:ident ThreeRegistersU8 $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_three_registers_byte $name ThreeRegistersU8
        );
    };
    (@row $name:ident ThreeRegistersU128 $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_three_registers_wide $name ThreeRegistersU128
        );
    };
    (@row $name:ident FourRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_four_registers $name FourRegisters);
    };
    (@row $name:ident SixRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_six_registers $name SixRegisters);
    };
    (@row $name:ident RegisterU128 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register_wide $name RegisterU128);
    };
    (@row $name:ident U32 $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_reservation $name U32);
    };
    (@row $name:ident Byte $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_ordinal $name Byte);
    };
    (@row $name:ident SyscallId $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_ordinal $name SyscallId);
    };
    (@row $name:ident RegisterIndirect $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_register $name RegisterIndirect);
    };
    (@row $name:ident AccumulateRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_four_registers $name AccumulateRegisters
        );
    };
    (@row $name:ident SelectRegisters $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_four_registers $name SelectRegisters
        );
    };
    (@row $name:ident WideMultiply $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_four_registers $name WideMultiply);
    };
    (@row $name:ident CountedCopy $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_three_registers $name CountedCopy);
    };
    (@row $name:ident CountedFill $($rest:tt)*) => {
        $crate::rows::emitted!(@spell row_three_registers $name CountedFill);
    };
    (@row $name:ident CountedCompare $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_four_registers $name CountedCompare
        );
    };
}
pub(crate) use emitted;

/// Hands the registry to [`emitted`] as this machine's own bodies.
///
/// A callback of its own because [`::polyasm_format::opcode_registry`] names
/// the macro it hands the rows to and hands it nothing else, so the whole of
/// what a caller can say is which callback it names.
macro_rules! emitted_rows {
    ($($rows:tt)*) => { $crate::rows::emitted!($($rows)*); };
}
pub(crate) use emitted_rows;
