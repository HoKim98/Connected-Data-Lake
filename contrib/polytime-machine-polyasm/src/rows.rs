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
        $selected.registers[$slot] = Some($value);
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
            => $banks:expr => $immediate:expr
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
            => $banks:expr => $immediate:expr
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
    (@row $name:ident RegistersTarget(1) $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_one $name RegistersTarget(1)
        );
    };
    (@row $name:ident RegistersTarget(2) $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_two $name RegistersTarget(2)
        );
    };
    (@row $name:ident RegistersTarget(3) $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_three $name RegistersTarget(3)
        );
    };
    (@row $name:ident RegistersTarget(4) $($rest:tt)*) => {
        $crate::rows::emitted!(
            @spell row_called_four $name RegistersTarget(4)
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
