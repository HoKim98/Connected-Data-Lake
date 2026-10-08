//! One call and one body per registry row, written out of the registry.
//!
//! `polytime_core::machine::Emitter` carries one method per row of the PolyASM
//! opcode registry, so every site here that names an instruction names it by
//! calling that row's own method. Nothing below carries an opcode tag as an
//! argument: the row *is* the call, and a machine that spells three of a
//! family and declines the fourth says exactly that.
//!
//! Three readings of one registry stand here, and all three are expanded from
//! [`::polyasm_format::opcode_registry`] rather than written out by hand:
//!
//! * [`issue`], the fan-out a walk directs through. One arm per row, each
//!   calling that row's method with the operands the row's own signature names.
//! * [`counted_rows`], the bodies [`crate::walk::Counting`] answers with.
//! * [`recorded_rows`], the bodies
//!   [`crate::analysis::recording::RecordingMachine`] answers with.
//!
//! **No operand table stands here.** It stands once, in
//! [`::polyasm_format::operand_signature`], beside the registry it reads, and
//! each of the three readings above is that one statement read a different way
//! round: a declaration is written from the names and the types, and a call is
//! written from the names and the **sources**. A table copied into this crate
//! was a second statement of the first, and a second statement is short by
//! exactly the row somebody added since it was copied — which is what the
//! frame-save word and the stop site had just become.
//!
//! What this crate still owns is [`operand`], which is the other half of a
//! source: `polyasm-format` says *which field of the decoded step* an operand
//! was read out of, and this says where that field sits in an [`Issue`]. That
//! is one arm per source, so a row joining the registry reaches every reading
//! below with this file unchanged.
//!
//! A hand-written `match` over opcodes would be a place where a row added to
//! the registry is answered by a spelling nobody wrote. There is none here.

use ::polyasm_format::executable::Opcode;
use ::polytime_core::{Result, machine::Emitter};
use ::wasm_direct_core::error::bail;

use ::polyasm_format::bank::{File, SCHEMA_SLOTS};
use ::polyasm_format::register::{Banked, Register};

/// Everything one directed row reads its operands out of.
///
/// A walk hands this over in place of a step, because some directives it issues
/// are the walk's own spellings. A materialised constant, the register forms
/// one folded step widens into and the transfers a jump table becomes are all
/// the walk's own spellings, and each is issued as the row it is with the
/// operands the walk chose. This record is where those say what they carry.
///
/// The fields that are absent for some rows are [`Option`]s. A row whose
/// signature names zero landings carries `None` for the ordinal, a row that
/// enters zero records carries `None` for the record number, and a row whose
/// signature names zero wide constants carries `None` for the arena slot;
/// `None` keeps each absent value apart from every number a row carries.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    /// The registry row being directed.
    pub opcode: Opcode,
    /// The registers the row's operand signature names, in schema order.
    ///
    /// A slot the signature leaves unnamed is `None`, apart from register
    /// zero.
    pub registers: [Option<Register>; SCHEMA_SLOTS],
    /// The signed immediate the row's operand signature names.
    pub immediate: i64,
    /// The unsigned immediate the row's operand signature names.
    pub aux: u32,
    /// The record a relocation names, where the row's signature names one.
    ///
    /// A relocation is spelled as a record and a distance into it, because the
    /// address is known once the records are laid down. A row whose signature
    /// names a relocation is the one that reads this.
    pub target_index: u32,
    /// The distance into that record the relocation names.
    ///
    /// Bytes from the record's own start, so a machine that lays the records
    /// down adds this to where it put the one [`Issue::target_index`] names.
    pub target_offset: u32,
    /// The amount a stepped branch adds to its register before it compares it.
    ///
    /// Its own field, apart from [`Issue::immediate`] and [`Issue::aux`].
    /// `XaddBrIfXneq32I32` carries three constants (the step, the value the
    /// sum is compared against and the landing), and those two fields hold
    /// two of them, so this third field keeps the step from reaching a
    /// machine as the comparand or as the landing.
    pub step: i32,
    /// The wide constant the row's operand signature names, where it names
    /// one.
    pub wide: Option<u128>,
    /// Where in the body this row is issued.
    ///
    /// The counter the step itself sits at, which is what the `Trap` row
    /// spells its stop against: a stop names the place it is written,
    /// and a machine handed nothing would have to stop at whichever counter
    /// it last heard about.
    pub site: u32,
    /// The directed step this row's transfer lands on, where it has one.
    ///
    /// An ordinal over the directed steps of the record being walked, which is
    /// what a branch and a jump carry and what a label answers with.
    pub target: Option<u32>,
    /// The record this row enters, where it enters one.
    ///
    /// A record number, which is why it is a field of its own: a record number
    /// and a position in this record are two kinds of number, and a walk keeps
    /// each in its own place so a call lands on a record and a branch lands on
    /// a step.
    pub record: Option<u32>,
    /// The image address a relocation resolved for this row.
    ///
    /// A third field beside the two above and for the same reason: it is the
    /// number a linker wrote and neither a step of this record nor a record of
    /// this image, so nothing converts it into either. `Xpcadd` is the row
    /// that reads it, and while the format spelled it `(target)` a walk that
    /// held one place for both handed that row a directed step ordinal — the
    /// address of a record arriving as a jump into the body making the
    /// reference.
    ///
    /// An `Option`-free field, unlike the two above, and the difference is
    /// which end resolves the number. A landing and a record are what a *walk*
    /// works out, and a walk at times comes up empty; this is what a decoder
    /// read out of the bytes a linker wrote, and a walk that holds a step
    /// holds it.
    pub address: u32,
}

/// Answers the directed step one row's transfer lands on.
///
/// A row whose signature names a landing is directed by a walk that resolved
/// one, so an absence here is the walk having issued a transfer with an unnamed
/// landing, and that is a stop.
pub fn target(issue: &Issue) -> Result<u32> {
    let Some(target) = issue.target else {
        bail!(
            InvalidData,
            "{:?} lands on a directed step and the walk resolved none",
            issue.opcode
        )
    };
    Ok(target)
}

/// Answers the record one direct call enters.
pub fn record(issue: &Issue) -> Result<u32> {
    let Some(record) = issue.record else {
        bail!(
            InvalidData,
            "{:?} enters a record and the walk named none",
            issue.opcode
        )
    };
    Ok(record)
}

/// One row being directed, and the machine it is directed into.
///
/// The pair [`issue`] took side by side. Both are references, so the compiler
/// tells them apart, but the walk calls this ten times with a struct literal
/// beside a machine and a call that reached for a *different* walk's issue
/// would still type-check; the fields name which is which.
pub struct Directing<'a, M>
where
    M: Emitter + ?Sized,
{
    /// The machine the row is directed into.
    pub machine: &'a mut M,
    /// The row, and everything its operands are read out of.
    pub issued: &'a Issue,
}

/// One slot of one issued row.
///
/// A slot index beside the row it indexes, as one record: the index is a
/// `usize` and every other number reaching this file is one too, so each
/// carries its name.
#[derive(Copy, Clone, Debug)]
pub struct Slotted<'a> {
    /// The row whose operands are being read.
    pub issue: &'a Issue,
    /// Which slot of its schema is being read.
    pub slot: usize,
}

/// Answers the register one slot of one row names, in the file that row
/// declares for the slot.
///
/// A row whose signature names a register in that slot is issued by a walk that
/// resolved one, so an absence here is the walk having spelled a row without
/// the register its schema names, and that is a stop, apart from register zero.
/// That is the whole reason the slots are `Option<Register>`: an unnamed slot
/// decoded as a bare byte would read as zero, and zero is `R0`'s own number.
///
/// The file is the **row's** answer. A walk carries its registers as bare slot
/// numbers, because the registry's bank column says which file a slot indexes,
/// and `operand_signature` spells that column into each field's type. So
/// `Which` is inferred from the field being filled and [`File::FILE`] is the
/// one value that type has: a register read into `Fadd32`'s `lhs` comes back a
/// `Banked<FloatFile>`, and handing it to an integer field is a compile error
/// at the field, well before any bank confusion at run time.
pub fn register<Which>(named: &Slotted<'_>) -> Result<Banked<Which>>
where
    Which: File,
{
    let &Slotted { issue, slot } = named;
    let Some(Some(register)) = issue.registers.get(slot).copied() else {
        bail!(
            InvalidData,
            "{:?} names a register in slot {} and the walk spelled none",
            issue.opcode,
            slot
        )
    };
    Ok(Banked {
        register,
        file: Which::FILE,
    })
}

/// Answers the wide constant one row carries, or stops where there is none.
pub fn wide(issue: &Issue) -> Result<u128> {
    let Some(wide) = issue.wide else {
        bail!(
            InvalidData,
            "{:?} carries a wide constant and the walk read none",
            issue.opcode
        )
    };
    Ok(wide)
}

/// Narrows one row's signed immediate to the width its signature names.
///
/// The decoder reads every signed field into one word, so a row naming a byte
/// or a half word is narrowed here, where the narrowing is visible and names
/// the row it stopped rather than dropping the high bytes without saying so.
/// Which width to narrow to is the signature's own answer and arrives as the
/// parameter's type, so no list of widths stands here.
pub fn signed<T>(issue: &Issue) -> Result<T>
where
    T: TryFrom<i64>,
{
    let Ok(narrowed) = T::try_from(issue.immediate) else {
        bail!(
            InvalidData,
            "{:?} carries a signed {}, and {} is no such number",
            issue.opcode,
            ::core::any::type_name::<T>(),
            issue.immediate
        )
    };
    Ok(narrowed)
}

/// Narrows one row's unsigned immediate to the width its signature names.
pub fn unsigned<T>(issue: &Issue) -> Result<T>
where
    T: TryFrom<u32>,
{
    let Ok(narrowed) = T::try_from(issue.aux) else {
        bail!(
            InvalidData,
            "{:?} carries an unsigned {}, and {:#x} is no such number",
            issue.opcode,
            ::core::any::type_name::<T>(),
            issue.aux
        )
    };
    Ok(narrowed)
}

/// Answers the frame extent one row reserves, where it reserves any.
///
/// The extent travels in the signed immediate, which is where
/// [`::polytime_core::portable::decode`] puts it and so where a step read
/// through either door carries it. What comes back is an
/// [`::core::num::NonZeroU32`] behind an [`Option`]: a frame that reserves zero
/// bytes is an absent frame, and the registry says so in the type, so every
/// reader reads `None` for "no frame". A width wider than an unsigned word is a
/// stop, because a negative reservation is a frame growing the wrong way and
/// every narrowing of it would be a lie.
pub fn extent(issue: &Issue) -> Result<Option<::core::num::NonZeroU32>> {
    let Ok(width) = u32::try_from(issue.immediate) else {
        bail!(
            InvalidData,
            "{:?} reserves {} bytes of frame, which is no width",
            issue.opcode,
            issue.immediate
        )
    };
    Ok(::core::num::NonZeroU32::new(width))
}

/// Stops the landings of a table this walk expands rather than directs.
///
/// A jump table becomes one equality branch per arm and an unconditional
/// transfer to the last, because the last arm is what the format says an index
/// outside the table reaches. So a machine receives the transfers the table row
/// became, and an [`Issue`] carries zero arms because the walk has spelled the
/// table out as branches.
///
/// It is a stop of the *operand*, apart from the arms of the fan-out, so the
/// table row calls its own method like every other row and the reason it stops
/// is a value the caller reads.
pub fn arms(issue: &Issue) -> Result<&'static [Option<u32>]> {
    bail!(
        Unsupported,
        "{:?} is expanded into transfers by the walk and is never directed as \
         itself",
        issue.opcode
    )
}

/// Reads one operand out of an [`Issue`], as its source names it.
///
/// The whole of what this crate says about operands. `polyasm-format` states
/// which field of the decoded step each operand was read into, and this says
/// where that field sits here: one arm per source, eleven of them, each one
/// free of any row name. A source that is absent for some rows stops through
/// the caller's own `?`, so which operands are fallible is the source's answer.
macro_rules! operand {
    ($issued:ident [$kind:ty] (spill_slot)) => {
        ::polyasm_format::spill::Slot {
            index: u16::try_from($issued.aux).map_err(|_| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?,
        }
    };
    ($issued:ident [$kind:ty] (register $slot:literal)) => {
        $crate::rows::register(&Slotted {
            issue: $issued,
            slot: $slot,
        })?
    };
    ($issued:ident [$kind:ty] (signed)) => {
        $crate::rows::signed::<$kind>($issued)?
    };
    ($issued:ident [$kind:ty] (unsigned)) => {
        $crate::rows::unsigned::<$kind>($issued)?
    };
    ($issued:ident [$kind:ty] (extent)) => {
        $crate::rows::extent($issued)?
    };
    ($issued:ident [$kind:ty] (step)) => {
        $issued.step
    };
    ($issued:ident [$kind:ty] (wide)) => {
        $crate::rows::wide($issued)?
    };
    ($issued:ident [$kind:ty] (target)) => {
        $crate::rows::target($issued)?
    };
    ($issued:ident [$kind:ty] (address)) => {
        $issued.address
    };
    ($issued:ident [$kind:ty] (target_index)) => {
        $issued.target_index
    };
    ($issued:ident [$kind:ty] (target_offset)) => {
        $issued.target_offset
    };
    ($issued:ident [$kind:ty] (record)) => {
        $crate::rows::record($issued)?
    };
    ($issued:ident [$kind:ty] (arms)) => {
        $crate::rows::arms($issued)?
    };
    ($issued:ident [$kind:ty] (pc)) => {
        $issued.site
    };
}
pub(crate) use operand;

/// Writes the call one directed row goes through.
///
/// The record is built here from the signature's own names and sources, and
/// handed over whole. A struct literal names each field, so a row with three
/// registers hands each one to the field named for it, and a field written in
/// the wrong place is a field named twice and a field left out, both compile
/// errors.
///
/// An operand read out of the wrong source is still a type error, at the field
/// rather than at the position.
macro_rules! issued_row {
    ([$machine:ident $issued:ident] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        ::polytime_core::machine::Emitter::emit(
            $machine,
            &::polyasm_format::operands::OpCode::$name(
                ::polyasm_format::operands::carried::$name {
                $($parameter: $crate::rows::operand!($issued [$kind] $source),)*
                },
            ),
        )
    };
}
pub(crate) use issued_row;

/// Writes the fan-out one directed row goes through.
///
/// One arm per registry row, and each arm calls that row's own emission
/// method. There is no arm that answers for a row nobody wrote and none that
/// answers for a row twice, so a row joining the registry joins this by
/// expansion: the count of arms is the count of rows, and nothing here
/// subtracts.
macro_rules! directed {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        /// Directs one row into `machine`.
        ///
        /// The one place a walk names an instruction. Which method is called is
        /// the row, and the row alone: the call itself is the tag a machine
        /// receives, and a machine that leaves a row unanswered is named by the
        /// compiler at the method, well before run time.
        pub fn issue<M>(directed: Directing<'_, M>) -> Result<()>
        where
            M: Emitter + ?Sized,
        {
            let Directing { machine, issued } = directed;
            match issued.opcode {
                $(::polyasm_format::executable::Opcode::$name =>
                    ::polyasm_format::operand_signature! {
                        [$crate::rows::issued_row] [machine issued] [$banks]
                        $name $layout $(($named))?
                        $([$family $($declared)*])?
                    },)+
            }
        }
    };
}

::polyasm_format::opcode_registry!(directed);

/// Writes the body [`crate::walk::Counting`] answers every registry row with.
///
/// One directive per row, which is the whole of what a counter says about a
/// row. An operator row keeps the `Emitter` default, which enters the row's
/// portable body through `Call1` and is counted there, so the count of an
/// operator row is the count of the call it becomes.
macro_rules! counted_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        $($crate::rows::counted_row! { $name $($family)? })+
    };
}
pub(crate) use counted_rows;

/// Writes one row of [`counted_rows`].
macro_rules! counted_row {
    ($name:ident described) => {};
    ($name:ident $($family:ident)?) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            _operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            self.directives = self.directives.saturating_add(1);
            self.opened = self.opened.saturating_add(1);
            Ok(())
        }
    };
}
pub(crate) use counted_row;

/// Writes the body [`crate::analysis::recording::RecordingMachine`] answers
/// every registry row with.
///
/// What a row is written down as is read off the registry's own columns: a
/// row whose layout names a landing records the landing, a row whose layout
/// enters a record records the record, a row whose layout carries symbolic or
/// packet operands records them whole, and a row naming a vector register is
/// recorded only by a machine that holds a vector file. An operator row keeps
/// the `Emitter` default, which is recorded as the `Call1` it becomes.
macro_rules! recorded_rows {
    (
        $($name:ident = $tag:literal => $layout:ident $(($named:tt))?
            => $banks:tt => $immediate:expr
            $(, $packed:expr)? $(=> $family:ident ($($declared:tt)*))?;)+
    ) => {
        $($crate::rows::recorded_row! { $name $layout $banks $($family)? })+
    };
}
pub(crate) use recorded_rows;

/// Writes one row of [`recorded_rows`].
macro_rules! recorded_row {
    (@banks $name:ident [Vector $($rest:tt)*]) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            _operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            self.capabilities.vector_bytes().ok_or_else(|| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::Unsupported,
                )
            })?;
            $crate::rows::recorded_row!(@directed self $name None)
        }
    };
    (@banks $name:ident [$first:tt $($rest:tt)*]) => {
        $crate::rows::recorded_row! { @banks $name [$($rest)*] }
    };
    (@banks $name:ident []) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            _operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            $crate::rows::recorded_row!(@directed self $name None)
        }
    };
    (@reached $name:ident $field:ident) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            $crate::rows::recorded_row!(@directed self $name Some(operands.$field))
        }
    };
    (@whole $name:ident) => {
        #[inline]
        fn ${concat(emit_, $name)}(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            $crate::rows::recorded_row!(@opened self);
            self.steps += 1;
            self.directives.push(
                $crate::analysis::recording::Directive::$name(*operands),
            );
            Ok(())
        }
    };
    (@directed $machine:ident $name:ident $reached:expr) => {{
        $crate::rows::recorded_row!(@opened $machine);
        $machine.steps += 1;
        $machine.directives.push(
            $crate::analysis::recording::Directive::Directed {
                opcode: ::polyasm_format::executable::Opcode::$name,
                reached: $reached,
            },
        );
        Ok(())
    }};
    (@opened $machine:ident) => {
        $machine.open.as_ref().ok_or_else(|| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidInput,
            )
        })?;
    };
    ($name:ident $layout:ident $banks:tt described) => {};
    ($name:ident FourRegistersRecord $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name record }
    };
    ($name:ident IntegerRestore $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident IntegerSpill $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident OneRegisterRecord $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name record }
    };
    ($name:ident PacketAbsolute $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident PacketBoundary $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident PacketIndirect $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident PacketRange $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident Record $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name record }
    };
    ($name:ident RegisterImmediate32Target $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name target }
    };
    ($name:ident RegisterImmediate8Target $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name target }
    };
    ($name:ident RegisterRelocation $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @whole $name }
    };
    ($name:ident RegisterTarget $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name target }
    };
    ($name:ident Target $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name target }
    };
    ($name:ident ThreeRegistersRecord $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name record }
    };
    ($name:ident TwoRegistersRecord $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name record }
    };
    ($name:ident TwoRegistersTarget $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @reached $name target }
    };
    ($name:ident $layout:ident $banks:tt $($family:ident)?) => {
        $crate::rows::recorded_row! { @banks $name $banks }
    };
}
pub(crate) use recorded_row;
