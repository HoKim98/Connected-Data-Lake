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
//! frame-save word and the refusal site had just become.
//!
//! What this crate still owns is [`operand`], which is the other half of a
//! source: `polyasm-format` says *which field of the decoded step* an operand
//! was read out of, and this says where that field sits in an [`Issue`]. That
//! is one arm per source and not one per row, so a row joining the registry
//! reaches every reading below without a word written here.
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
/// A walk hands this over instead of a step, because not every directive it
/// issues is a step the guest wrote. A materialised constant, the register
/// forms one folded step widens into and the transfers a jump table becomes
/// are all the walk's own spellings, and each is issued as the row it is with
/// the operands the walk chose. Reading a `Step` directly would leave those
/// with nowhere to say what they carry.
///
/// The fields that can be absent are absent as [`Option`]. A row whose
/// signature names no landing has no ordinal to give, a row that enters no
/// record has no record number, and a row whose signature names no wide
/// constant has no arena slot; a number standing for any of them would be a
/// value the row never carried.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    /// The registry row being directed.
    pub opcode: Opcode,
    /// The registers the row's operand signature names, in schema order.
    ///
    /// A slot the signature leaves unnamed is `None`, and never register zero.
    pub registers: [Option<Register>; SCHEMA_SLOTS],
    /// The signed immediate the row's operand signature names.
    pub immediate: i64,
    /// The unsigned immediate the row's operand signature names.
    pub aux: u32,
    /// The wide constant the row's operand signature names, where it names
    /// one.
    pub wide: Option<u128>,
    /// Where in the body this row is issued.
    ///
    /// The counter the step itself sits at, which is what the `Trap` row
    /// spells its refusal against: a refusal names the place it is written,
    /// and a machine handed nothing would have to refuse at whichever counter
    /// it last heard about.
    pub site: u32,
    /// The directed step this row's transfer lands on, where it has one.
    ///
    /// An ordinal over the directed steps of the record being walked, which is
    /// what a branch and a jump carry and what a label answers with.
    pub target: Option<u32>,
    /// The record this row enters, where it enters one.
    ///
    /// A record number and not a position in this record, which is why it is
    /// a field of its own: nothing converts one into the other, and a walk
    /// that had one place for both would let a call land on a step ordinal
    /// and a branch land on a record.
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
    /// Not an `Option`, unlike the two above, and the difference is which end
    /// resolves the number. A landing and a record are what a *walk* worked
    /// out and it can fail to; this is what a decoder read out of the bytes a
    /// linker wrote, and a walk that has a step has it.
    pub address: u32,
}

/// Answers the directed step one row's transfer lands on.
///
/// A row whose signature names a landing is only ever directed by a walk that
/// resolved one, so an absence here is the walk having issued a transfer it
/// never named a landing for, and that is a refusal rather than a jump to
/// somewhere.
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
/// A slot index beside the row it indexes, and not two parameters: the index
/// is a `usize` and every other number reaching this file is one too.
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
/// A row whose signature names a register in that slot is only ever issued by
/// a walk that resolved one, so an absence here is the walk having spelled a
/// row without the register its schema names — which is a refusal rather than
/// register zero. That substitution is the whole reason the slots are
/// `Option<Register>` and not a `u8` array: an unnamed slot decoded as zero,
/// and zero is `R0`'s own number.
///
/// The file is the **row's** answer and never this reader's. A walk carries
/// its registers as bare slot numbers, because which file a slot indexes is
/// not something a walk chooses; the registry's bank column already said it,
/// and `operand_signature` spells that column into each field's type. So
/// `Which` is inferred from the field being filled and [`File::FILE`] is the
/// one value that type has — a register read into `Fadd32`'s `lhs` can only
/// come back a `Banked<FloatFile>`, and handing it to an integer field is a
/// compile error at the field rather than a bank confusion at run time.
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

/// Answers the wide constant one row carries, or refuses where there is none.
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
/// the row it refused rather than dropping the high bytes without saying so.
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

/// Refuses the landings of a table this walk expands rather than directs.
///
/// A jump table becomes one equality branch per arm and an unconditional
/// transfer to the last, because the last arm is what the format says an index
/// outside the table reaches. So the table row itself is never handed to a
/// machine: what a machine sees is the transfers it became, and an [`Issue`]
/// carries no arms because the walk has no table left to put in one.
///
/// It is a refusal of the *operand* and not an arm of the fan-out, so the
/// table row calls its own method like every other row and the reason it
/// cannot be answered is a value the caller reads.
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
/// where that field sits here — one arm per source, nine of them, and none of
/// them naming a row. A source that can be absent refuses through the caller's
/// own `?`, so which operands are fallible is the source's answer and not a
/// list.
macro_rules! operand {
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
    ($issued:ident [$kind:ty] (wide)) => {
        $crate::rows::wide($issued)?
    };
    ($issued:ident [$kind:ty] (target)) => {
        $crate::rows::target($issued)?
    };
    ($issued:ident [$kind:ty] (address)) => {
        $issued.address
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

/// Answers which parameter of one row, if any, the recorder writes down.
///
/// A recorded directive carries where the row went, and a row goes somewhere
/// when its signature names a landing or a record. Both are read here off the
/// **sources**, so a row that gains a transfer is written down as one without
/// a list of transfer spellings being kept in step by hand.
macro_rules! reaching {
    ($record:ident) => { None };
    ($record:ident $parameter:ident = (target), $($rest:tt)*) => {
        Some($record.$parameter)
    };
    ($record:ident $parameter:ident = (record), $($rest:tt)*) => {
        Some($record.$parameter)
    };
    ($record:ident $parameter:ident = $source:tt, $($rest:tt)*) => {
        $crate::rows::reaching!($record $($rest)*)
    };
}
pub(crate) use reaching;

/// Writes the counter's body for one registry row.
///
/// The row arrives as its own record and the body reads none of it, because
/// what a counter answers is how many directives a walk issues and never what
/// any of them said. The operand names and types are bound and not written,
/// for the reason `polytime-core` states where the method is declared: the
/// record already carries both under those names, and spelling them here would
/// be the parameter list again.
macro_rules! counted_emitter {
    ([] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        #[doc = concat!(
            "Counts the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        #[allow(unused_variables)]
        fn ${concat(emit_, $name)}(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            self.one()
        }
    };
}
pub(crate) use counted_emitter;

/// Writes the recorder's body for one registry row.
///
/// The landing is read off the record under the signature's own name, so the
/// field a row's landing sits in is the signature's answer here exactly as it
/// is at the parameter list this used to be.
macro_rules! recorded_emitter {
    ([] $name:ident [$($banks:tt)*] [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        #[doc = concat!(
            "Writes down the registry row spelled `", stringify!($name), "`."
        )]
        $($attribute)*
        #[allow(unused_variables)]
        fn ${concat(emit_, $name)}(
            &mut self,
            operands: &::polyasm_format::operands::carried::$name<'_>,
        ) -> ::polytime_core::Result<()> {
            self.directed(&$crate::analysis::recording::Reaching {
                opcode: ::polyasm_format::executable::Opcode::$name,
                reached: $crate::rows::reaching!(
                    operands $($parameter = $source,)*
                ),
            })
        }
    };
}
pub(crate) use recorded_emitter;

/// Hands the registry to [`counted_emitter`] as the counter's bodies.
///
/// A callback of its own because [`::polyasm_format::opcode_registry`] names
/// the macro it hands the rows to and hands it nothing else, so which body is
/// written has to be carried by which callback is named.
macro_rules! counted_rows {
    ($($rows:tt)*) => {
        ::polytime_core::emitter_methods!(
            [$crate::rows::counted_emitter] $($rows)*
        );
    };
}
pub(crate) use counted_rows;

/// Hands the registry to [`recorded_emitter`] as the recorder's bodies.
macro_rules! recorded_rows {
    ($($rows:tt)*) => {
        ::polytime_core::emitter_methods!(
            [$crate::rows::recorded_emitter] $($rows)*
        );
    };
}
pub(crate) use recorded_rows;

/// Writes the call one directed row goes through.
///
/// The record is built here from the signature's own names and sources, and
/// handed over whole. It stood as an argument list, which is the shape a
/// machine's method may not take: a row with three registers passed three
/// bytes whose order nothing held, so a walk reading the destination out of
/// the second field and a machine expecting it in the first agreed at every
/// compile. A struct literal names each field, so a field written in the wrong
/// place is a field named twice and a field left out.
///
/// An operand read out of the wrong source is still a type error, at the field
/// rather than at the position.
macro_rules! issued_row {
    ([$machine:ident $issued:ident] $name:ident [$($banks:tt)*]
        [$($attribute:tt)*]
        [$($parameter:ident: $kind:ty = $source:tt),*]) => {
        $machine.${concat(emit_, $name)}(
            &::polyasm_format::operands::carried::$name {
                $($parameter: $crate::rows::operand!($issued [$kind] $source),)*
            }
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
        /// The one place a walk names an instruction. Which method is called
        /// is the row, and the row alone: no tag crosses into a machine, and a
        /// machine that has not answered a row is named by the compiler at the
        /// method rather than by a refusal at run time.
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
