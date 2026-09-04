//! What every row that writes the floating bank leaves *above* its answer.
//!
//! [`::polyasm_format::width::Width::answered`] is a sentence about the whole
//! register file: a row defines every bit of the register it writes, and an
//! answer narrower than the register is filled with zeroes above itself.
//! [`::polyasm_format::width::precision`] says how wide each floating row's
//! answer is, for all fifty-five of them, twenty-seven narrow and twenty-eight
//! whole.
//!
//! `tests/selection.rs` asks that of exactly one floating row, `FSelect32`,
//! because that is the row two machines were caught parting on. Twenty-six
//! other narrow rows were never asked at all, and the format states the rule
//! for every one of them. A judge that asks one row of twenty-seven answers a
//! zero about the one row.
//!
//! So this walks the registry's whole tag space, takes every row
//! [`::polyasm_format::width::precision`] answers for, spells it on both
//! machines through the directive the *schema* names — never the opcode's
//! spelling — runs it, and reads the register written back out. The register
//! written is poisoned in both halves before every run, so a row that filled
//! nothing leaves the poison standing and is not read as a zero somebody
//! meant.
//!
//! # What is asked and what is not
//!
//! The number in the register is not judged here. `tests/conversion.rs` judges
//! what a conversion answers and `tests/selection.rs` what a select answers,
//! each against numbers written out by hand; repeating that for fifty-five
//! rows would be fifty-five more hand-written numbers and none of them is the
//! question this file exists for. What is judged is the half above the answer,
//! which is one sentence for every row at once and needs no per-row number.
//!
//! Two machines are asked. `polytime-machine-host` emits the record, the bytes
//! are mapped executable and entered as an ordinary host call, and the
//! register file is read back. `polytime-backend-interpret` steps the same row
//! out of a real `.poly` image.

mod fixture;

use ::core::{mem::{MaybeUninit, transmute}, num::NonZeroUsize};

use ::polyasm_format::{
    bank::{Bank, banks},
    executable::{Opcode, OperandLayout},
    place::moves,
    width::{Width, precision},
};
use ::polytime_backend_interpret::{
    Environment, InterpretBackend, Reach, Result,
};
use ::polytime_backend_jit::{
    analysis::Bodies,
    rows::{Issue, issue},
};
use ::polytime_core::{
    capability::{Capabilities, Windows},
    environment::Vectors,
    machine::Emitter,
};
use ::polytime_machine_host::{
    NativeMachine,
    consts::UNSEATED_WINDOW,
    encode::Entry,
    file::{Region, register_file_bytes},
    native::{Placed, Pending},
    options::NativeMachineOptions,
    virtual_memory::VirtualMemory,
};
use ::wasm_direct_core::{
    buf::{Buf, BufMut},
    primitive::BigPrimitive,
};

use crate::fixture::{
    Body, Guest, LINEAR_BYTES as LINEAR, MAX_ACCESS_BYTES, STACK_BASE,
    STACK_BYTES,
};

/// The guest register file every run here is handed.
const REGISTERS: usize = ::polyasm_format::executable::REGISTER_SET_WIDTH;

/// The register every row here writes.
const INTO: u8 = 1;

/// The register holding the first operand read.
const FIRST: u8 = 2;

/// The register holding the second.
const SECOND: u8 = 3;

/// The register holding the third.
const THIRD: u8 = 4;

/// How many bytes the mapping the emitted record is entered through covers.
const PAGE: usize = 4096;

/// How many bytes one slot of the register file occupies.
const SLOT_BYTES: usize = 8;

/// What every register holds before a run, so an answer that was never
/// written is not read as a zero somebody meant.
///
/// Both halves are set, so a row that wrote its narrow answer and left the
/// half above alone leaves this file's own bits standing there and is caught,
/// and a row that wrote nothing at all leaves the whole word and is caught by
/// a different line.
const POISON: u64 = 0xdead_beef_dead_beef;

/// The half of a register that sits above a thirty-two-bit answer.
///
/// Written out here and never read from
/// [`::polyasm_format::width::Width::answered`], so a change to the rule parts
/// from this file instead of moving with it.
const ABOVE_A_NARROW_ANSWER: u64 = 0xffff_ffff_0000_0000;

/// The bits of one and a half at single precision.
const SINGLE: u64 = 0x3fc0_0000;

/// The bits of one and a half at double precision.
const DOUBLE: u64 = 0x3ff8_0000_0000_0000;

/// What stands above a single-precision operand in the slot holding it.
///
/// A floating slot is sixty-four bits wide and a single-precision value fills
/// half of it, so whatever whole-width step wrote the slot last is still
/// sitting in the other half. A machine that answers a narrow row by moving
/// the whole slot carries this into the register it writes, which is exactly
/// the fault `FSelect32` was caught at.
const ABOVE_AN_OPERAND: u64 = 0xaaaa_bbbb_0000_0000;

/// What an integer operand holds.
///
/// One rather than a float bit pattern, because an integer slot is read by
/// three unrelated families here — a conversion's source, a bitcast's source
/// and a select's condition — and one is in range for the first, harmless to
/// the second and true to the third.
const INTEGER_OPERAND: u64 = 1;

/// Which lane of a vector a lane row reads.
const LANE: u8 = 0;

/// How many operand slots one issued row carries.
///
/// `polytime_backend_jit::rows::Issue` declares the width of its own register
/// array and exports no name for the number, so this stands beside it and the
/// compiler holds the two equal: the array this sizes is handed straight into
/// that field, and a width that parted from it would not build.
const SLOTS: usize = 6;

/// What stands in a slot the row being issued does not name.
///
/// The registry's fan-out reads exactly the slots one row's operand schema
/// names and never the rest, so nothing here is read. It is named rather than
/// left as a bare zero so that a reader sees a slot the row leaves alone and
/// not a register this fixture chose.
const UNNAMED: u8 = 0;

/// What a row that names no signed immediate carries in the field for one.
const NO_IMMEDIATE: i64 = 0;

/// What a row that names no unsigned immediate carries in the field for one.
const NO_AUXILIARY: u32 = 0;

/// The counter the row being asked about stands at.
///
/// The first of the record, because each record here holds the row and the
/// return that closes it. Only a `Trap` reads its own site back, and neither
/// row here is one, but they are given the places they occupy rather than one
/// number shared between them.
const ASKED_SITE: u32 = 0;

/// The counter the return closing the record stands at.
const RETURN_SITE: u32 = 1;

/// The image address a row that reads none is issued with.
///
/// `Issue::address` is not an `Option`, because it is what a decoder read out
/// of the bytes a linker wrote and a walk holding a step holds it. `Xpcadd`
/// is the row that reads it and no row issued here is one, so nothing below
/// is ever read out of this. It is named rather than left as a bare zero so
/// that a reader sees a field the row does not name.
const UNREAD_ADDRESS: u32 = 0;

/// The state one interpreted run is handed.
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
    floats: [u64; REGISTERS],
    vectors: Vec<u8>,
    width: Option<NonZeroUsize>,
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [POISON; REGISTERS],
            floats: [POISON; REGISTERS],
            vectors: vec![0; vector_bytes().saturating_mul(REGISTERS)],
            width: NonZeroUsize::new(vector_bytes()),
        }
    }
}

impl Lent {
    /// Places one vector register's bytes before a run.
    fn place(&mut self, register: u8, bytes: &[u8]) -> Option<()> {
        let width = self.width.map(NonZeroUsize::get)?;
        let start = usize::from(register).checked_mul(width)?;
        let cells = self.vectors.get_mut(start..start.checked_add(width)?)?;
        for (cell, byte) in cells.iter_mut().zip(bytes) {
            *cell = *byte;
        }
        Some(())
    }
}

impl Environment for Lent {
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            windows: Windows {
                linear_bytes: u64::from_usize(LINEAR),
                stack_base: STACK_BASE,
                stack_bytes: STACK_BYTES,
                read_only_bytes: 0,
                max_access_bytes: MAX_ACCESS_BYTES,
            },
            ..Capabilities::default()
        }
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    fn floats(&mut self) -> Option<&mut [u64]> {
        Some(&mut self.floats)
    }

    fn vectors(&mut self) -> Option<Vectors<'_>> {
        Vectors::new(&mut self.vectors, self.width?)
    }

    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        Ok(0)
    }
}

/// How many bytes one vector register carries, as this host's file lays it
/// out.
///
/// Derived from the two regions rather than written down: the integer region
/// holds one word per register, so dividing it by a word answers how many
/// registers a region carries, and dividing the vector region by that answers
/// how wide one of its registers is. A file that changed either number changes
/// this with it.
fn vector_bytes() -> usize {
    let named = Region::Integer
        .bytes()
        .checked_div(SLOT_BYTES)
        .expect("a file laid out in slots");
    Region::Vector
        .bytes()
        .checked_div(named)
        .expect("a file naming at least one register")
}

/// Which directive one row is spelled through.
///
/// Read off the operand schema and never off the opcode's spelling, which is
/// what `crate::bank` and `crate::width` are beside the registry to stop. A
/// schema this judge has no spelling for answers absent, and the row is
/// counted as refused rather than quietly dropped.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Directive {
    /// A constant of four bytes goes into a register.
    ConstantWord,
    /// A constant of eight bytes goes into a register.
    ConstantLong,
    /// A register's bits go into another unchanged.
    Move,
    /// One operand answers a register.
    Unary,
    /// Two operands answer a register.
    Binary,
    /// One of two operands answers a register, chosen by a third.
    Select,
    /// One lane of a vector answers a register.
    Lane,
}

/// Which directive one row's schema names, absent where this judge spells
/// none.
fn directive(opcode: Opcode) -> Option<Directive> {
    if opcode.access().is_some() {
        return None;
    }
    Some(match opcode.operand_layout() {
        OperandLayout::RegisterU32 => Directive::ConstantWord,
        OperandLayout::RegisterI64 => Directive::ConstantLong,
        OperandLayout::TwoRegisters => {
            if moves(opcode) {
                Directive::Move
            } else {
                Directive::Unary
            }
        }
        OperandLayout::PackedRegisters => Directive::Binary,
        OperandLayout::SelectRegisters => Directive::Select,
        OperandLayout::TwoRegistersU8 => Directive::Lane,
        _ => return None,
    })
}

/// Every row of the registry, by walking its whole tag space.
fn every_opcode() -> impl Iterator<Item = Opcode> {
    (0..=u16::MAX).filter_map(Opcode::from_tag)
}

/// One row this judge asks, and how it is spelled.
struct Asked {
    /// The row.
    opcode: Opcode,
    /// How wide the answer it writes is, as the format states it.
    at: Width,
    /// Which directive carries it.
    directive: Directive,
}

/// Every row that writes the floating bank, whether or not this judge spells
/// it.
fn every_floating_row() -> Vec<(Opcode, Width)> {
    every_opcode()
        .filter_map(|opcode| precision(opcode).map(|at| (opcode, at)))
        .collect()
}

/// Every row this judge both names and spells.
fn asked() -> Vec<Asked> {
    every_floating_row()
        .into_iter()
        .filter_map(|(opcode, at)| {
            directive(opcode).map(|directive| Asked {
                opcode,
                at,
                directive,
            })
        })
        .collect()
}

/// What one operand slot of a row holds, by the bank the registry declares
/// for it.
fn operand(bank: Bank, at: Width) -> u64 {
    match bank {
        Bank::Integer | Bank::Vector => INTEGER_OPERAND,
        Bank::Float => match at {
            Width::Low => ABOVE_AN_OPERAND | SINGLE,
            Width::Whole => DOUBLE,
        },
    }
}

/// The bytes one vector operand register is filled with.
fn vector_operand() -> Vec<u8> {
    let mut bytes = Vec::new();
    while bytes.len() < vector_bytes() {
        bytes.extend_from_slice(&DOUBLE.to_le_bytes());
    }
    bytes.truncate(vector_bytes());
    bytes
}

/// The constant one constant row places, at the precision it answers.
fn placed(at: Width) -> u64 {
    match at {
        Width::Low => SINGLE,
        Width::Whole => DOUBLE,
    }
}

/// Which of the four register names one slot of a row carries.
fn named_slot(index: usize) -> Option<u8> {
    match index {
        0 => Some(INTO),
        1 => Some(FIRST),
        2 => Some(SECOND),
        3 => Some(THIRD),
        _ => None,
    }
}

/// Which file one slot of one row names, as the registry declares it.
fn declared(opcode: Opcode, index: usize) -> Option<Bank> {
    banks(opcode).slots().get(index).copied().flatten()
}

/// Which region of the host's register file one declared bank is laid out in.
fn region_of(bank: Bank) -> Region {
    match bank {
        Bank::Integer => Region::Integer,
        Bank::Float => Region::Floating,
        Bank::Vector => Region::Vector,
    }
}

/// Answers which slot of the host's file one register of one region is.
fn slot(region: Region, register: u8) -> usize {
    let width = match region {
        Region::Vector => vector_bytes(),
        Region::Integer | Region::Floating | Region::IndirectDispatch => {
            SLOT_BYTES
        }
    };
    region
        .offset()
        .checked_add(usize::from(register).saturating_mul(width))
        .and_then(|at| at.checked_div(SLOT_BYTES))
        .expect("a region the file lays out")
}

/// The room one emitted record is written into.
struct Room {
    code: Vec<u8>,
    map: Vec<Entry>,
    placed: Vec<Placed>,
    pending: Vec<Pending>,
    linear: Vec<u8>,
}

impl Room {
    fn new() -> Self {
        Self {
            code: vec![0; 1 << 16],
            map: vec![Entry::EMPTY; 1 << 12],
            placed: vec![Placed::EMPTY; 64],
            pending: vec![Pending::EMPTY; 64],
            linear: Vec::new(),
        }
    }

    fn machine(&mut self) -> NativeMachine<'_, REGISTERS> {
        NativeMachine::new(
            NativeMachineOptions {
                hold_across_branch: true,
                hold_across_landing: false,
                landing_window: UNSEATED_WINDOW,
                counted_extension: false,
                indexed_add: false,
                live_write_back: true,
                preserved_bank: false,
                resident_bank: false,
                promote_frame_cell: false,
                indirect_dispatch_slot: 65,
                status_returned: 0,
                status_trapped: 1,
            },
            Capabilities::default(),
            &mut self.code,
            &mut self.map,
            &mut self.placed,
            &mut self.pending,
            &mut self.linear,
        )
    }
}

/// The row one asked spelling is issued as.
///
/// Which method a row reaches is the registry's answer and no longer this
/// fixture's: `polytime_backend_jit::rows::issue` fans one row out to the
/// method that row itself declares, so no tag crosses into the machine and a
/// host that has not answered a row is named at that row rather than inside a
/// shared call that took the tag as an argument. What is left here is what
/// the row *carries*, read off the same schema [`spell`] reads it off, and
/// the two are held equal by answering the same [`Directive`].
fn issued(asked: &Asked) -> Issue {
    let carried = Issue {
        opcode: asked.opcode,
        registers: [INTO, FIRST, SECOND, THIRD, UNNAMED, UNNAMED],
        immediate: NO_IMMEDIATE,
        aux: NO_AUXILIARY,
        wide: None,
        site: ASKED_SITE,
        target: None,
        record: None,
        address: UNREAD_ADDRESS,
    };
    match asked.directive {
        Directive::ConstantWord => Issue {
            aux: u32::try_from(placed(asked.at)).unwrap_or_default(),
            ..carried
        },
        Directive::ConstantLong => Issue {
            immediate: placed(asked.at).cast_signed(),
            ..carried
        },
        Directive::Lane => Issue {
            immediate: i64::from(LANE),
            ..carried
        },
        Directive::Move
        | Directive::Unary
        | Directive::Binary
        | Directive::Select => carried,
    }
}

/// The return every record here is closed with.
fn returned() -> Issue {
    Issue {
        opcode: Opcode::Ret,
        registers: [UNNAMED; SLOTS],
        immediate: NO_IMMEDIATE,
        aux: NO_AUXILIARY,
        wide: None,
        site: RETURN_SITE,
        target: None,
        record: None,
        address: UNREAD_ADDRESS,
    }
}

/// Answers the bytes this host emits for one row alone in a record, and
/// nothing where it refuses to spell it.
fn body(asked: &Asked) -> Option<Vec<u8>> {
    let mut room = Room::new();
    let mut machine = room.machine();
    machine.open(0).expect("a record that will not open");
    issue(&mut machine, &issued(asked)).ok()?;
    issue(&mut machine, &returned()).expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).map(<[u8]>::to_vec)
}

/// Runs one emitted record against a register file and answers the status it
/// left.
fn ran_native(bytes: &[u8], file: &mut [u64], linear: &mut [u8]) -> u32 {
    let mut memory =
        VirtualMemory::anonymous(PAGE).expect("a page that will not map");
    let room = memory.as_mut_slice();
    for (cell, byte) in room.iter_mut().zip(bytes.iter().copied()) {
        *cell = MaybeUninit::new(byte);
    }
    let executable = memory
        .into_executable()
        .expect("a page that will not turn executable");
    let entered: extern "C" fn(*mut u64, *mut u8) -> u32 =
        // SAFETY: the mapping holds one whole record this machine emitted,
        // which begins at its first byte, takes the register file in the
        // first argument register and linear memory in the second, saves and
        // restores every register the host convention asks it to, and ends
        // in a return. Both pointers outlive the call.
        unsafe { transmute(executable.as_ptr()) };
    entered(file.as_mut_ptr(), linear.as_mut_ptr())
}

/// Answers what this host's emitted record leaves in the register one row
/// writes, and nothing where the host refuses the row.
fn native(asked: &Asked) -> Option<u64> {
    let bytes = body(asked)?;
    let slots = register_file_bytes()
        .checked_div(SLOT_BYTES)
        .expect("a file laid out in slots");
    let mut file = vec![POISON; slots];
    let mut linear = vec![0_u8; LINEAR];
    for index in 1..banks(asked.opcode).slots().len() {
        let (Some(register), Some(bank)) =
            (named_slot(index), declared(asked.opcode, index))
        else {
            continue;
        };
        let at = slot(region_of(bank), register);
        match bank {
            Bank::Vector => {
                for (step, word) in
                    vector_operand().chunks(SLOT_BYTES).enumerate()
                {
                    let mut bytes = [0_u8; SLOT_BYTES];
                    for (cell, byte) in bytes.iter_mut().zip(word) {
                        *cell = *byte;
                    }
                    let Some(cell) = at.checked_add(step) else {
                        continue;
                    };
                    file[cell] = u64::from_le_bytes(bytes);
                }
            }
            Bank::Integer | Bank::Float => {
                file[at] = operand(bank, asked.at);
            }
        }
    }
    let answered = declared(asked.opcode, 0)?;
    let status = ran_native(&bytes, &mut file, &mut linear);
    assert_eq!(status, 0, "{:?} left the record refusing", asked.opcode);
    Some(file[slot(region_of(answered), INTO)])
}

/// Names one row in a body the way its schema spells it.
fn spell(body: &mut Body, asked: &Asked) {
    match asked.directive {
        Directive::ConstantWord => body.register_word(
            asked.opcode,
            INTO,
            u32::try_from(placed(asked.at)).unwrap_or_default(),
        ),
        Directive::ConstantLong => {
            body.register_long(asked.opcode, INTO, placed(asked.at).cast_signed())
        }
        Directive::Move | Directive::Unary => {
            body.two_registers(asked.opcode, INTO, FIRST)
        }
        Directive::Binary => {
            body.packed_registers(asked.opcode, INTO, FIRST, SECOND)
        }
        Directive::Select => {
            body.four_registers(asked.opcode, INTO, FIRST, SECOND, THIRD)
        }
        Directive::Lane => {
            body.two_registers_lane(asked.opcode, INTO, FIRST, LANE)
        }
    }
}

/// Answers what the interpreter leaves in the register one row writes, and
/// nothing where it refuses the row.
fn interpreted(asked: &Asked) -> Option<u64> {
    let mut body = Body::default();
    spell(&mut body, asked);
    body.ret();
    let mut guest = Guest::default();
    let record = guest.record("precision/one", body);
    guest.enter(record);
    let program = guest.build().expect("a guest that will not be written");
    let opened = Bodies::open(&program).expect("a program opened");
    let entry = opened.entry().expect("a program with an entry record");
    let mut lent = Lent::default();
    for index in 1..banks(asked.opcode).slots().len() {
        let (Some(register), Some(bank)) =
            (named_slot(index), declared(asked.opcode, index))
        else {
            continue;
        };
        match bank {
            Bank::Integer => {
                lent.registers[usize::from(register)] =
                    operand(bank, asked.at);
            }
            Bank::Float => {
                lent.floats[usize::from(register)] = operand(bank, asked.at);
            }
            Bank::Vector => {
                lent.place(register, &vector_operand())?;
            }
        }
    }
    let answered = declared(asked.opcode, 0)?;
    InterpretBackend::default()
        .perform::<Lent>(&opened, Reach::Entered(entry), &mut lent)
        .ok()?;
    match answered {
        Bank::Integer => Some(lent.registers[usize::from(INTO)]),
        Bank::Float => Some(lent.floats[usize::from(INTO)]),
        Bank::Vector => None,
    }
}

/// Every row of the floating bank is either spelled by this judge or named as
/// one it does not spell.
///
/// The census this judge's own zero rests on. Fifty-five rows write the
/// floating bank; the eight that read linear memory carry an address family
/// this file has no spelling for and are named, and the rest are asked. A
/// count that fell would mean a row stopped reaching the run below rather
/// than that the machines agreed.
#[test]
fn every_floating_row_is_either_spelled_or_named() {
    let mut unspelled = Vec::new();
    let mut narrow = 0_usize;
    let mut whole = 0_usize;
    for (opcode, at) in every_floating_row() {
        match at {
            Width::Low => narrow = narrow.saturating_add(1),
            Width::Whole => whole = whole.saturating_add(1),
        }
        if directive(opcode).is_none() {
            unspelled.push(format!("{opcode:?}"));
        }
    }
    println!("census\tfloating_rows\t{}", narrow.saturating_add(whole));
    println!("census\tfloating_narrow\t{narrow}");
    println!("census\tfloating_whole\t{whole}");
    println!("census\tfloating_spelled\t{}", asked().len());
    for line in &unspelled {
        println!("census\tfloating_unspelled\t{line}");
    }
    assert_eq!(narrow, 27, "the single-precision half holds twenty-seven");
    assert_eq!(whole, 28, "the double-precision half holds twenty-eight");
    assert_eq!(
        unspelled.len(),
        8,
        "the rows this judge does not spell are the eight floating loads, and \
         a different number means a row was dropped rather than named: \
         {unspelled:?}"
    );
}

/// Every row this judge spells leaves zeroes above its answer, on both
/// machines.
///
/// This is the sentence [`::polyasm_format::width::Width::answered`] states,
/// put to every row of the floating bank rather than to the one row two
/// machines were caught parting on. A whole row settles the register and has
/// no half above its answer to leave anything in, so the mask it is held
/// against is empty and it passes by the same line that judges a narrow one.
///
/// The count is the band: a judge that answered zero because it asked nothing
/// answered a zero that is not true.
#[test]
fn every_floating_row_leaves_zeroes_above_its_answer() {
    let mut asked_rows = 0_usize;
    let mut refused = Vec::new();
    let mut unwritten = Vec::new();
    let mut wrong = Vec::new();
    for one in &asked() {
        let answers = (native(one), interpreted(one));
        let (Some(here), Some(there)) = answers else {
            refused.push(format!(
                "{:?}: this host {}, the interpreter {}",
                one.opcode,
                if answers.0.is_some() { "spells" } else { "refuses" },
                if answers.1.is_some() { "spells" } else { "refuses" },
            ));
            continue;
        };
        asked_rows = asked_rows.saturating_add(1);
        let above = match one.at {
            Width::Low => ABOVE_A_NARROW_ANSWER,
            Width::Whole => 0,
        };
        for (machine, held) in [("this host", here), ("interpreter", there)] {
            if held == POISON {
                unwritten.push(format!(
                    "{:?}: {machine} left the register it writes untouched",
                    one.opcode
                ));
            }
            if held & above != 0 {
                wrong.push(format!(
                    "{:?} at {:?}: {machine} left {:#018x} above its answer",
                    one.opcode,
                    one.at,
                    held & above,
                ));
            }
        }
    }
    println!("census\tprecision_rows_asked\t{asked_rows}");
    for line in &refused {
        println!("census\tprecision_refused\t{line}");
    }
    for line in &unwritten {
        println!("census\tprecision_unwritten\t{line}");
    }
    for line in &wrong {
        println!("census\tprecision_above_wrong\t{line}");
    }
    assert_eq!(
        asked().len(),
        47,
        "the set of floating rows this judge spells is not the size it was \
         written at"
    );
    assert_eq!(
        asked_rows, 31,
        "the floating rows *both* machines spell reach a number this judge \
         does not expect, so a zero it answered would be a zero about \
         nothing. This counted `asked_rows + refused.len()` against \
         forty-seven, and every row of the walk increments exactly one of the \
         two: the sum was `asked().len()` written a longer way, so it held \
         whatever the two machines did and measured the length of a literal \
         list instead"
    );
    assert_eq!(
        refused.len(),
        16,
        "a number of floating rows one of the two machines refuses that this \
         judge does not expect: sixteen of the forty-seven stand refused, \
         twelve because the interpreter performs no such step and four \
         because neither machine does, and a row that stopped being refused \
         has to be judged rather than counted: {refused:?}"
    );
    assert!(unwritten.is_empty(), "{unwritten:?}");
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The two machines leave the same thing above every floating answer.
///
/// Apart from the test above, which holds each machine to the format. This
/// one holds them to each other, so a rule both of them broke the same way
/// still parts from the first and a rule only one of them broke parts from
/// both.
#[test]
fn the_two_machines_leave_the_same_thing_above_a_floating_answer() {
    let mut agreed = 0_usize;
    let mut refused = 0_usize;
    let mut apart = Vec::new();
    for one in &asked() {
        let (Some(here), Some(there)) = (native(one), interpreted(one)) else {
            refused = refused.saturating_add(1);
            continue;
        };
        if here & ABOVE_A_NARROW_ANSWER == there & ABOVE_A_NARROW_ANSWER {
            agreed = agreed.saturating_add(1);
        } else {
            apart.push(format!(
                "{:?}: this host {:#018x}, the interpreter {:#018x}",
                one.opcode,
                here & ABOVE_A_NARROW_ANSWER,
                there & ABOVE_A_NARROW_ANSWER,
            ));
        }
    }
    println!("census\tprecision_agreed\t{agreed}");
    for line in &apart {
        println!("census\tprecision_apart\t{line}");
    }
    println!("census\tprecision_agreed_refused\t{refused}");
    assert_eq!(
        agreed, 31,
        "the floating rows the two machines are actually compared at reach a \
         number this judge does not expect. This counted \
         `agreed + apart.len() + refused` against forty-seven, and the walk \
         increments exactly one of the three per row, so the sum was \
         `asked().len()` spelled as arithmetic: it could not have caught the \
         row it said it was watching for, because no row of the walk can miss \
         all three"
    );
    assert!(apart.is_empty(), "{apart:?}");
}
