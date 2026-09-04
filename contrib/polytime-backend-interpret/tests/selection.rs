//! What a four-register row *answers*, run on both machines and read back.
//!
//! The same question `tests/conversion.rs` asks of the two scalar files, put
//! to the rows that read three registers and write a fourth. There are four
//! of them that carry a width: `XSelect32`, `XSelect64`, `Xmadd32` and
//! `Xmadd64`.
//!
//! A conditional move is the row this file exists for. `XSelect32` is a
//! thirty-two-bit row by the registry's own width table, and a thirty-two-bit
//! row reads its operands at thirty-two bits — that is what the width means
//! everywhere else in this format, and [`::polyasm_format::width::Width`]
//! already states it for a shift count and for a divisor. A condition is an
//! operand. So a condition whose low word is empty and whose half above it is
//! not is *false* to `XSelect32` and *true* to `XSelect64`, and that one
//! value is what separates every reading a machine can take of it.
//!
//! Nothing in this tree drove that value before. A walk hands a select a
//! condition some comparison just wrote, which is zero or one, and at zero or
//! one every reading agrees. The disagreement lives exactly where no fixture
//! went.
//!
//! Two machines are asked the same question, the way the conversion judge
//! asks it. `polytime-machine-host` emits the record, the bytes are mapped
//! executable and entered as an ordinary host call, and the register file is
//! read back. `polytime-backend-interpret` steps the same record out of a
//! real `.poly` image. Where the two differ, one of them is wrong; where both
//! differ from the number written here, the format has no machine behind it.

mod fixture;

use ::core::mem::{MaybeUninit, transmute};

use ::polyasm_format::{
    bank::{Bank, banks},
    executable::Opcode,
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

/// The register a four-register row writes.
const INTO: u8 = 1;

/// The register holding the first of the three operands read.
const FIRST: u8 = 2;

/// The register holding the second.
const SECOND: u8 = 3;

/// The register holding the third.
const THIRD: u8 = 4;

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

/// How many bytes the mapping the emitted record is entered through covers.
const PAGE: usize = 4096;

/// How many bytes one slot of the register file occupies.
const SLOT_BYTES: usize = 8;

/// What every register holds before a run, so an answer that was never
/// written is not read as a zero somebody meant.
const POISON: u64 = 0xdead_beef_dead_beef;

/// The value a taken arm carries.
///
/// Both halves are live and the two are different, so a row that answered the
/// low word where the whole register is meant, or the other way round, cannot
/// land on the same number by accident.
const TAKEN: u64 = 0xaaaa_bbbb_cccc_dddd;

/// The value the arm not taken carries.
const FALLEN: u64 = 0x1111_2222_3333_4444;

/// Every bit of the register written, which is what most rows settle.
const SETTLED: u64 = u64::MAX;

/// The half of a register that sits above a thirty-two-bit answer.
///
/// A single-precision value sits in the low word of a floating slot and a
/// thirty-two-bit integer answer sits in the low word of a general one, and
/// these are the bits neither of them is. What a row leaves there was a
/// question the format did not answer and five machines each answered
/// privately: `polytime-machine-host` blended whole floating slots, so
/// whatever sat above the arm a `FSelect32` took travelled with it, while
/// `polytime-backend-interpret`, `polytime-machine-dpu` (`fcsel s`),
/// `polytime-machine-gpu` (`selp.f32`) and `polytime-machine-wasm` (a
/// `select` typed `f32`) each filled it with zeroes.
///
/// [`::polyasm_format::width::Width::answered`] states it now, for every bank
/// at once, and this is the mask a narrow answer has to leave empty. The
/// number is written out here and never read from that call, so a change to
/// the rule parts from this file instead of moving with it.
const ABOVE_A_NARROW_ANSWER: u64 = 0xffff_ffff_0000_0000;

/// The state one interpreted run is handed.
struct Lent {
    linear: [u8; LINEAR],
    registers: [u64; REGISTERS],
    floats: [u64; REGISTERS],
}

impl Default for Lent {
    fn default() -> Self {
        Self {
            linear: [0; LINEAR],
            registers: [POISON; REGISTERS],
            floats: [POISON; REGISTERS],
        }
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

/// One place a row is asked at.
struct Probe {
    /// What the first operand register holds.
    first: u64,
    /// What the second holds.
    second: u64,
    /// What the third holds.
    third: u64,
    /// What the register written is expected to hold.
    answer: u64,
    /// Which place of the row's meaning this is.
    place: &'static str,
}

/// One row and every place it is asked at.
struct Asked {
    /// The row being asked about.
    ///
    /// The whole of what this fixture has to say about which instruction is
    /// emitted. A `Directive` naming "select" or "multiply-add" stood beside
    /// it while the emission took a tag and a family, and it named nothing the
    /// row does not name itself: both families spell four registers at the
    /// same schema, both are issued through the row's own method now, and the
    /// only reader the field ever had was the call that chose between two
    /// tag-taking spellings.
    opcode: Opcode,
    /// The bits of the register written that the format settles.
    ///
    /// [`SETTLED`] for every row here now. It was not always: the half above
    /// `FSelect32`'s single-precision answer was carved out of this mask
    /// while no part of the format stated what a narrow floating answer
    /// leaves there, so the two machines' disagreement was recorded as a
    /// number rather than judged as a fault. The carve-out is gone because
    /// the rule exists, and the field stays because a mask of every bit is
    /// the claim "this row's answer is stated whole" and not the absence of
    /// one.
    settled: u64,
    /// What the register written holds above this row's answer, absent where
    /// the answer is the whole register.
    ///
    /// Written out and never read from the format, and held against
    /// [`ABOVE_A_NARROW_ANSWER`] rather than shifted into place, so the
    /// number in the field is the number a reader compares. The rows that
    /// answer are the narrow ones, and every one of them answers zero, which
    /// is the whole of what
    /// [`::polyasm_format::width::Width::answered`] states.
    above: Option<u64>,
    /// The places.
    probes: Vec<Probe>,
}

/// Names one place.
fn probe(
    first: u64,
    second: u64,
    third: u64,
    answer: u64,
    place: &'static str,
) -> Probe {
    Probe {
        first,
        second,
        third,
        answer,
        place,
    }
}

/// The low word of one value, standing in a whole register with nothing above
/// it.
///
/// What a thirty-two-bit row leaves in the register it writes: the answer is
/// computed at thirty-two bits and the half above it is filled with zeroes.
fn narrowed(value: u64) -> u64 {
    value & 0xffff_ffff
}

/// Which region of the host's register file one declared bank is laid out in.
///
/// The bank is read off the registry per slot rather than off the row's name,
/// because `FSelect32` names three floating slots with one integer slot
/// between them and no reading of the name says which is which. That is the
/// same declaration both machines under test read, so it is not this judge's
/// own opinion about where an operand lives.
fn region_of(bank: Bank) -> Option<Region> {
    Some(match bank {
        Bank::Integer => Region::Integer,
        Bank::Float => Region::Floating,
        Bank::Vector => return None,
    })
}

/// Which of the four register names one operand slot of a row carries.
///
/// Slot zero is the destination and the three that follow are the operands,
/// in the order the registry declares and not the order a call reads.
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

/// Every four-register row this judge states a meaning for, and every place
/// each is asked at.
///
/// The numbers are written out and never derived. A derivation shares a road
/// with one of the two machines and stops being an independent statement of
/// what the format means.
fn asked() -> Vec<Asked> {
    vec![
        Asked {
            opcode: Opcode::XSelect64,
            settled: SETTLED,
            above: None,
            probes: vec![
                probe(1, TAKEN, FALLEN, TAKEN, "a condition set at the bottom"),
                probe(0, TAKEN, FALLEN, FALLEN, "a condition that is nothing"),
                probe(
                    0x0000_0001_0000_0000,
                    TAKEN,
                    FALLEN,
                    TAKEN,
                    "a condition living only above the low word",
                ),
                probe(
                    0xffff_ffff_0000_0000,
                    TAKEN,
                    FALLEN,
                    TAKEN,
                    "a condition whose whole high half is set",
                ),
                probe(
                    0x8000_0000_0000_0000,
                    TAKEN,
                    FALLEN,
                    TAKEN,
                    "a condition that is the sign bit alone",
                ),
            ],
        },
        Asked {
            opcode: Opcode::XSelect32,
            settled: SETTLED,
            above: Some(0),
            probes: vec![
                probe(
                    1,
                    TAKEN,
                    FALLEN,
                    narrowed(TAKEN),
                    "a condition set at the bottom",
                ),
                probe(
                    0,
                    TAKEN,
                    FALLEN,
                    narrowed(FALLEN),
                    "a condition that is nothing",
                ),
                probe(
                    0x0000_0001_0000_0000,
                    TAKEN,
                    FALLEN,
                    narrowed(FALLEN),
                    "a condition living only above the low word",
                ),
                probe(
                    0xffff_ffff_0000_0000,
                    TAKEN,
                    FALLEN,
                    narrowed(FALLEN),
                    "a condition whose whole high half is set",
                ),
                probe(
                    0x8000_0000_0000_0000,
                    TAKEN,
                    FALLEN,
                    narrowed(FALLEN),
                    "a condition that is the sign bit alone",
                ),
            ],
        },
        Asked {
            opcode: Opcode::FSelect64,
            settled: SETTLED,
            above: None,
            probes: vec![
                probe(1, TAKEN, FALLEN, TAKEN, "a condition set at the bottom"),
                probe(0, TAKEN, FALLEN, FALLEN, "a condition that is nothing"),
                probe(
                    0x0000_0001_0000_0000,
                    TAKEN,
                    FALLEN,
                    TAKEN,
                    "a condition living only above the low word",
                ),
                probe(
                    0xffff_ffff_0000_0000,
                    TAKEN,
                    FALLEN,
                    TAKEN,
                    "a condition whose whole high half is set",
                ),
                probe(
                    0x8000_0000_0000_0000,
                    TAKEN,
                    FALLEN,
                    TAKEN,
                    "a condition that is the sign bit alone",
                ),
            ],
        },
        Asked {
            opcode: Opcode::FSelect32,
            settled: SETTLED,
            above: Some(0),
            probes: vec![
                probe(
                    1,
                    TAKEN,
                    FALLEN,
                    narrowed(TAKEN),
                    "a condition set at the bottom",
                ),
                probe(
                    0,
                    TAKEN,
                    FALLEN,
                    narrowed(FALLEN),
                    "a condition that is nothing",
                ),
                probe(
                    0x0000_0001_0000_0000,
                    TAKEN,
                    FALLEN,
                    narrowed(TAKEN),
                    "a condition living only above the low word",
                ),
                probe(
                    0xffff_ffff_0000_0000,
                    TAKEN,
                    FALLEN,
                    narrowed(TAKEN),
                    "a condition whose whole high half is set",
                ),
                probe(
                    0x8000_0000_0000_0000,
                    TAKEN,
                    FALLEN,
                    narrowed(TAKEN),
                    "a condition that is the sign bit alone",
                ),
            ],
        },
        Asked {
            opcode: Opcode::Xmadd64,
            settled: SETTLED,
            above: None,
            probes: vec![
                probe(3, 5, 7, 22, "small factors and a small addend"),
                probe(
                    0x0000_0001_0000_0000,
                    2,
                    1,
                    0x0000_0002_0000_0001,
                    "a factor living above the low word",
                ),
                probe(
                    0xffff_ffff_ffff_ffff,
                    0xffff_ffff_ffff_ffff,
                    0,
                    1,
                    "a product that wraps the whole register",
                ),
            ],
        },
        Asked {
            opcode: Opcode::Xmadd32,
            settled: SETTLED,
            above: Some(0),
            probes: vec![
                probe(3, 5, 7, 22, "small factors and a small addend"),
                probe(
                    0x0000_0001_0000_0000,
                    2,
                    1,
                    1,
                    "a factor living above the low word this row cannot see",
                ),
                probe(
                    0xffff_ffff_ffff_ffff,
                    0xffff_ffff_ffff_ffff,
                    0,
                    1,
                    "a product that wraps the low word",
                ),
                probe(
                    0x0000_0000_8000_0000,
                    2,
                    0,
                    0,
                    "a product that leaves the low word entirely",
                ),
            ],
        },
    ]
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
/// Every row here spells four registers at one schema, so the operands are
/// the same four for all of them and the difference between a conditional
/// move and a fused multiply-add is which row is named. That is the whole
/// reason nothing here classifies: `polytime_backend_jit::rows::issue` fans
/// one row out to the method that row itself declares, and a host that has
/// not answered a row is named at that row rather than inside a shared call
/// that took the tag as an argument.
fn issued(opcode: Opcode, site: u32) -> Issue {
    Issue {
        opcode,
        registers: [INTO, FIRST, SECOND, THIRD, UNNAMED, UNNAMED],
        immediate: NO_IMMEDIATE,
        aux: NO_AUXILIARY,
        wide: None,
        site,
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
    issue(&mut machine, &issued(asked.opcode, ASKED_SITE)).ok()?;
    issue(&mut machine, &issued(Opcode::Ret, RETURN_SITE)).expect("a return");
    machine.close().expect("a record that will not close");
    machine.body(0).map(<[u8]>::to_vec)
}

/// Answers which slot of the register file one register of one region is.
fn slot(region: Region, register: u8) -> usize {
    region
        .offset()
        .checked_div(SLOT_BYTES)
        .and_then(|first| first.checked_add(usize::from(register)))
        .expect("a region the file lays out")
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

/// Answers what this host's emitted record makes of one probe, and nothing
/// where the host refuses the row.
fn native(asked: &Asked, probe: &Probe) -> Option<u64> {
    let bytes = body(asked)?;
    let slots = register_file_bytes()
        .checked_div(SLOT_BYTES)
        .expect("a file laid out in slots");
    let mut file = vec![POISON; slots];
    let mut linear = vec![0_u8; LINEAR];
    for (index, value) in [(1, probe.first), (2, probe.second), (3, probe.third)]
    {
        let (Some(register), Some(bank)) = (
            named_slot(index),
            declared(asked.opcode, index).and_then(region_of),
        ) else {
            return None;
        };
        file[slot(bank, register)] = value;
    }
    let answered = declared(asked.opcode, 0).and_then(region_of)?;
    let status = ran_native(&bytes, &mut file, &mut linear);
    assert_eq!(status, 0, "{:?} left the record refusing", asked.opcode);
    Some(file[slot(answered, INTO)])
}

/// Answers what the interpreter makes of one probe, and nothing where it
/// refuses the row.
fn interpreted(asked: &Asked, probe: &Probe) -> Option<u64> {
    let mut body = Body::default();
    body.four_registers(asked.opcode, INTO, FIRST, SECOND, THIRD);
    body.ret();
    let mut guest = Guest::default();
    let record = guest.record("selection/one", body);
    guest.enter(record);
    let program = guest.build().expect("a guest that will not be written");
    let opened = Bodies::open(&program).expect("a program opened");
    let entry = opened.entry().expect("a program with an entry record");
    let mut lent = Lent::default();
    for (index, value) in [(1, probe.first), (2, probe.second), (3, probe.third)]
    {
        let (Some(register), Some(bank)) =
            (named_slot(index), declared(asked.opcode, index))
        else {
            return None;
        };
        let held = match bank {
            Bank::Integer => &mut lent.registers,
            Bank::Float => &mut lent.floats,
            Bank::Vector => return None,
        };
        held[usize::from(register)] = value;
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

/// Every four-register row this host spells answers, at every place, what the
/// format says it answers.
#[test]
fn what_this_host_runs_is_what_the_format_states() {
    let mut walked = 0_usize;
    let mut refused = 0_usize;
    let mut wrong = Vec::new();
    for asked in &asked() {
        for probe in &asked.probes {
            let Some(held) = native(asked, probe) else {
                refused += 1;
                continue;
            };
            walked += 1;
            if held & asked.settled != probe.answer & asked.settled {
                wrong.push(format!(
                    "{:?} at {}: ran {:#018x} against {:#018x}",
                    asked.opcode, probe.place, held, probe.answer,
                ));
            }
        }
    }
    println!("census\tnative_walked\t{walked}");
    println!("census\tnative_refused\t{refused}");
    for line in &wrong {
        println!("census\tnative_wrong\t{line}");
    }
    assert_eq!(
        refused, 0,
        "this host refused a row this fixture only names because it spells \
         it"
    );
    assert!(walked > 0, "this host spelled none of the rows asked about");
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The interpreter answers, at every place, what the format says it answers.
#[test]
fn what_the_interpreter_runs_is_what_the_format_states() {
    let mut walked = 0_usize;
    let mut refused = 0_usize;
    let mut wrong = Vec::new();
    for asked in &asked() {
        for probe in &asked.probes {
            let Some(held) = interpreted(asked, probe) else {
                refused += 1;
                continue;
            };
            walked += 1;
            if held & asked.settled != probe.answer & asked.settled {
                wrong.push(format!(
                    "{:?} at {}: ran {:#018x} against {:#018x}",
                    asked.opcode, probe.place, held, probe.answer,
                ));
            }
        }
    }
    println!("census\tinterpreted_walked\t{walked}");
    println!("census\tinterpreted_refused\t{refused}");
    for line in &wrong {
        println!("census\tinterpreted_wrong\t{line}");
    }
    assert!(walked > 0, "the interpreter spelled none of the rows");
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// The two machines answer the same thing wherever both answer at all, and
/// the rows only one of them spells are named.
#[test]
fn the_two_machines_answer_the_same_thing() {
    let mut agreed = 0_usize;
    let mut only_native = Vec::new();
    let mut only_interpreted = Vec::new();
    let mut apart = Vec::new();
    for asked in &asked() {
        for probe in &asked.probes {
            match (native(asked, probe), interpreted(asked, probe)) {
                (Some(here), Some(there)) => {
                    if here & asked.settled == there & asked.settled {
                        agreed += 1;
                    } else {
                        apart.push(format!(
                            "{:?} at {}: this host {here:#018x}, the \
                             interpreter {there:#018x}",
                            asked.opcode, probe.place,
                        ));
                    }
                }
                (Some(_), None) => {
                    only_native.push(format!(
                        "{:?} at {}",
                        asked.opcode, probe.place
                    ));
                }
                (None, Some(_)) => {
                    only_interpreted.push(format!(
                        "{:?} at {}",
                        asked.opcode, probe.place
                    ));
                }
                (None, None) => {}
            }
        }
    }
    println!("census\tagreed\t{agreed}");
    for line in &apart {
        println!("census\tapart\t{line}");
    }
    for line in &only_native {
        println!("census\tonly_native\t{line}");
    }
    for line in &only_interpreted {
        println!("census\tonly_interpreted\t{line}");
    }
    assert!(apart.is_empty(), "{apart:?}");
    assert!(
        only_native.is_empty(),
        "rows this host answers and the interpreter refuses: {only_native:?}"
    );
    assert!(
        only_interpreted.is_empty(),
        "rows the interpreter answers and this host refuses: \
         {only_interpreted:?}"
    );
}

/// A narrow row leaves nothing of its own above its answer, on either
/// machine.
///
/// This is where the seventh disagreement was recorded and it is now where it
/// is judged. It used to print the bits the two machines left above a
/// `FSelect32` and assert nothing about them, because the format stated
/// nothing: this host blended whole floating slots and carried
/// `0xaaaa_bbbb` above the answer, the interpreter filled zeroes, and both
/// took the same arm at all five probes. Four machines against one and no
/// sentence to hold either to.
///
/// [`::polyasm_format::width::Width::answered`] is that sentence now, and it
/// is a statement about the whole register file rather than about one row:
/// every bank fills the half above a narrow answer with zeroes, because the
/// three places the format names a sign to extend all leave the case with no
/// sign unsaid, and absence of a sign is not absence of an answer.
///
/// [`Asked::above`] is what this reads, and the zero in it is written into
/// this file and never read from that call. The rows that reach here are
/// narrow in three different ways — a thirty-two-bit conditional move over
/// the general file, one over the floating file, and a thirty-two-bit fused
/// multiply-add — so a rule that held for one bank and not the other parts
/// from this test at one row and not all three.
///
/// The count is the band. Fourteen places are asked of two machines, and a
/// count that fell would mean a row stopped reaching here rather than that
/// the machines agreed: **a judge that answers zero because it asked nothing
/// answers a zero that is not true**.
#[test]
fn a_narrow_row_leaves_zeroes_above_its_answer_on_both_machines() {
    let mut asked_places = 0_usize;
    let mut wrong = Vec::new();
    for asked in &asked() {
        let Some(above) = asked.above else {
            continue;
        };
        for probe in &asked.probes {
            let (Some(here), Some(there)) =
                (native(asked, probe), interpreted(asked, probe))
            else {
                continue;
            };
            asked_places += 1;
            for (machine, held) in [("this host", here), ("interpreter", there)]
            {
                if held & ABOVE_A_NARROW_ANSWER != above {
                    wrong.push(format!(
                        "{:?} at {}: {machine} left {:#018x} above a narrow \
                         answer",
                        asked.opcode,
                        probe.place,
                        held & ABOVE_A_NARROW_ANSWER,
                    ));
                }
            }
        }
    }
    println!("census\tnarrow_places_asked\t{asked_places}");
    for line in &wrong {
        println!("census\tnarrow_above_wrong\t{line}");
    }
    assert_eq!(
        asked_places, 14,
        "the narrow rows of this fixture reach a number of places this test \
         does not expect, so a zero it answered would be a zero about \
         nothing"
    );
    assert!(wrong.is_empty(), "{wrong:?}");
}
