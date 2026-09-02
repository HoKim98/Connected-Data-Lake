//! The guest bodies every backend and machine is tested against.
//!
//! Each one is a shape a backend has to handle: a copy loop, an allocator
//! call, a chain of host calls. What a Rust guest would reach through a
//! frontend is written here directly as the records and transfers that
//! arrive at a backend, so a test can name exactly which step a pass was
//! supposed to remove or which directive a machine was supposed to be given.
//!
//! Every body is named for its shape and none for a workload measured
//! elsewhere: what a pass or a machine has to get right is the shape, and a
//! borrowed name would tie this crate to a harness it must be free to
//! ignore.
//!
//! They live in this crate rather than in one backend's tests because every
//! backend and every machine wants the same bodies, and because a scenario
//! that only one crate can see is a scenario the others quietly stop
//! agreeing with.
//!
//! This module is not behind a feature and must not be put behind one. A
//! `cfg` is branching, and branching on a feature is what the rules of this
//! tree forbid; an unreferenced `pub` item costs a production image nothing,
//! because nothing references it and the linker drops it.

extern crate alloc;

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use ::polyasm_format::{
    container::{self, Header},
    executable::{
        CallingConvention, Function, Image, InstructionRecord,
        InstructionStream, Linkage, Opcode, encode,
    },
};
use ::polytime_core::Result;
use ::wasm_direct_core::error::bail;

pub use crate::consts::{ALLOCATOR, DST, EMPTY, SRC, TRAMPOLINE, TURNS};

/// Where one transfer written by a scenario reaches.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The transfer carries no target.
    Nowhere,
    /// The transfer reaches one step of the body it sits in.
    Step(usize),
    /// The transfer reaches the first step of one record.
    Record(usize),
}

#[derive(Clone, Debug)]
struct Raw {
    opcode: Opcode,
    operands: Vec<u8>,
    reach: Reach,
}

/// One record's body, written one instruction at a time.
#[derive(Clone, Debug, Default)]
pub struct Body {
    raw: Vec<Raw>,
}

impl Body {
    /// Answers the index the next instruction written will take.
    pub fn here(&self) -> usize {
        self.raw.len()
    }

    /// Points one already-written transfer at one step.
    pub fn patch(&mut self, at: usize, to: usize) {
        self.raw[at].reach = Reach::Step(to);
    }

    fn push(
        &mut self,
        opcode: Opcode,
        operands: Vec<u8>,
        reach: Reach,
    ) -> usize {
        let at = self.raw.len();
        self.raw.push(Raw {
            opcode,
            operands,
            reach,
        });
        at
    }

    /// Writes a return.
    pub fn ret(&mut self) -> usize {
        self.push(Opcode::Ret, Vec::new(), Reach::Nowhere)
    }

    /// Writes a no-operation.
    pub fn nop(&mut self) -> usize {
        self.push(Opcode::Nop, Vec::new(), Reach::Nowhere)
    }

    /// Writes a frame push.
    pub fn push_frame(&mut self) -> usize {
        self.push(Opcode::PushFrame, Vec::new(), Reach::Nowhere)
    }

    /// Writes a frame pop.
    pub fn pop_frame(&mut self) -> usize {
        self.push(Opcode::PopFrame, Vec::new(), Reach::Nowhere)
    }

    /// Writes a stack reservation.
    pub fn stack_alloc(&mut self, bytes: u32) -> usize {
        self.push(
            Opcode::StackAlloc32,
            bytes.to_le_bytes().to_vec(),
            Reach::Nowhere,
        )
    }

    /// Writes a stack release.
    pub fn stack_free(&mut self, bytes: u32) -> usize {
        self.push(
            Opcode::StackFree32,
            bytes.to_le_bytes().to_vec(),
            Reach::Nowhere,
        )
    }

    /// Writes a read of the frame pointer.
    pub fn read_frame(&mut self, register: u8) -> usize {
        self.push(Opcode::XmovFp, vec![register], Reach::Nowhere)
    }

    /// Writes a wide constant.
    pub fn constant(&mut self, register: u8, value: i64) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xconst64, operands, Reach::Nowhere)
    }

    /// Writes the constant one.
    ///
    /// This carries its value in its opcode and nowhere else, which is the
    /// only constant in the set that does.
    pub fn one(&mut self, register: u8) -> usize {
        self.push(Opcode::Xone, vec![register], Reach::Nowhere)
    }

    /// Writes a refusal.
    pub fn trap(&mut self) -> usize {
        self.push(Opcode::Trap, Vec::new(), Reach::Nowhere)
    }

    /// Writes a bitwise and against a signed thirty-two-bit constant.
    ///
    /// The constant travels in the field a schema calls unsigned, so a
    /// consumer that reads the field rather than the opcode loses its sign.
    pub fn and_constant(
        &mut self,
        destination: u8,
        source: u8,
        value: i32,
    ) -> usize {
        let mut operands = vec![destination, source];
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xband64S32, operands, Reach::Nowhere)
    }

    /// Writes a move.
    pub fn mov(&mut self, destination: u8, source: u8) -> usize {
        self.push(Opcode::Xmov, vec![destination, source], Reach::Nowhere)
    }

    /// Writes an add of one unsigned immediate.
    pub fn add(&mut self, destination: u8, source: u8, value: u32) -> usize {
        let mut operands = vec![destination, source];
        operands.extend_from_slice(&value.to_le_bytes());
        self.push(Opcode::Xadd64U32, operands, Reach::Nowhere)
    }

    /// Writes a wide load.
    pub fn load(&mut self, destination: u8, base: u8, offset: i32) -> usize {
        let mut operands = vec![destination, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(Opcode::XLoad64LeO32, operands, Reach::Nowhere)
    }

    /// Writes a wide store.
    pub fn store(&mut self, base: u8, offset: i32, value: u8) -> usize {
        let mut operands = vec![base];
        operands.extend_from_slice(&offset.to_le_bytes());
        operands.push(value);
        self.push(Opcode::XStore64LeO32, operands, Reach::Nowhere)
    }

    /// Writes a byte load.
    pub fn load_byte(
        &mut self,
        destination: u8,
        base: u8,
        offset: i32,
    ) -> usize {
        let mut operands = vec![destination, base];
        operands.extend_from_slice(&offset.to_le_bytes());
        self.push(Opcode::XLoad8U32O32, operands, Reach::Nowhere)
    }

    /// Writes an unconditional jump.
    pub fn jump(&mut self, to: Reach) -> usize {
        self.push(Opcode::Jump, vec![0; 4], to)
    }

    /// Writes a branch taken when `left` is at least `right`.
    pub fn branch_unless_less(
        &mut self,
        left: u8,
        right: u8,
        to: Reach,
    ) -> usize {
        let mut operands = vec![right, left];
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::BrIfXulteq64, operands, to)
    }

    /// Writes a branch taken when the register is below a signed constant.
    ///
    /// The constant travels in the field a schema calls unsigned, and only
    /// the opcode says it may be negative.
    pub fn branch_if_below_constant(
        &mut self,
        register: u8,
        value: i32,
        to: Reach,
    ) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&value.to_le_bytes());
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::BrIfXslt64I32, operands, to)
    }

    /// Writes a branch taken when the register is zero.
    pub fn branch_unless(&mut self, register: u8, to: Reach) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::BrIfNot, operands, to)
    }

    /// Writes a call carrying no argument.
    pub fn call(&mut self, record: usize) -> usize {
        self.push(Opcode::Call, vec![0; 4], Reach::Record(record))
    }

    /// Writes a call carrying one argument.
    pub fn call_one(&mut self, register: u8, record: usize) -> usize {
        let mut operands = vec![register];
        operands.extend_from_slice(&0_i32.to_le_bytes());
        self.push(Opcode::Call1, operands, Reach::Record(record))
    }

    /// Writes a host operation.
    pub fn host_call(&mut self, ordinal: u8) -> usize {
        self.push(Opcode::CallIndirectHost, vec![ordinal], Reach::Nowhere)
    }
}

/// One whole guest, as the records a backend receives.
#[derive(Clone, Debug, Default)]
pub struct Guest {
    records: Vec<(String, Body)>,
    entry: usize,
}

impl Guest {
    /// Adds one named record and answers the index scenarios name it by.
    pub fn record(&mut self, name: &str, body: Body) -> usize {
        let at = self.records.len();
        self.records.push((name.to_string(), body));
        at
    }

    /// Names the record a run of this guest begins at.
    pub fn enter(&mut self, record: usize) {
        self.entry = record;
    }

    /// Writes this guest out as the container bytes a backend compiles.
    ///
    /// Records are placed in name order because the format admits only an
    /// ascending name table, so the index a scenario wrote is mapped onto the
    /// record number the image gives it before any target is resolved.
    pub fn build(&self) -> Result<Vec<u8>> {
        let mut order: Vec<usize> = (0..self.records.len()).collect();
        order.sort_by(|left, right| {
            self.records[*left].0.cmp(&self.records[*right].0)
        });
        let mut position = vec![0_usize; self.records.len()];
        for (placed, written) in order.iter().enumerate() {
            position[*written] = placed;
        }

        let mut counters = Vec::new();
        let mut starts = Vec::new();
        let mut start = 0_u32;
        for written in &order {
            let body = &self.records[*written].1;
            let mut pcs = Vec::new();
            let mut pc = start;
            for raw in &body.raw {
                pcs.push(pc);
                pc += raw.operands.len() as u32 + 2;
            }
            pcs.push(pc);
            starts.push(start);
            start = pc;
            counters.push(pcs);
        }

        let mut image = Image::new(Some(position[self.entry] as u32));
        for (placed, written) in order.iter().enumerate() {
            let (name, body) = &self.records[*written];
            let pcs = &counters[placed];
            let mut records = Vec::new();
            for (index, raw) in body.raw.iter().enumerate() {
                let mut operands = raw.operands.clone();
                let distance = match raw.reach {
                    Reach::Nowhere => None,
                    Reach::Step(step) => {
                        Some(i64::from(pcs[step]) - i64::from(pcs[index]))
                    }
                    Reach::Record(record) => Some(
                        i64::from(starts[position[record]])
                            - i64::from(pcs[index]),
                    ),
                };
                if let Some(distance) = distance {
                    let at = operands.len() - 4;
                    operands[at..at + 4]
                        .copy_from_slice(&(distance as i32).to_le_bytes());
                }
                let advance = operands.len() as u16 + 2;
                let Ok(record) =
                    InstructionRecord::new(raw.opcode, advance, 2, operands)
                else {
                    bail!(InvalidInput, "a scenario wrote no operand schema")
                };
                records.push(record);
            }
            let Ok(stream) = InstructionStream::new(&records) else {
                bail!(InvalidInput, "a scenario wrote an unframable body")
            };
            image.push_function(Function::defined(
                name.as_str(),
                Linkage::Export,
                CallingConvention::Fast,
                Vec::new(),
                Vec::new(),
                1,
                stream,
                Vec::new(),
            ));
        }
        let Ok(section) = encode(&image) else {
            bail!(InvalidInput, "a scenario wrote an invalid image")
        };
        let header = Header::new(
            1,
            Some(position[self.entry] as u32),
            self.records.len() as u32,
            0,
        );
        let Ok(container) =
            container::encode_container(header, &[], &[section])
        else {
            bail!(InvalidInput, "a scenario wrote an invalid container")
        };
        Ok(container)
    }
}

fn copy_body(words: u32, turns: Option<u32>) -> Body {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(32);
    body.constant(1, SRC);
    body.constant(2, DST);
    let mut header = None;
    if turns.is_some() {
        body.constant(5, 0);
        body.constant(6, i64::from(TURNS));
        header = Some(body.branch_unless_less(5, 6, Reach::Step(0)));
    }
    for word in 0..words {
        let offset = (word * 8) as i32;
        body.load(3, 1, offset);
        body.load(4, 1, offset);
        body.store(2, offset, 3);
        body.store(2, offset, 4);
    }
    if let Some(header) = header {
        body.add(5, 5, 1);
        let bottom = body.jump(Reach::Step(header));
        let exit = bottom + 1;
        body.patch(header, exit);
    }
    body.stack_free(32);
    body.pop_frame();
    body.ret();
    body
}

fn stride_body(words: u32, outer: Option<u32>) -> Body {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(32);
    let mut outer_header = None;
    if outer.is_some() {
        body.constant(7, 0);
        body.constant(8, i64::from(TURNS));
        outer_header = Some(body.branch_unless_less(7, 8, Reach::Step(0)));
    }
    body.constant(1, SRC);
    body.constant(2, DST);
    body.constant(5, 0);
    body.constant(6, i64::from(words));
    let header = body.branch_unless_less(5, 6, Reach::Step(0));
    body.load(3, 1, 0);
    body.load(4, 1, 0);
    body.store(2, 0, 3);
    body.store(2, 0, 4);
    body.add(1, 1, 8);
    body.add(2, 2, 8);
    body.add(5, 5, 1);
    let bottom = body.jump(Reach::Step(header));
    body.patch(header, bottom + 1);
    if let Some(outer_header) = outer_header {
        body.add(7, 7, 1);
        let outer_bottom = body.jump(Reach::Step(outer_header));
        body.patch(outer_header, outer_bottom + 1);
    }
    body.stack_free(32);
    body.pop_frame();
    body.ret();
    body
}

fn malloc_body(
    bytes: u32,
    zeroed: bool,
    turns: Option<u32>,
    allocator: usize,
) -> Body {
    let mut body = Body::default();
    body.push_frame();
    body.stack_alloc(16);
    body.read_frame(9);
    let mut header = None;
    if turns.is_some() {
        body.constant(5, 0);
        body.constant(6, i64::from(TURNS));
        header = Some(body.branch_unless_less(5, 6, Reach::Step(0)));
    }
    body.constant(1, i64::from(bytes));
    body.call_one(1, allocator);
    body.mov(2, 1);
    if zeroed {
        body.constant(3, 0);
        body.store(2, 0, 3);
    }
    body.store(9, 0, 2);
    if let Some(header) = header {
        body.add(5, 5, 1);
        let bottom = body.jump(Reach::Step(header));
        body.patch(header, bottom + 1);
    }
    body.stack_free(16);
    body.pop_frame();
    body.ret();
    body
}

/// Every scenario, as the container bytes a backend compiles.
///
/// The names describe the shape each body exercises, so a failure names the
/// shape that stopped being compiled the way it was.
pub struct Scenario {
    /// The exported name this scenario mirrors.
    pub name: &'static str,
    /// The record the scenario's own body was given.
    pub record: u32,
    /// The container bytes a backend compiles.
    pub program: Vec<u8>,
}

fn guest(name: &'static str, body: Body) -> Result<Scenario> {
    let mut guest = Guest::default();

    let mut real = Body::default();
    real.constant(1, 64);
    real.ret();
    let real = guest.record(ALLOCATOR, real);

    let mut middle = Body::default();
    middle.call(real);
    middle.ret();
    let middle = guest.record("shape/allocator-middle", middle);

    let mut thunk = Body::default();
    thunk.call(middle);
    thunk.ret();
    guest.record(TRAMPOLINE, thunk);

    let mut empty = Body::default();
    empty.ret();
    guest.record(EMPTY, empty);

    let entry = guest.record(name, body);
    guest.enter(entry);
    let program = guest.build()?;
    let record = record_of(&guest, entry)?;
    Ok(Scenario {
        name,
        record,
        program,
    })
}

fn record_of(guest: &Guest, written: usize) -> Result<u32> {
    let mut order: Vec<usize> = (0..guest.records.len()).collect();
    order.sort_by(|left, right| {
        guest.records[*left].0.cmp(&guest.records[*right].0)
    });
    let Some(placed) = order.iter().position(|index| *index == written) else {
        bail!(InvalidInput, "a scenario named a record it never wrote")
    };
    Ok(placed as u32)
}

/// Every scenario this crate is tested and measured against.
pub fn all() -> Result<Vec<Scenario>> {
    let mut scenarios = Vec::new();

    let mut noop = Body::default();
    noop.ret();
    scenarios.push(guest("constant-return", noop)?);

    let mut yield_guest = Body::default();
    yield_guest.push_frame();
    yield_guest.nop();
    yield_guest.pop_frame();
    yield_guest.ret();
    scenarios.push(guest("host-call-zero-immediate", yield_guest)?);

    let mut yield_host = Body::default();
    yield_host.push_frame();
    yield_host.host_call(17);
    yield_host.pop_frame();
    yield_host.ret();
    scenarios.push(guest("host-timed-op-call", yield_host)?);

    scenarios.push(guest("copy-one-word", copy_body(1, None))?);
    scenarios.push(guest("copy-one-word-in-loop", copy_body(1, Some(TURNS)))?);
    scenarios.push(guest("copy-one-cache-line", copy_body(8, None))?);
    scenarios.push(guest(
        "copy-one-cache-line-in-loop",
        copy_body(8, Some(TURNS)),
    )?);
    scenarios.push(guest("copy-one-page", stride_body(512, None))?);
    scenarios.push(guest(
        "copy-one-page-in-loop",
        stride_body(512, Some(TURNS)),
    )?);

    for (bytes, size) in [(0_u32, "0"), (8, "8"), (64, "64"), (4096, "4kib")] {
        for zeroed in [false, true] {
            for turns in [None, Some(TURNS)] {
                let allocator = if bytes == 0 { 3 } else { 2 };
                let body = malloc_body(bytes, zeroed, turns, allocator);
                let name = match (size, zeroed, turns.is_some()) {
                    ("0", false, false) => "allocate-zero-bytes-uninitialized",
                    ("0", false, true) => {
                        "allocate-zero-bytes-uninitialized-in-loop"
                    }
                    ("0", true, false) => "allocate-zero-bytes-zeroed",
                    ("0", true, true) => "allocate-zero-bytes-zeroed-in-loop",
                    ("8", false, false) => "allocate-one-word-uninitialized",
                    ("8", false, true) => {
                        "allocate-one-word-uninitialized-in-loop"
                    }
                    ("8", true, false) => "allocate-one-word-zeroed",
                    ("8", true, true) => "allocate-one-word-zeroed-in-loop",
                    ("64", false, false) => {
                        "allocate-one-cache-line-uninitialized"
                    }
                    ("64", false, true) => {
                        "allocate-one-cache-line-uninitialized-in-loop"
                    }
                    ("64", true, false) => "allocate-one-cache-line-zeroed",
                    ("64", true, true) => {
                        "allocate-one-cache-line-zeroed-in-loop"
                    }
                    (_, false, false) => "allocate-one-page-uninitialized",
                    (_, false, true) => {
                        "allocate-one-page-uninitialized-in-loop"
                    }
                    (_, true, false) => "allocate-one-page-zeroed",
                    (_, true, true) => "allocate-one-page-zeroed-in-loop",
                };
                scenarios.push(guest(name, body)?);
            }
        }
    }

    let mut regex_one = Body::default();
    regex_one.push_frame();
    regex_one.call(2);
    regex_one.pop_frame();
    regex_one.ret();
    scenarios.push(guest("host-call-result-returned", regex_one)?);

    let mut regex_two = Body::default();
    regex_two.push_frame();
    regex_two.stack_alloc(16);
    regex_two.call(2);
    regex_two.constant(1, SRC);
    regex_two.constant(5, 0);
    regex_two.constant(6, 4096);
    regex_two.constant(7, 0);
    let header = regex_two.branch_unless_less(5, 6, Reach::Step(0));
    regex_two.load_byte(3, 1, 0);
    regex_two.load_byte(4, 1, 0);
    let skip = regex_two.branch_unless(3, Reach::Step(0));
    regex_two.add(7, 7, 1);
    let landing = regex_two.here();
    regex_two.patch(skip, landing);
    regex_two.mov(4, 4);
    regex_two.add(1, 1, 1);
    regex_two.add(5, 5, 1);
    let bottom = regex_two.jump(Reach::Step(header));
    regex_two.patch(header, bottom + 1);
    regex_two.store(2, 0, 7);
    regex_two.stack_free(16);
    regex_two.pop_frame();
    regex_two.ret();
    scenarios.push(guest("host-call-then-scan", regex_two)?);

    let mut epipe_one = Body::default();
    epipe_one.push_frame();
    epipe_one.host_call(3);
    epipe_one.pop_frame();
    epipe_one.ret();
    scenarios.push(guest("host-call-handle-returned", epipe_one)?);

    let mut epipe_two = Body::default();
    epipe_two.push_frame();
    epipe_two.stack_alloc(16);
    epipe_two.constant(5, 0);
    epipe_two.constant(6, i64::from(TURNS));
    let header = epipe_two.branch_unless_less(5, 6, Reach::Step(0));
    epipe_two.host_call(3);
    epipe_two.host_call(2);
    epipe_two.add(5, 5, 1);
    let bottom = epipe_two.jump(Reach::Step(header));
    epipe_two.patch(header, bottom + 1);
    epipe_two.stack_free(16);
    epipe_two.pop_frame();
    epipe_two.ret();
    scenarios.push(guest("chained-host-calls", epipe_two)?);

    Ok(scenarios)
}

/// Answers the scenario one exported name mirrors.
pub fn named(name: &str) -> Result<Scenario> {
    let Some(scenario) =
        all()?.into_iter().find(|scenario| scenario.name == name)
    else {
        bail!(NotFound, "no scenario mirrors that guest body")
    };
    Ok(scenario)
}
