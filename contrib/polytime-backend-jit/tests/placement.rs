//! What a program becomes when more than one machine is present.
//!
//! One image is meant to reach every device that is present, and the unit of
//! that choice is a record. These fixtures are named for the shape of that
//! spread: which bodies each machine received, and what a call became when its
//! callee went somewhere else.

use ::polytime_analysis::{
    Bodies,
    scenarios::{Body, Guest},
};
use ::polytime_backend_jit::{Backend, JitBackend, Machine, Placed};
use ::polytime_core::{
    Result,
    capability::{Capabilities, Ground},
    environment::Environment,
    placement::FirstFit,
};

/// The guest register file every fixture directs against.
const REGISTERS: usize = 8;

/// What one machine was asked to write down.
#[derive(Clone, Debug, Default)]
struct Wrote {
    /// The records it opened.
    records: Vec<u32>,
    /// The records it was told to enter directly.
    calls: Vec<u32>,
    /// The records it was told to reach on another machine, and where.
    foreign: Vec<(u32, Placed)>,
}

/// A machine that writes nothing down but what it was asked for.
#[derive(Clone, Debug)]
struct Noted {
    capabilities: Capabilities,
    wrote: Wrote,
    linear: [u8; 0],
    registers: [u64; REGISTERS],
}

impl Noted {
    /// Answers a machine that says what `capabilities` says.
    fn new(capabilities: Capabilities) -> Self {
        Self {
            capabilities,
            wrote: Wrote::default(),
            linear: [],
            registers: [0; REGISTERS],
        }
    }
}

impl Environment for Noted {
    fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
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

impl Machine for Noted {
    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and cannot drift apart.
    const REGISTERS: usize = REGISTERS;

    fn open(&mut self, record: u32) -> Result<()> {
        self.wrote.records.push(record);
        Ok(())
    }

    fn close(&mut self) -> Result<usize> {
        Ok(0)
    }

    fn emit_const(&mut self, _register: u8, _value: u64) -> Result<()> {
        Ok(())
    }

    fn emit_move(&mut self, _into: u8, _from: u8) -> Result<()> {
        Ok(())
    }

    fn emit_binary(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_binary_constant(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _immediate: i64,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_load(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_store(
        &mut self,
        _operation: u32,
        _from: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_jump(&mut self, _target: u32) -> Result<()> {
        Ok(())
    }

    fn emit_branch(
        &mut self,
        _operation: u32,
        _left: u8,
        _right: u8,
        _immediate: i64,
        _target: u32,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_label(&mut self, _step: u32) -> Result<()> {
        Ok(())
    }

    fn emit_frame_pointer(&mut self, _into: u8) -> Result<()> {
        Ok(())
    }

    fn emit_call(&mut self, record: u32) -> Result<()> {
        self.wrote.calls.push(record);
        Ok(())
    }

    fn emit_call_foreign(
        &mut self,
        record: u32,
        machine: Placed,
    ) -> Result<()> {
        self.wrote.foreign.push((record, machine));
        Ok(())
    }

    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        Ok(())
    }

    fn emit_host_call(&mut self, _ordinal: u32) -> Result<()> {
        Ok(())
    }

    fn emit_frame_open(&mut self, _bytes: u32) -> Result<()> {
        Ok(())
    }

    fn emit_frame_close(&mut self, _bytes: u32) -> Result<()> {
        Ok(())
    }

    fn emit_unary(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _operand: u8,
    ) -> Result<()> {
        Ok(())
    }

    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        Ok(())
    }

    fn emit_return(&mut self) -> Result<()> {
        Ok(())
    }
}

/// The machine that reaches nothing beneath it, so no host call may be placed
/// on it.
fn bare() -> Capabilities {
    Capabilities {
        ground: Ground::Bare,
        ..Capabilities::NATIVE
    }
}

/// The machine that stands on something a host call can reach.
fn hosted() -> Capabilities {
    Capabilities::NATIVE
}

/// A guest of two records, one of which reaches the host and one of which
/// calls it.
fn parted() -> (Vec<u8>, u32, u32) {
    let mut guest = Guest::default();
    let mut reaching = Body::default();
    reaching.host_call(17);
    reaching.ret();
    let reaching = guest.record("placement/reaches-the-host", reaching);

    let mut plain = Body::default();
    plain.constant(1, 7);
    plain.call(reaching);
    plain.ret();
    let plain = guest.record("placement/calls-it", plain);
    guest.enter(plain);
    let program = guest.build().expect("a guest that will not be written");
    let bodies = Bodies::open(&program).expect("a program that will open");
    let entry = bodies.entry().expect("a guest with an entry record");
    let other = bodies
        .bodies()
        .iter()
        .map(|body| body.record)
        .find(|record| *record != entry)
        .expect("a guest of two records");
    (program, entry, other)
}

/// Each record lands on the first machine that can spell it.
#[test]
fn each_record_lands_where_it_can_be_spelled() {
    let (program, entry, other) = parted();
    let bodies = Bodies::open(&program).expect("a program that will open");
    let mut first = Noted::new(bare());
    let mut second = Noted::new(hosted());
    let mut placed = [Placed::Interpreted; 8];
    let backend = JitBackend::default();
    {
        let mut machines: [&mut Noted; 2] = [&mut first, &mut second];
        let opened = Backend::place(
            &backend,
            &bodies,
            ::polytime_backend_jit::Reach::Loaded,
            &(),
            &FirstFit,
            &mut machines,
            &mut placed,
        )
        .expect("a placement that will not fail");
        assert_eq!(opened, 0);
    }
    assert_eq!(placed[other as usize], Placed::Machine(1));
    assert_eq!(placed[entry as usize], Placed::Machine(0));
}

/// A call whose callee went elsewhere becomes the seam and not a call.
#[test]
fn a_call_across_machines_becomes_the_seam() {
    let (program, entry, other) = parted();
    let bodies = Bodies::open(&program).expect("a program that will open");
    let mut first = Noted::new(bare());
    let mut second = Noted::new(hosted());
    let mut placed = [Placed::Interpreted; 8];
    let backend = JitBackend::default();
    {
        let mut machines: [&mut Noted; 2] = [&mut first, &mut second];
        Backend::place(
            &backend,
            &bodies,
            ::polytime_backend_jit::Reach::Entered(entry),
            &(),
            &FirstFit,
            &mut machines,
            &mut placed,
        )
        .expect("a placement that will not fail");
    }
    assert_eq!(first.wrote.records, vec![entry]);
    assert!(first.wrote.calls.is_empty());
    assert_eq!(first.wrote.foreign, vec![(other, Placed::Machine(1))]);
}

/// A record no machine will take is interpreted, and the call says so.
#[test]
fn a_record_no_machine_takes_is_left_to_the_interpreter() {
    let (program, entry, other) = parted();
    let bodies = Bodies::open(&program).expect("a program that will open");
    let mut only = Noted::new(bare());
    let mut placed = [Placed::Interpreted; 8];
    let backend = JitBackend::default();
    {
        let mut machines: [&mut Noted; 1] = [&mut only];
        Backend::place(
            &backend,
            &bodies,
            ::polytime_backend_jit::Reach::Entered(entry),
            &(),
            &FirstFit,
            &mut machines,
            &mut placed,
        )
        .expect("a placement that will not fail");
    }
    assert_eq!(placed[other as usize], Placed::Interpreted);
    assert_eq!(only.wrote.foreign, vec![(other, Placed::Interpreted)]);
}
