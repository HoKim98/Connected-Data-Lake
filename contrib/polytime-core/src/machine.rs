//! What one runtime module asks of the machine, and what emits for it.
//!
//! The runtime is one crate per concern and they meet only here. A machine is
//! where hardware dependency lives: it holds the file and the memory, it runs
//! a record, and **it is what emits actual machine code**. A
//! [`crate::backend::Backend`] walks PolyASM and directs the lowering, one
//! `emit_*` call per step, and stays hardware-neutral by never spelling any
//! of them; the machine turns each directive into instructions this silicon
//! runs.
//!
//! Emission and execution are named together here and can be taken apart.
//! Four methods below are a running guest's state -- its memory, its
//! registers, entering a body and reaching the host -- and the rest write
//! instructions. A backend that interprets needs the first four and none of
//! the rest, which is why [`crate::environment::Environment`] exists: it is
//! that half under its own name, implemented for every machine, so an
//! interpreting backend can take it and be unable to emit rather than merely
//! choosing not to.
//!
//! This trait names no allocator: a machine may be hardware, and hardware has
//! no heap. Every answer is written into a caller's slice and its length
//! returned.

use ::alloc::boxed::Box;

use crate::Result;

/// One machine: the guest state it holds, the bodies it runs, and the
/// instructions it writes.
///
/// `REGISTERS` is a trait parameter rather than something a method answers,
/// because the register file is a fixed-size array in the signatures below --
/// a machine asked its width at run time could not hand out
/// `&mut [u64; REGISTERS]`. It sits on the trait and on no method, which is
/// what keeps the trait object-safe.
///
/// The emit directives take PolyASM opcode tags as plain `u32` rather than a
/// decoded enum, so this crate never owns a second spelling of the instruction
/// set: a machine reads the tag through `polyasm-format`, and an opcode added
/// there needs no change here.
///
/// No method allocates. A machine may be hardware and hardware has no heap, so
/// every answer is written into a caller's slice and its length returned.
pub trait Machine<const REGISTERS: usize> {
    /// Answers what this machine can do.
    ///
    /// Asked once, before anything is emitted, so a backend branches on a
    /// value rather than on a virtual call in a loop.
    fn capabilities(&self) -> crate::capability::Capabilities;

    /// Answers the linear memory the guest addresses.
    fn linear(&mut self) -> &mut [u8];

    /// Answers the guest register file.
    fn registers(&mut self) -> &mut [u64; REGISTERS];

    /// Enters one record and answers the status it returned.
    fn enter(&mut self, record: u32) -> Result<u32>;

    /// Answers the host call one guest syscall names.
    ///
    /// The answer is written into `answers` and its length returned, so a
    /// machine without a heap can serve one.
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize>;
    /// Opens one record for emission.
    ///
    /// A backend walks PolyASM and directs the lowering; each directive below
    /// is one call, and what it becomes on the metal is this machine's to
    /// decide. The backend chooses *which* records are opened and *when* --
    /// all of them before entry, one on entry, or none at all if it steps
    /// them instead -- and never how they are spelled.
    fn open(&mut self, record: u32) -> Result<()>;

    /// Closes the record being emitted and answers its length in bytes.
    fn close(&mut self) -> Result<usize>;

    /// Directs a constant into a register.
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()>;

    /// Directs one register's value into another.
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()>;

    /// Directs an arithmetic or logical step.
    ///
    /// `operation` is the PolyASM opcode tag the step came from, so a machine
    /// reads it through the format rather than through a table of its own.
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;

    /// Directs an arithmetic step whose right operand is a constant.
    ///
    /// Every loop counter and every pointer stride is spelled this way --
    /// `Xadd64U32`, `Xsub64U8` and their kin. Unlike
    /// [`Self::emit_memory_constant`] this is **not** declinable: a decline
    /// would leave the backend to materialise the constant, and the only
    /// register it may safely write is `into`, which works only where
    /// `into != left` -- exactly what a loop counter is not. A machine that
    /// cannot fold an immediate says so in
    /// [`crate::capability::Instructions::fold_immediate`], which a backend
    /// reads before it walks so its extent stays exact.
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()>;

    /// Directs a load, by the PolyASM opcode tag it came from.
    ///
    /// The tag carries width, signedness and addressing family together: an
    /// eight-bit signed load and an eight-bit unsigned one are both one byte
    /// wide and are not the same instruction.
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()>;

    /// Directs a store, by the PolyASM opcode tag it came from.
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()>;

    /// Directs an unconditional transfer.
    ///
    /// `target` is the ordinal of the directed step within the open record,
    /// zero-based, counting only steps the backend directed. A program
    /// counter will not do: a backend deletes steps.
    fn emit_jump(&mut self, target: u32) -> Result<()>;

    /// Directs a transfer taken when the compared operands say so.
    ///
    /// The PolyASM branch tag carries the comparison, so a machine that fuses
    /// a compare into a branch may. Materialising the predicate into a
    /// register first would cost a set, a widen and a test where one compare
    /// and one branch would do.
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()>;

    /// Marks the step something transfers to.
    ///
    /// Directed immediately before any step named by a jump or a branch.
    /// Without it a machine holding guest registers in host registers cannot
    /// know where to write them back, so it either spills at every step or is
    /// wrong.
    fn emit_label(&mut self, step: u32) -> Result<()>;

    /// Directs the frame pointer into a register.
    ///
    /// The guest reads it wherever it takes the address of one of its own
    /// locals, which every body that allocates does.
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()>;

    /// Directs a call of one record.
    fn emit_call(&mut self, record: u32) -> Result<()>;

    /// Directs a call of whatever record a register names.
    fn emit_call_indirect(&mut self, register: u8) -> Result<()>;

    /// Directs a call of a record that was placed on another machine.
    ///
    /// One image is spread over the devices that are present, so a body this
    /// machine holds may call one it does not. Nothing about that call is
    /// this machine's to perform -- it cannot enter a kernel program or a
    /// synthesised design -- so what it emits is a handshake with whatever
    /// owns both machines, carrying the record and the index of the machine
    /// the placement put it on.
    ///
    /// The registers are not marshalled and must not be: PolyASM passes its
    /// arguments and its answer in the register file, and the file is shared
    /// state the runtime can read on both sides. Only the two numbers cross.
    ///
    /// The default refuses. A machine that has never been placed beside
    /// another is not wrong to have no answer here, and a refusal at the site
    /// that asked is better than a call that silently entered the wrong body.
    #[inline]
    fn emit_call_foreign(&mut self, record: u32, machine: u32) -> Result<()> {
        let _ = (record, machine);
        ::wasm_direct_core::error::bail!(
            Unsupported,
            "this machine reaches no record placed on another machine"
        )
    }

    /// Directs a host call by ordinal.
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()>;

    /// Directs the frame to open by `bytes`.
    fn emit_frame_open(&mut self, bytes: u32) -> Result<()>;

    /// Directs the frame to close by `bytes`.
    fn emit_frame_close(&mut self, bytes: u32) -> Result<()>;

    /// Directs a unary step -- an extension, a truncation, a negation.
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()>;

    /// Directs a bulk memory step.
    ///
    /// The guest names `memcpy`, `memmove`, `memset` and `memcmp` as closed
    /// helper records, and a machine answers each however it can -- a host
    /// routine, an inline expansion, a DMA engine. `helper` is the tag of
    /// [`::polytime_portable::portable::decode::MemoryHelper`]; `count` is a
    /// register, so a machine that wants to expand a constant length asks the
    /// backend rather than guessing.
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()>;

    /// Directs a bulk memory step whose length the backend knows.
    ///
    /// Answering `false` declines the constant form, and the backend follows
    /// with [`Self::emit_memory`] instead. This is how a machine that can
    /// expand a short copy in place takes the chance and one that cannot
    /// passes.
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool>;

    /// Directs a vector step, by the PolyASM opcode tag it came from.
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()>;

    /// Directs an atomic step, by the PolyASM opcode tag it came from.
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()>;

    /// Directs the refusal one guard decided on.
    ///
    /// A [`crate::plugin::Guard`] decides whether a site needs one; this
    /// is what the site becomes when it does.
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()>;

    /// Directs a return from the record being emitted.
    fn emit_return(&mut self) -> Result<()>;
}

/// The machine that runs nothing.
///
/// It carries its own file and memory so that a runtime assembled without a
/// machine still type-checks and still refuses to run a guest.
#[derive(Clone, Debug)]
pub struct NoopMachine<const REGISTERS: usize> {
    linear: [u8; 0],
    registers: [u64; REGISTERS],
}

impl<const REGISTERS: usize> Default for NoopMachine<REGISTERS> {
    /// Zeroes the register file and leaves the linear memory empty.
    ///
    /// The only state this machine could have, which is why it is `Default`
    /// rather than a `new` taking arguments.
    #[inline]
    fn default() -> Self {
        Self {
            linear: [],
            registers: [0; REGISTERS],
        }
    }
}

impl<const REGISTERS: usize> Machine<REGISTERS> for NoopMachine<REGISTERS> {
    /// The empty capability set, so a backend that reads capabilities before
    /// walking finds nothing it may use and takes its most conservative path.
    /// Claiming anything here would invite a backend to emit for a machine that
    /// writes nothing.
    #[inline]
    fn capabilities(&self) -> crate::capability::Capabilities {
        crate::capability::Capabilities::default()
    }

    /// A zero-length memory, so every guest address is out of bounds. That is
    /// the correct answer for a machine that runs nothing -- a nonempty
    /// buffer would let a guest's stores appear to succeed.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    /// The real array, so the file is the right width for `REGISTERS`. A
    /// backend may read and write it; nothing ever executes against it.
    #[inline]
    fn registers(&mut self) -> &mut [u64; REGISTERS] {
        &mut self.registers
    }

    /// Answers status zero without running anything.
    ///
    /// This is the one place the absence of a machine is observable: a caller
    /// that entered a record and got a success back has run no guest code.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        Ok(0)
    }

    /// Writes no answers and reports a length of zero, since there is no host
    /// behind this machine to have answered.
    #[inline]
    fn call(
        &mut self,
        _ordinal: u32,
        _arguments: &[u64],
        _answers: &mut [u64],
    ) -> Result<usize> {
        Ok(0)
    }

    /// Opens nothing. Accepted rather than refused so that a backend can walk a
    /// whole program against this machine, which is what makes it usable as the
    /// baseline a real machine's output is compared against.
    #[inline]
    fn open(&mut self, _record: u32) -> Result<()> {
        Ok(())
    }

    /// Reports a record length of zero bytes, which is exactly how much was
    /// written.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        Ok(0)
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_const(&mut self, _register: u8, _value: u64) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_move(&mut self, _into: u8, _from: u8) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_binary(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_binary_constant(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _immediate: i64,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_load(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_store(
        &mut self,
        _operation: u32,
        _from: u8,
        _base: u8,
        _offset: i64,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_jump(&mut self, _target: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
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

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_label(&mut self, _step: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_frame_pointer(&mut self, _into: u8) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_call(&mut self, _record: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_call_indirect(&mut self, _register: u8) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_host_call(&mut self, _ordinal: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_frame_open(&mut self, _bytes: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_frame_close(&mut self, _bytes: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_unary(
        &mut self,
        _operation: u32,
        _into: u8,
        _from: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_memory(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _count: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Declines the constant form, so the backend follows with
    /// [`Self::emit_memory`].
    ///
    /// `false` rather than `true` keeps this machine on the path a real machine
    /// that cannot expand a constant length would take; taking the constant
    /// form here would make the backend emit a different directive sequence
    /// against the baseline than against such a machine.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        _helper: u32,
        _destination: u8,
        _source: u8,
        _bytes: u64,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_vector(
        &mut self,
        _operation: u32,
        _into: u8,
        _left: u8,
        _right: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_atomic(
        &mut self,
        _operation: u32,
        _into: u8,
        _base: u8,
        _operand: u8,
    ) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_trap(&mut self, _kind: u32, _pc: u32) -> Result<()> {
        Ok(())
    }

    /// Accepts the directive and writes nothing.
    ///
    /// Refusing here would make an unassembled runtime fail at emission, where
    /// the error names an instruction and reads like a machine that cannot
    /// lower it. Accepting moves the refusal to [`Self::enter`], which is
    /// the honest place for "no machine was assembled".
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        Ok(())
    }
}

/// An exclusive borrow is the machine it borrows.
///
/// Every method here takes `&mut self`, so a borrow is the only way to hand a
/// machine on without moving it. This and the boxed implementation below are
/// what keep `dyn` a means of storage rather than one of passing: a runtime
/// holding unlike machines in one collection stores them as trait objects and
/// still hands each one to a backend by generic parameter, monomorphised.
///
/// Every method is forwarded, including the two the trait gives defaults for.
/// A borrow that inherited a default would answer differently from the machine
/// it borrows -- a machine that overrode `emit_call_foreign` would silently
/// refuse through the borrow.
impl<const REGISTERS: usize, T> Machine<REGISTERS> for &mut T
where
    T: Machine<REGISTERS> + ?Sized,
{
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn capabilities(&self) -> crate::capability::Capabilities {
        (**self).capabilities()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        (**self).linear()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn registers(&mut self) -> &mut [u64; REGISTERS] {
        (**self).registers()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        (**self).enter(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        (**self).call(ordinal, arguments, answers)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        (**self).open(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        (**self).close()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        (**self).emit_const(register, value)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        (**self).emit_move(into, from)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_binary(operation, into, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        (**self).emit_binary_constant(operation, into, left, immediate)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_load(operation, into, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_store(operation, from, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        (**self).emit_jump(target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        (**self).emit_branch(operation, left, right, immediate, target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        (**self).emit_label(step)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        (**self).emit_frame_pointer(into)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call(&mut self, record: u32) -> Result<()> {
        (**self).emit_call(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        (**self).emit_call_indirect(register)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn emit_call_foreign(&mut self, record: u32, machine: u32) -> Result<()> {
        (**self).emit_call_foreign(record, machine)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        (**self).emit_host_call(ordinal)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        (**self).emit_frame_open(bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
        (**self).emit_frame_close(bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        (**self).emit_unary(operation, into, from)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        (**self).emit_memory(helper, destination, source, count)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        (**self).emit_memory_constant(helper, destination, source, bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_vector(operation, into, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()> {
        (**self).emit_atomic(operation, into, base, operand)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        (**self).emit_trap(kind, pc)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        (**self).emit_return()
    }
}

/// An owned box is the machine it holds.
///
/// The other half of keeping `dyn` to storage. `Box<dyn Machine<N>>` is how a
/// heterogeneous machine set is held, and this is what lets one be passed on
/// afterwards without unwrapping it at every boundary.
///
/// Forwarding is total for the same reason as the borrow above.
impl<const REGISTERS: usize, T> Machine<REGISTERS> for Box<T>
where
    T: Machine<REGISTERS> + ?Sized,
{
    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn capabilities(&self) -> crate::capability::Capabilities {
        (**self).capabilities()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        (**self).linear()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn registers(&mut self) -> &mut [u64; REGISTERS] {
        (**self).registers()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn enter(&mut self, record: u32) -> Result<u32> {
        (**self).enter(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn call(
        &mut self,
        ordinal: u32,
        arguments: &[u64],
        answers: &mut [u64],
    ) -> Result<usize> {
        (**self).call(ordinal, arguments, answers)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        (**self).open(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn close(&mut self) -> Result<usize> {
        (**self).close()
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_const(&mut self, register: u8, value: u64) -> Result<()> {
        (**self).emit_const(register, value)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_move(&mut self, into: u8, from: u8) -> Result<()> {
        (**self).emit_move(into, from)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_binary(operation, into, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_binary_constant(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        immediate: i64,
    ) -> Result<()> {
        (**self).emit_binary_constant(operation, into, left, immediate)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_load(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_load(operation, into, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_store(
        &mut self,
        operation: u32,
        from: u8,
        base: u8,
        offset: i64,
    ) -> Result<()> {
        (**self).emit_store(operation, from, base, offset)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_jump(&mut self, target: u32) -> Result<()> {
        (**self).emit_jump(target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_branch(
        &mut self,
        operation: u32,
        left: u8,
        right: u8,
        immediate: i64,
        target: u32,
    ) -> Result<()> {
        (**self).emit_branch(operation, left, right, immediate, target)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_label(&mut self, step: u32) -> Result<()> {
        (**self).emit_label(step)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_pointer(&mut self, into: u8) -> Result<()> {
        (**self).emit_frame_pointer(into)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call(&mut self, record: u32) -> Result<()> {
        (**self).emit_call(record)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_call_indirect(&mut self, register: u8) -> Result<()> {
        (**self).emit_call_indirect(register)
    }

    /// Forwarded rather than inherited. The trait supplies a default for this
    /// method, so a blanket implementation that left it out would answer the
    /// default while the value it wraps answers its own override -- the borrow
    /// and the borrowed would disagree.
    #[inline]
    fn emit_call_foreign(&mut self, record: u32, machine: u32) -> Result<()> {
        (**self).emit_call_foreign(record, machine)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_host_call(&mut self, ordinal: u32) -> Result<()> {
        (**self).emit_host_call(ordinal)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_open(&mut self, bytes: u32) -> Result<()> {
        (**self).emit_frame_open(bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_frame_close(&mut self, bytes: u32) -> Result<()> {
        (**self).emit_frame_close(bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_unary(&mut self, operation: u32, into: u8, from: u8) -> Result<()> {
        (**self).emit_unary(operation, into, from)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        count: u8,
    ) -> Result<()> {
        (**self).emit_memory(helper, destination, source, count)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_memory_constant(
        &mut self,
        helper: u32,
        destination: u8,
        source: u8,
        bytes: u64,
    ) -> Result<bool> {
        (**self).emit_memory_constant(helper, destination, source, bytes)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_vector(
        &mut self,
        operation: u32,
        into: u8,
        left: u8,
        right: u8,
    ) -> Result<()> {
        (**self).emit_vector(operation, into, left, right)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_atomic(
        &mut self,
        operation: u32,
        into: u8,
        base: u8,
        operand: u8,
    ) -> Result<()> {
        (**self).emit_atomic(operation, into, base, operand)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_trap(&mut self, kind: u32, pc: u32) -> Result<()> {
        (**self).emit_trap(kind, pc)
    }

    /// Forwards to the value borrowed. The trait requires this method, so the
    /// borrowed implementation always defines one and there is no default this
    /// could accidentally inherit.
    #[inline]
    fn emit_return(&mut self) -> Result<()> {
        (**self).emit_return()
    }
}
