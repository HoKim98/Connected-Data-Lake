//! The [`Machine`] a GPU is, and the four places the trait stops short of it.
//!
//! Emission works: one record becomes one PTX function, every directive
//! becomes one or two instructions, and the image assembles. What fails is
//! everything about a GPU beyond "one instruction at a time", and it needs
//! naming precisely because the emission working hides it.
//!
//! * **There is one register file in the trait and one per lane in the
//!   hardware.** [`Machine::registers`] answers `&mut [u64; REGISTERS]`, which
//!   is a thread's file. A GPU running this body has as many of them as it has
//!   resident threads, and "which one" has no answer. This machine leaves
//!   running to the device and answers for no arbitrary one.
//! * **There is one linear window in the trait and five address spaces in the
//!   hardware.** A PolyASM load names a width and an addressing family and
//!   leaves the space unnamed, so every access here becomes `ld.global`. Shared
//!   memory (the thing that makes a GPU worth using for a body that reads its
//!   neighbours) is unreachable because no directive asks for it, although PTX
//!   spells it.
//!
//!   What asking would take is worth stating, because "unreachable" reads
//!   like a limit and this is a missing declaration. `.shared` is per *block*
//!   and every other window in this tree is per body: it is allocated by the
//!   launch, its size is a launch parameter, and two threads reaching the
//!   same address is the point of it rather than a race. So a directive that
//!   asked for it would have to carry three things nothing in
//!   [`::polyasm_format::access::Access`] carries — which space, how large
//!   the block's allocation is, and which threads share it — and
//!   [`::polytime_core::capability::Windows`] would need a fourth window
//!   beside `linear_bytes`, `stack_bytes` and `read_only_bytes` whose extent
//!   is a property of the *geometry* rather than of the record.
//!
//!   That is a change to the format and to the capability, rather than a case
//!   in the PTX framing module. Adding a `.shared` spelling here without it
//!   would mean this machine deciding on its own which of a guest's accesses
//!   are neighbourly, which is exactly the inference the rest of this crate
//!   leaves to the format about a warp.
//! * **A branch is a property of a warp and a directive is a property of a
//!   thread.** [`Machine::emit_branch`] hands one comparison for one thread.
//!   Whether the lanes agree decides between one instruction and a
//!   reconvergence, and it is knowable (a value uniform across a warp is
//!   exactly what a graph optimisation proves), but there is nowhere in a
//!   [`::polyasm_format::ir::Step`] to carry that finding, so it arrives here
//!   as an option a caller sets.
//! * **A host call stays outside a launch.** A running kernel asks the
//!   launching process for nothing. Serving one means ending the kernel,
//!   serving the call and launching what is left, a record that ends and
//!   resumes, which PolyASM already fixes as a work's `poll`
//!   ([`::polyasm_format::work::Role::Poll`]). So the directive ends with an
//!   error and a record that must reach the host is written as a `poll`
//!   instead, which a launch enters again.
//!
//! The deepest of them is the one none of those four is: **nothing in this
//! trait says what is parallel.** A record is a sequence of steps, and a GPU
//! is fast because one sequence is taken by thousands of lanes at once. The
//! geometry that makes that true is named in the fields of
//! [`GpuMachine`] and comes from a caller, because the
//! program holds none of it. A machine that answers "the optimal assembly for
//! each instruction" leaves "these instructions are one instruction, executed
//! many times over" unanswered.
//!
//! The object buffer is a slice the caller lends and the record table is a
//! const-generic array. Frame constraints grow with the emitted control flow.

use super::{frame::Frame, memory, stack};
use ::alloc::string::String;
use polyasm_format::ir::Program;
use polytime_core::{
    Result,
    capability::{
        Arch, Cache, Capabilities, Context, Ground, Instructions, Ordering,
        Windows,
    },
    environment::{Calling, Environment},
    machine::{
        Bounding, Called, Emitter, Finishing, Labeled, Machine, Selecting,
        Trapped,
    },
};
use wasm_direct_core::{
    error::{bail, error},
    primitive::{Primitive, ShortPrimitive},
};

use crate::{
    consts::{REGISTER_BYTES, SCOPES, STATE_CELL_BYTES, STATE_VIEWS},
    emit,
    options::GpuMachineOptions,
    select::{self, Selected},
    sink::Sink,
};

/// Where one record's text sits in the object buffer.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Emitted {
    /// How many bytes its function took.
    pub bytes: u32,

    /// The byte its function starts at.
    pub first: u32,

    /// The record that is emitted.
    pub record: u32,
}

/// The machine a GPU is.
///
/// `REGISTERS` is the guest file, which becomes the virtual register file of
/// every emitted function. `RECORDS` is how many records the table holds,
/// because the entry that dispatches between them is written once they have
/// all been closed and has to know what they are.
///
/// The fields a caller reads and sets are the policy one emission is asked
/// for. [`Default`] reads the machine under the default policy with zero
/// bytes of room, and [`TryFrom`] over that policy and a lent buffer reads
/// the machine that writes into the buffer.
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(
    feature = "clap",
    command(next_help_heading = "Polytime GPU machine")
)]
pub struct GpuMachine<
    'a,
    const REGISTERS: usize = { crate::consts::OFFER_REGISTERS },
    const RECORDS: usize = { crate::consts::OFFER_RECORDS },
> {
    /// Whether a branch is written as if the lanes of a warp disagree.
    ///
    /// A transfer every lane agrees on is `bra.uni` and costs one instruction;
    /// one where they disagree is `bra` and costs a reconvergence. Nothing in
    /// a PolyASM step says which it is (a step is written for one thread and
    /// says nothing about the others), so a machine must assume the expensive
    /// one. Turning this off writes the uniform form, which is correct only
    /// where a caller has proved it, and that it must be a caller's claim is
    /// the finding rather than the inconvenience.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-divergent-branches",
        env = "POLYTIME_MACHINE_GPU_DIVERGENT_BRANCHES",
        default_value_t = crate::consts::DIVERGENT_BRANCHES,
        action = ::clap::ArgAction::Set
    ))]
    pub divergent_branches: bool,

    /// How many bytes of per-thread frame one body reserves.
    ///
    /// A `.local` array is per-thread, so this is spent once for every
    /// resident thread rather than once for the launch. A body that reserves
    /// more than this ends with an error here, where the error says the
    /// number.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-frame-bytes",
        env = "POLYTIME_MACHINE_GPU_FRAME_BYTES",
        default_value_t = crate::consts::FRAME_BYTES
    ))]
    pub frame_bytes: u32,

    /// The name every emitted body and the entry that reaches them carries.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-module-prefix",
        env = "POLYTIME_MACHINE_GPU_MODULE_PREFIX",
        default_value = crate::consts::MODULE_PREFIX
    ))]
    pub module_prefix: String,

    /// How far an atomic step's ordering reaches.
    ///
    /// PTX names a scope on every atomic and every fence (`cta`, `gpu` or
    /// `sys`), and the difference between them is most of what an atomic
    /// costs. [`::polytime_core::capability::Ordering`] says whether
    /// fences are needed and leaves how far they reach unsaid, and a PolyASM
    /// atomic carries no scope either, so this is a caller's answer to a
    /// question the program leaves open.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-scope",
        env = "POLYTIME_MACHINE_GPU_SCOPE",
        default_value = crate::consts::SCOPE
    ))]
    pub scope: String,

    /// The architecture the emitted image names.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-target",
        env = "POLYTIME_MACHINE_GPU_TARGET",
        default_value = crate::consts::TARGET
    ))]
    pub target: String,

    /// How many threads one launched block holds.
    ///
    /// It reaches the emitted PTX as a `.maxntid` directive, which is what
    /// lets the assembler budget registers. It comes from here because it
    /// comes from nowhere else: a record carries none of it.
    #[cfg_attr(feature = "clap", arg(
        long = "machine-gpu-threads",
        env = "POLYTIME_MACHINE_GPU_THREADS",
        default_value_t = crate::consts::THREADS
    ))]
    pub threads: u32,

    #[cfg_attr(feature = "clap", arg(skip))]
    emitted: usize,
    #[cfg_attr(feature = "clap", arg(skip))]
    finalized: bool,
    #[cfg_attr(feature = "clap", arg(skip = [None; RECORDS]))]
    called: [Option<u32>; RECORDS],
    #[cfg_attr(feature = "clap", arg(skip))]
    selected_prefix: Option<&'a str>,
    #[cfg_attr(feature = "clap", arg(skip))]
    temporary_labels: u64,
    #[cfg_attr(feature = "clap", arg(skip = Frame::new(crate::consts::FRAME_BYTES)))]
    frame: Frame,
    #[cfg_attr(feature = "clap", arg(skip))]
    linear: [u8; 0],
    #[cfg_attr(feature = "clap", arg(skip))]
    object: &'a mut [u8],
    #[cfg_attr(feature = "clap", arg(skip))]
    open: Option<u32>,
    #[cfg_attr(feature = "clap", arg(skip = [Emitted::default(); RECORDS]))]
    opened: [Emitted; RECORDS],
    #[cfg_attr(feature = "clap", arg(skip))]
    opened_at: usize,
    #[cfg_attr(feature = "clap", arg(skip))]
    opened_count: usize,
    #[cfg_attr(feature = "clap", arg(skip = crate::consts::SCOPES.0))]
    atomic_scope: &'static str,
    #[cfg_attr(feature = "clap", arg(skip = crate::consts::SCOPES.1))]
    fence_scope: &'static str,
    #[cfg_attr(feature = "clap", arg(skip))]
    private_count: usize,
    #[cfg_attr(feature = "clap", arg(skip = [::polyasm_format::spill::Slot { index: 0 }; 128]))]
    private_slots: [::polyasm_format::spill::Slot; 128],
    #[cfg_attr(feature = "clap", arg(skip = [0; REGISTERS]))]
    registers: [u64; REGISTERS],
}

/// What [`GpuMachine::opened`] reads a machine from.
struct Opening<'a, 'p> {
    /// The bytes the machine writes into.
    object: &'a mut [u8],
    /// Whether a branch is written as if the lanes of a warp disagree.
    divergent_branches: bool,
    /// How many bytes of per-thread frame one body reserves.
    frame_bytes: u32,
    /// The name every emitted body and the entry that reaches them carries.
    module_prefix: &'p str,
    /// How far an atomic step's ordering reaches.
    scope: &'p str,
    /// The architecture the emitted image names.
    target: &'p str,
    /// How many threads one launched block holds.
    threads: u32,
    /// The PTX atomic and fence scopes the policy's scope names.
    scopes: (&'static str, &'static str),
}

impl<const REGISTERS: usize, const RECORDS: usize> Default
    for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// Reads a machine under the default policy with zero bytes of room: it
    /// answers what this machine is, and every write into it stops.
    #[inline]
    fn default() -> Self {
        Self::opened(Opening {
            object: &mut [],
            divergent_branches: crate::consts::DIVERGENT_BRANCHES,
            frame_bytes: crate::consts::FRAME_BYTES,
            module_prefix: crate::consts::MODULE_PREFIX,
            scope: crate::consts::SCOPE,
            target: crate::consts::TARGET,
            threads: crate::consts::THREADS,
            scopes: SCOPES,
        })
    }
}

impl<'a, const REGISTERS: usize, const RECORDS: usize>
    TryFrom<(&GpuMachine<'_, REGISTERS, RECORDS>, &'a mut [u8])>
    for GpuMachine<'a, REGISTERS, RECORDS>
{
    type Error = ::wasm_direct_core::error::Error;

    /// Reads a machine that writes into `object` and spells the policy
    /// `settings` holds.
    ///
    /// The module header is written straight away, because every emitted
    /// image opens with one and nothing a caller does changes it.
    fn try_from(
        (settings, object): (&GpuMachine<'_, REGISTERS, RECORDS>, &'a mut [u8]),
    ) -> Result<Self> {
        if REGISTERS == 0 {
            bail!(InvalidInput, "the GPU return ABI needs register R0")
        }
        let Some((first, rest)) =
            settings.module_prefix.as_bytes().split_first()
        else {
            bail!(InvalidInput, "the GPU module prefix is empty")
        };
        if !(*first == b'_' || first.is_ascii_alphabetic())
            || !rest
                .iter()
                .all(|byte| *byte == b'_' || byte.is_ascii_alphanumeric())
        {
            bail!(
                InvalidInput,
                "the GPU module prefix lies outside the assembler identifiers"
            )
        }
        let Some(target) = settings.target.strip_prefix("sm_") else {
            bail!(InvalidInput, "the GPU target names an sm_ architecture")
        };
        if target.is_empty()
            || !target.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            bail!(InvalidInput, "the GPU target names an sm_ architecture")
        }
        if !matches!(settings.scope.as_str(), "cta" | "gpu" | "sys") {
            bail!(
                InvalidInput,
                "the GPU atomic scope is one of cta, gpu and sys"
            )
        }
        if settings.threads == 0 || settings.threads > 1024 {
            bail!(
                InvalidInput,
                "a GPU block must hold between one and 1024 threads"
            )
        }
        if settings.frame_bytes == 0 {
            bail!(InvalidInput, "a GPU local frame holds at least one byte")
        }
        let scopes = match settings.scope.as_str() {
            "cta" => ("cta", "cta"),
            "gpu" => SCOPES,
            "sys" => ("sys", "sys"),
            _ => bail!(
                InvalidInput,
                "the GPU atomic scope is one of cta, gpu and sys"
            ),
        };
        let mut machine = Self::opened(Opening {
            object,
            divergent_branches: settings.divergent_branches,
            frame_bytes: settings.frame_bytes,
            module_prefix: &settings.module_prefix,
            scope: &settings.scope,
            target: &settings.target,
            threads: settings.threads,
            scopes,
        });
        let mut sink = Sink::new(&mut *machine.object);
        emit::header(
            &mut sink,
            &GpuMachineOptions {
                frame_bytes: machine.frame_bytes,
                module_prefix: &machine.module_prefix,
                target: &machine.target,
                threads: machine.threads,
            },
        )?;
        machine.emitted = sink.written();
        Ok(machine)
    }
}

impl<'a, const REGISTERS: usize, const RECORDS: usize>
    GpuMachine<'a, REGISTERS, RECORDS>
{
    fn multiply_high<const SIGNED: bool>(
        &mut self,
        into: ::polyasm_format::register::Register,
        lhs: ::polyasm_format::register::Register,
        rhs: ::polyasm_format::register::Register,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into, lhs, rhs] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "high product names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text(if SIGNED {
            "    mul.hi.s64 "
        } else {
            "    mul.hi.u64 "
        })?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.register(lhs)?;
        sink.text(", ")?;
        sink.register(rhs)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    fn multiply_add<const WORD: bool>(
        &mut self,
        into: ::polyasm_format::register::Register,
        lhs: ::polyasm_format::register::Register,
        rhs: ::polyasm_format::register::Register,
        addend: ::polyasm_format::register::Register,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into, lhs, rhs, addend] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "multiply-add names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        if WORD {
            for (name, register) in
                [("%word", lhs), ("%bits", rhs), ("%shift", addend)]
            {
                sink.text("    cvt.u32.u64 ")?;
                sink.text(name)?;
                sink.text(", ")?;
                sink.register(register)?;
                sink.text(";\n")?;
            }
            sink.text(
                "    mad.lo.u32 %bits, %word, %bits, %shift;\n    cvt.u64.u32 ",
            )?;
            sink.register(into)?;
            sink.text(", %bits;\n")?;
        } else {
            sink.text("    mul.lo.u64 %addr, ")?;
            sink.register(lhs)?;
            sink.text(", ")?;
            sink.register(rhs)?;
            sink.text(";\n    add.u64 ")?;
            sink.register(into)?;
            sink.text(", %addr, ")?;
            sink.register(addend)?;
            sink.text(";\n")?;
        }
        self.emitted += sink.written();
        Ok(())
    }

    fn select_integer<const WORD: bool>(
        &mut self,
        into: ::polyasm_format::register::Register,
        condition: ::polyasm_format::register::Register,
        if_true: ::polyasm_format::register::Register,
        if_false: ::polyasm_format::register::Register,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into, condition, if_true, if_false] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(InvalidInput, "select names an unavailable register")
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        if WORD {
            sink.text("    cvt.u32.u64 %word, ")?;
            sink.register(condition)?;
            sink.text(";\n    setp.ne.u32 %p0, %word, 0;\n")?;
        } else {
            sink.text("    setp.ne.u64 %p0, ")?;
            sink.register(condition)?;
            sink.text(", 0;\n")?;
        }
        sink.text("    selp.b64 ")?;
        sink.register(into)?;
        sink.text(", ")?;
        sink.register(if_true)?;
        sink.text(", ")?;
        sink.register(if_false)?;
        sink.text(", %p0;\n")?;
        if WORD {
            sink.text("    cvt.u32.u64 %word, ")?;
            sink.register(into)?;
            sink.text(";\n    cvt.u64.u32 ")?;
            sink.register(into)?;
            sink.text(", %word;\n")?;
        }
        self.emitted += sink.written();
        Ok(())
    }

    /// Masks the count before PTX's saturating shift and widens word results.
    fn shift_immediate<const BITS: u8>(
        &mut self,
        into: ::polyasm_format::register::Register,
        from: ::polyasm_format::register::Register,
        by: u8,
        operation: &str,
    ) -> Result<()> {
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into, from] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(InvalidInput, "shift names an unavailable register")
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        if u32::from(BITS) == u32::BITS {
            sink.text("    cvt.u32.u64 %word, ")?;
            sink.register(from)?;
            sink.text(";\n")?;
        }
        sink.text("    ")?;
        sink.text(operation)?;
        sink.text(" ")?;
        if u32::from(BITS) == u32::BITS {
            sink.text("%bits, %word")?;
        } else {
            sink.register(into)?;
            sink.text(", ")?;
            sink.register(from)?;
        }
        sink.text(", ")?;
        sink.decimal(u64::from(by & (BITS - 1)))?;
        sink.text(";\n")?;
        if u32::from(BITS) == u32::BITS {
            sink.text("    cvt.u64.u32 ")?;
            sink.register(into)?;
            sink.text(", %bits;\n")?;
        }
        self.emitted += sink.written();
        Ok(())
    }

    /// `REGISTERS` in the width every directive and capability states it in.
    ///
    /// A register number is thirty-two bits wherever this machine writes or
    /// answers one, so the narrowing is spelled once here rather than at each
    /// place that needs the file's width.
    #[inline]
    fn held_registers() -> u32 {
        // SAFETY: `REGISTERS` is the length of the `[u64; REGISTERS]` array
        // this machine holds inline, so a file wider than `u32::MAX` would be
        // an object of more than thirty-two gibibytes held by value, past
        // every instantiation.
        unsafe { u32::from_usize_unchecked(REGISTERS) }
    }

    /// Reads a machine over `object` that has written nothing yet.
    fn opened(opening: Opening<'a, '_>) -> Self {
        let Opening {
            object,
            divergent_branches,
            frame_bytes,
            module_prefix,
            scope,
            target,
            threads,
            scopes: (atomic_scope, fence_scope),
        } = opening;
        Self {
            divergent_branches,
            frame_bytes,
            module_prefix: module_prefix.into(),
            scope: scope.into(),
            target: target.into(),
            threads,
            emitted: 0,
            finalized: false,
            called: [None; RECORDS],
            selected_prefix: None,
            temporary_labels: 0,
            frame: Frame::new(frame_bytes),
            linear: [],
            object,
            open: None,
            opened: [Emitted::default(); RECORDS],
            opened_at: 0,
            opened_count: 0,
            atomic_scope,
            fence_scope,
            private_count: 0,
            private_slots: [::polyasm_format::spill::Slot { index: 0 }; 128],
            registers: [0; REGISTERS],
        }
    }

    /// Answers the PTX emitted so far.
    #[inline]
    pub fn emitted(&self) -> &[u8] {
        self.object.get(..self.emitted).unwrap_or_default()
    }

    /// Answers every record that is emitted, in the order it is emitted.
    #[inline]
    pub(crate) fn records(&self) -> &[Emitted] {
        self.opened.get(..self.opened_count).unwrap_or_default()
    }

    /// Writes the entry a launch reaches.
    ///
    /// It is written here rather than by any one record because it names the
    /// launch geometry, and a geometry is a property of the launch rather
    /// than of a body.
    pub fn emit_entry(&mut self) -> Result<usize> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record is still open for emission")
        }
        if self.finalized {
            bail!(InvalidInput, "the launch entry is already emitted")
        }
        for callee in self.called.iter().flatten() {
            if !self.records().iter().any(|body| body.record == *callee) {
                bail!(
                    InvalidInput,
                    "GPU call target {callee} has no emitted body"
                )
            }
        }
        let first = self
            .records()
            .first()
            .ok_or_else(|| error!(InvalidInput, "no record is emitted"))?
            .first
            .to_usize();
        let before = self.emitted;
        let rest = self.object.get_mut(before..).ok_or_else(|| {
            error!(StorageFull, "the object buffer is already full")
        })?;
        let records = &self.opened[..self.opened_count];
        let options = GpuMachineOptions {
            frame_bytes: self.frame_bytes,
            module_prefix: &self.module_prefix,
            target: &self.target,
            threads: self.threads,
        };
        let mut sink = Sink::new(rest);
        emit::declarations(&mut sink, &options, records)?;
        let declarations = sink.written();
        emit::entry(&mut sink, &options, records, &self.registers)?;
        let written = sink.written();
        let after = before.checked_add(written).ok_or_else(|| {
            error!(StorageFull, "the object buffer wrapped its own length")
        })?;
        let displacement = u32::try_from(declarations).map_err(|_| {
            error!(
                StorageFull,
                "GPU declarations exceed the record table width"
            )
        })?;
        for record in records {
            record.first.checked_add(displacement).ok_or_else(|| {
                error!(StorageFull, "GPU declarations overflow a record offset")
            })?;
        }
        // Stage every fallible write first. Only a complete entry moves the
        // declarations before the bodies and publishes their new offsets.
        self.object[first..before + declarations].rotate_right(declarations);
        for record in &mut self.opened[..self.opened_count] {
            record.first += displacement;
        }
        self.emitted = after;
        self.finalized = true;
        Ok(written)
    }
}

impl<const REGISTERS: usize, const RECORDS: usize> Environment
    for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// Answers what a GPU does, and what lies outside it here.
    ///
    /// The errors are properties of the target. There is no bulk memory
    /// instruction, so `bulk_memory` is false and `inline_copy_bytes` is a
    /// coalesced access, with no copy behind it. There is no fused compare and
    /// branch: PTX compares into a predicate and branches on it, which is
    /// two instructions, so `fused_branch` is false and a backend that reads
    /// it expects none. `vector128` is false and that is the answer
    /// worth reading twice: the hardware is wide, and the width is the
    /// *lanes*, so a directive asking one lane to do four things at once is
    /// asking for the opposite of what makes this machine fast.
    ///
    /// `ordering` is relaxed, which says fences are needed. It leaves how far
    /// one must reach unsaid, and on this target that is most of the cost;
    /// the scope is in [`GpuMachine::scope`] instead.
    ///
    /// `linear_bytes` is zero because this machine emits and leaves running to
    /// the device:
    /// the window a kernel addresses is the launcher's to allocate and is
    /// handed to the entry as a parameter, so there is none here to lend.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            arch: Arch::Nvptx64,
            context: Context::None,
            ground: Ground::Bare,
            heap: false,
            held_registers: ::core::num::NonZeroU32::new(Self::held_registers()),
            instructions: Instructions::FLOATING
                .union(Instructions::FOLD_IMMEDIATE)
                .union(Instructions::INTEGER_DIVIDE),
            cache: Cache {
                coherent: false,
                ..Capabilities::GPU.cache
            },
            inline_copy_bytes: ::core::num::NonZeroU32::new(REGISTER_BYTES * 2),
            ordering: Ordering::Relaxed,
            requires: crate::consts::REQUIRES,
            windows: Windows {
                linear_bytes: 0,
                stack_base: 0,
                stack_bytes: u64::from(self.frame_bytes),
                read_only_bytes: 0,
                max_access_bytes: REGISTER_BYTES,
            },
            ..Capabilities::GPU
        }
    }

    /// Answers no linear memory, because this machine lends none.
    ///
    /// The window a kernel reads is allocated by whatever launches it and
    /// arrives as a parameter of the entry. Answering an empty slice is the
    /// honest form of that.
    #[inline]
    fn linear(&mut self) -> &mut [u8] {
        &mut self.linear
    }

    /// Stages the integer registers copied into every launch lane.
    ///
    /// Set entry arguments before finalization: emit_entry embeds this
    /// array in the PTX entry. R0 is a guest byte offset, apart from the host
    /// and device memory pointers; R1 carries the caller's input length.
    /// The memory pointer remains the first kernel parameter. The floating
    /// files start at zero. Calls share guest register state and publish
    /// callee clobbers, while private slots and frames remain per invocation.
    /// This host array is staging storage rather than device readback; an
    /// already emitted artifact keeps its values when it changes after
    /// finalization.
    #[inline]
    fn registers(&mut self) -> &mut [u64] {
        &mut self.registers
    }

    /// Answers an error: the device runs what this machine writes.
    #[inline]
    fn enter(&mut self, _record: u32) -> Result<u32> {
        bail!(
            Unsupported,
            "this machine emits PTX; running it is a launch, which needs a \
             driver and a geometry, which no record ordinal names"
        )
    }

    /// Answers a host call with an error: a running kernel reaches the host
    /// through a work's `poll` alone.
    #[inline]
    fn call(&mut self, _calling: Calling<'_>) -> Result<usize> {
        bail!(
            Unsupported,
            "a running kernel asks its launcher for nothing"
        )
    }
}

impl<const REGISTERS: usize, const RECORDS: usize> Emitter
    for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// One PolyASM step, named rather than spelled.
    ///
    /// A selection carries what a step carries: an operation tag, the guest
    /// registers, the two immediates, the step a transfer names and the guest's
    /// own program counter. Nothing positional is in it (this machine writes
    /// text and the assembler measures the distances), so a selection made one
    /// step at a time is complete without ever being revisited.
    type Emit = Selected;

    /// The width of the register file this machine holds.
    ///
    /// The machine's own parameter, so the file it hands out through
    /// [`Environment::registers`] and the width stated here are one value
    /// and stay in step.
    const REGISTERS: usize = REGISTERS;

    /// Selects the instruction one step becomes, weighing only its opcode.
    ///
    /// Two questions are asked and both are answered by the opcode alone.
    /// [`select::banked`] stops at a step naming a register file this machine
    /// writes none of, which is the difference between a machine that leaves
    /// `FConst32` unspelled and one that spells it as `mov.u64` and says
    /// nothing; [`select::reached`] stops at the transfers this device
    /// reaches through something other than an instruction. Whether the
    /// operands fit is [`Emitter::finish`]'s question, because that is
    /// where the text is written.
    ///
    /// A call is the one step whose transfer is dropped. `target` here is an
    /// index into this record's own selection, and what a call reaches is a
    /// whole other record; carrying it would let a landing be written for an
    /// index nothing in the selection names.
    #[inline]
    fn select(
        &self,
        selecting: Selecting<'_, '_, Self::Emit>,
    ) -> Result<usize> {
        let Selecting { into, opcode } = selecting;
        // An operator row is selected as the call it executes until this
        // machine answers the operators with its own kernels.
        let opcode = &::polyasm_format::operator::as_call(opcode);
        select::banked(opcode.opcode())?;
        select::reached(opcode.opcode())?;
        let Some(slot) = into.first_mut() else {
            bail!(
                OutOfMemory,
                "a selection is lent no room for the instruction it becomes"
            )
        };
        *slot = select::flattened(opcode);
        Ok(1)
    }

    /// Writes the PTX one selection becomes.
    ///
    /// One pass and no second walk. A machine whose target is a byte encoding
    /// resolves a transfer by measuring what lies between it and its landing;
    /// this one skips that, because the text it writes names a landing
    /// and `ptxas` is what turns a name into a distance. So a label is written
    /// wherever some transfer in the selection names that index, and the
    /// transfer is written with the same name, the two are derived from the
    /// same [`Selected::target`] and agree.
    ///
    /// What comes out is a record's body rather than a whole function: the
    /// signature, the register declarations and the frame array belong to the
    /// record, and a selection is handed no record ordinal to name one with.
    /// That is what [`Emitter::open`] and [`Emitter::close`] write on the
    /// other road.
    #[inline]
    fn finish(&self, finishing: Finishing<'_, Self::Emit>) -> Result<usize> {
        let Finishing { emits, into } = finishing;
        let mut sink = Sink::new(into);
        let mut frame = Frame::new(self.frame_bytes);
        let mut temporary_labels = 0;
        let mut private_slots =
            [::polyasm_format::spill::Slot { index: 0 }; 128];
        let mut private_count = 0;
        for (index, selected) in emits.iter().enumerate() {
            let Some(at) = u32::try_from_usize(index) else {
                bail!(
                    InvalidData,
                    "a selection holds more steps than an index counts"
                )
            };
            if select::landed(emits, at) {
                frame.land(at).ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "inconsistent frame depth at label {at}"
                    )
                })?;
                emit::landing(&mut sink, at)?;
            }
            select::banked(selected.opcode()?)?;
            select::reached(selected.opcode()?)?;
            let named = select::restored(selected)?;
            let mut body = GpuMachine::<REGISTERS, 1> {
                divergent_branches: self.divergent_branches,
                frame_bytes: self.frame_bytes,
                // Scope is carried separately as checked static text.
                // These unused policy strings allocate no body buffer.
                module_prefix: ::alloc::string::String::new(),
                scope: ::alloc::string::String::new(),
                target: ::alloc::string::String::new(),
                threads: self.threads,
                emitted: 0,
                finalized: false,
                called: [None],
                selected_prefix: Some(&self.module_prefix),
                temporary_labels,
                frame,
                linear: [],
                object: sink.remaining(),
                open: Some(0),
                opened: [Emitted::default()],
                opened_at: 0,
                opened_count: 0,
                atomic_scope: self.atomic_scope,
                fence_scope: self.fence_scope,
                private_count,
                private_slots,
                registers: [0; REGISTERS],
            };
            body.emit(&named)?;
            frame = body.frame;
            temporary_labels = body.temporary_labels;
            private_count = body.private_count;
            private_slots = body.private_slots;
            let written = body.emitted;
            sink.advance(written)?;
        }
        Ok(sink.written())
    }

    #[::wasm_direct_core::tracing::instrument(
        name = "gpu_open",
        level = Level::INFO,
        fields(record = ?record),
        err(Display),
    )]
    #[inline]
    fn open(&mut self, record: u32) -> Result<()> {
        if self.open.is_some() {
            bail!(InvalidInput, "a record opened while one is already open")
        }
        if self.finalized {
            bail!(InvalidInput, "a record opened after the launch entry")
        }
        if self
            .records()
            .iter()
            .any(|emitted| emitted.record == record)
        {
            bail!(InvalidInput, "record {record} is already emitted")
        }
        if self.opened_count == RECORDS {
            bail!(OutOfMemory, "this machine holds no further record")
        }
        self.opened_at = self.emitted;
        self.frame = Frame::new(self.frame_bytes);
        self.temporary_labels = 0;
        self.private_count = 0;
        let held_registers = Self::held_registers();
        let Self {
            emitted,
            object,
            frame_bytes,
            module_prefix,
            target,
            threads,
            ..
        } = self;
        let Some(rest) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::open(
            &mut sink,
            &GpuMachineOptions {
                frame_bytes: *frame_bytes,
                module_prefix,
                target,
                threads: *threads,
            },
            record,
            held_registers,
        )?;
        let Some(after) = emitted.checked_add(sink.written()) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        self.open = Some(record);
        Ok(())
    }

    #[inline]
    fn close(&mut self) -> Result<usize> {
        let Some(record) = self.open else {
            bail!(InvalidInput, "a record closed with none open")
        };
        let Self {
            emitted, object, ..
        } = self;
        let Some(rest) = object.get_mut(*emitted..) else {
            bail!(StorageFull, "the object buffer is already full")
        };
        let mut sink = Sink::new(rest);
        emit::close(&mut sink)?;
        let Some(after) = emitted.checked_add(sink.written()) else {
            bail!(StorageFull, "the object buffer wrapped its own length")
        };
        *emitted = after;
        let Some(bytes) = self.emitted.checked_sub(self.opened_at) else {
            bail!(InvalidInput, "a record closed before it is opened")
        };
        let (Some(bytes_emitted), Some(first)) = (
            u32::try_from_usize(bytes),
            u32::try_from_usize(self.opened_at),
        ) else {
            bail!(
                InvalidInput,
                "a record is emitted past what its table names"
            )
        };
        let Some(slot) = self.opened.get_mut(self.opened_count) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        *slot = Emitted {
            bytes: bytes_emitted,
            first,
            record,
        };
        let Some(opened) = self.opened_count.checked_add(1) else {
            bail!(OutOfMemory, "this machine holds no further record")
        };
        self.opened_count = opened;
        self.open = None;
        Ok(bytes)
    }

    #[inline]
    fn emit_label(&mut self, labeled: Labeled) -> Result<()> {
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.label(labeled.step)?;
        sink.text(":\n")?;
        self.frame.land(labeled.step).ok_or_else(|| {
            error!(
                InvalidInput,
                "inconsistent frame depth at label {}", labeled.step
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_call_foreign(&mut self, called: Called) -> Result<()> {
        bail!(
            Unsupported,
            "this GPU leaves record {} on {:?} uncalled",
            called.record,
            called.machine
        )
    }

    #[inline]
    fn emit_trap(&mut self, trapped: Trapped) -> Result<()> {
        let _ = trapped;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    trap;\n")?;
        self.frame.stop();
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Nop(
        &mut self,
        operands: &::polyasm_format::operands::carried::Nop<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Nop {} = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        Ok(())
    }

    #[inline]
    fn emit_Ret(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ret<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ret {} = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        store_state::<REGISTERS>(&mut sink)?;
        sink.text("    st.param.b64 [answer], %r0;\n    ret;\n")?;
        self.frame.stop();
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Call(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call { record } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a call needs an open record")
        })?;
        let call_slot = self
            .called
            .iter()
            .position(|callee| *callee == Some(record))
            .or_else(|| self.called.iter().position(Option::is_none))
            .ok_or_else(|| {
                error!(OutOfMemory, "the GPU call target table is full")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        store_state::<REGISTERS>(&mut sink)?;
        sink.text("    { .param .b64 %answer; .param .b64 %given; .param .b64 %registers;\n        st.param.b64 [%given], %base;\n        st.param.b64 [%registers], %state;\n        call.uni (%answer), ")?;
        sink.text(self.selected_prefix.unwrap_or(&self.module_prefix))?;
        sink.text("_r")?;
        sink.decimal(u64::from(record))?;
        sink.text(", (%given, %registers);\n        ld.param.b64 %r0, [%answer];\n    }\n")?;
        load_state::<REGISTERS>(&mut sink)?;
        self.emitted += sink.written();
        self.called[call_slot] = Some(record);
        Ok(())
    }

    #[inline]
    fn emit_Call1(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call1<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call1 { record, argument0 } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a call needs an open record")
        })?;
        self.registers
            .get(usize::from(argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call1 names an unavailable argument register"
                )
            })?;
        self.registers.first().ok_or_else(|| {
            error!(InvalidInput, "Call1 needs 1 argument registers")
        })?;
        let call_slot = self
            .called
            .iter()
            .position(|callee| *callee == Some(record))
            .or_else(|| self.called.iter().position(Option::is_none))
            .ok_or_else(|| {
                error!(OutOfMemory, "the GPU call target table is full")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        store_state::<REGISTERS>(&mut sink)?;
        sink.text("    st.u64 [%state+0], ")?;
        sink.register(argument0.register)?;
        sink.text(";\n")?;
        sink.text("    { .param .b64 %answer; .param .b64 %given; .param .b64 %registers;\n        st.param.b64 [%given], %base;\n        st.param.b64 [%registers], %state;\n        call.uni (%answer), ")?;
        sink.text(self.selected_prefix.unwrap_or(&self.module_prefix))?;
        sink.text("_r")?;
        sink.decimal(u64::from(record))?;
        sink.text(", (%given, %registers);\n        ld.param.b64 %r0, [%answer];\n    }\n")?;
        load_state::<REGISTERS>(&mut sink)?;
        self.emitted += sink.written();
        self.called[call_slot] = Some(record);
        Ok(())
    }

    #[inline]
    fn emit_Call2(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call2<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call2 {
            record,
            argument0,
            argument1,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a call needs an open record")
        })?;
        self.registers
            .get(usize::from(argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call2 names an unavailable argument register"
                )
            })?;
        self.registers
            .get(usize::from(argument1.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call2 names an unavailable argument register"
                )
            })?;
        self.registers.get(1).ok_or_else(|| {
            error!(InvalidInput, "Call2 needs 2 argument registers")
        })?;
        let call_slot = self
            .called
            .iter()
            .position(|callee| *callee == Some(record))
            .or_else(|| self.called.iter().position(Option::is_none))
            .ok_or_else(|| {
                error!(OutOfMemory, "the GPU call target table is full")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        store_state::<REGISTERS>(&mut sink)?;
        sink.text("    st.u64 [%state+0], ")?;
        sink.register(argument0.register)?;
        sink.text(";\n")?;
        sink.text("    st.u64 [%state+24], ")?;
        sink.register(argument1.register)?;
        sink.text(";\n")?;
        sink.text("    { .param .b64 %answer; .param .b64 %given; .param .b64 %registers;\n        st.param.b64 [%given], %base;\n        st.param.b64 [%registers], %state;\n        call.uni (%answer), ")?;
        sink.text(self.selected_prefix.unwrap_or(&self.module_prefix))?;
        sink.text("_r")?;
        sink.decimal(u64::from(record))?;
        sink.text(", (%given, %registers);\n        ld.param.b64 %r0, [%answer];\n    }\n")?;
        load_state::<REGISTERS>(&mut sink)?;
        self.emitted += sink.written();
        self.called[call_slot] = Some(record);
        Ok(())
    }

    #[inline]
    fn emit_Call3(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call3<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call3 {
            record,
            argument0,
            argument1,
            argument2,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a call needs an open record")
        })?;
        self.registers
            .get(usize::from(argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call3 names an unavailable argument register"
                )
            })?;
        self.registers
            .get(usize::from(argument1.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call3 names an unavailable argument register"
                )
            })?;
        self.registers
            .get(usize::from(argument2.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call3 names an unavailable argument register"
                )
            })?;
        self.registers.get(2).ok_or_else(|| {
            error!(InvalidInput, "Call3 needs 3 argument registers")
        })?;
        let call_slot = self
            .called
            .iter()
            .position(|callee| *callee == Some(record))
            .or_else(|| self.called.iter().position(Option::is_none))
            .ok_or_else(|| {
                error!(OutOfMemory, "the GPU call target table is full")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        store_state::<REGISTERS>(&mut sink)?;
        sink.text("    st.u64 [%state+0], ")?;
        sink.register(argument0.register)?;
        sink.text(";\n")?;
        sink.text("    st.u64 [%state+24], ")?;
        sink.register(argument1.register)?;
        sink.text(";\n")?;
        sink.text("    st.u64 [%state+48], ")?;
        sink.register(argument2.register)?;
        sink.text(";\n")?;
        sink.text("    { .param .b64 %answer; .param .b64 %given; .param .b64 %registers;\n        st.param.b64 [%given], %base;\n        st.param.b64 [%registers], %state;\n        call.uni (%answer), ")?;
        sink.text(self.selected_prefix.unwrap_or(&self.module_prefix))?;
        sink.text("_r")?;
        sink.decimal(u64::from(record))?;
        sink.text(", (%given, %registers);\n        ld.param.b64 %r0, [%answer];\n    }\n")?;
        load_state::<REGISTERS>(&mut sink)?;
        self.emitted += sink.written();
        self.called[call_slot] = Some(record);
        Ok(())
    }

    #[inline]
    fn emit_Call4(
        &mut self,
        operands: &::polyasm_format::operands::carried::Call4<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Call4 {
            record,
            argument0,
            argument1,
            argument2,
            argument3,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "a call needs an open record")
        })?;
        self.registers
            .get(usize::from(argument0.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call4 names an unavailable argument register"
                )
            })?;
        self.registers
            .get(usize::from(argument1.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call4 names an unavailable argument register"
                )
            })?;
        self.registers
            .get(usize::from(argument2.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call4 names an unavailable argument register"
                )
            })?;
        self.registers
            .get(usize::from(argument3.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Call4 names an unavailable argument register"
                )
            })?;
        self.registers.get(3).ok_or_else(|| {
            error!(InvalidInput, "Call4 needs 4 argument registers")
        })?;
        let call_slot = self
            .called
            .iter()
            .position(|callee| *callee == Some(record))
            .or_else(|| self.called.iter().position(Option::is_none))
            .ok_or_else(|| {
                error!(OutOfMemory, "the GPU call target table is full")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        store_state::<REGISTERS>(&mut sink)?;
        sink.text("    st.u64 [%state+0], ")?;
        sink.register(argument0.register)?;
        sink.text(";\n")?;
        sink.text("    st.u64 [%state+24], ")?;
        sink.register(argument1.register)?;
        sink.text(";\n")?;
        sink.text("    st.u64 [%state+48], ")?;
        sink.register(argument2.register)?;
        sink.text(";\n")?;
        sink.text("    st.u64 [%state+72], ")?;
        sink.register(argument3.register)?;
        sink.text(";\n")?;
        sink.text("    { .param .b64 %answer; .param .b64 %given; .param .b64 %registers;\n        st.param.b64 [%given], %base;\n        st.param.b64 [%registers], %state;\n        call.uni (%answer), ")?;
        sink.text(self.selected_prefix.unwrap_or(&self.module_prefix))?;
        sink.text("_r")?;
        sink.decimal(u64::from(record))?;
        sink.text(", (%given, %registers);\n        ld.param.b64 %r0, [%answer];\n    }\n")?;
        load_state::<REGISTERS>(&mut sink)?;
        self.emitted += sink.written();
        self.called[call_slot] = Some(record);
        Ok(())
    }

    #[inline]
    fn emit_CallIndirect(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirect<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "CallIndirect: a PTX function stays outside the values a guest register holds"
        )
    }

    #[inline]
    fn emit_Jump(
        &mut self,
        operands: &::polyasm_format::operands::carried::Jump<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Jump { target } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    bra.uni ")?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.frame.stop();
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIf(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIf<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIf { condition, target } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(condition.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIf names an unavailable condition register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(condition.register)?;
        sink.text(", ")?;
        sink.text("0")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfNot(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfNot<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfNot { condition, target } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(condition.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfNot names an unavailable condition register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(condition.register)?;
        sink.text(", ")?;
        sink.text("0")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq32 { lhs, rhs, target } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ne.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq64 { lhs, rhs, target } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq32I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq32I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq32I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ne.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq32I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ne.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt32I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt32I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgt32I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.gt.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgt32I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.gt.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq32I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq32I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq32I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgteq32I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ge.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq32I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgteq32I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ge.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult32U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult32U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq32U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq32U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugt32U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.gt.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugt32U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.gt.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq32U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugteq32U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ge.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq32U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugteq32U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ge.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq64I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXeq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXeq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXeq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXeq64I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq64I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXneq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXneq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXneq64I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt64I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslt64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslt64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslt64I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgt64I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.gt.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgt64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgt64I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.gt.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq64I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXslteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXslteq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXslteq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXslteq64I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq64I8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgteq64I8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ge.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXsgteq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64I32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq64I32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXsgteq64I32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ge.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs.cast_signed()))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult64U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXult64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXult64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXult64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXult64U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq64U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXulteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXulteq64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXulteq64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXulteq64U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugt64U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.gt.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugt64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugt64U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.gt.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq64U8 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugteq64U8 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ge.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrIfXugteq64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq64U32 {
            lhs,
            rhs,
            target,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrIfXugteq64U32 names an unavailable lhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ge.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(rhs))?;
        sink.text(";\n    @%p0")?;
        sink.text(
            [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
        )?;
        sink.label(target)?;
        sink.text(";\n")?;
        self.frame.branch(target).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {target}")
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BrTable32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrTable32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrTable32 { index, arms } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BrTable32 names an unavailable index register"
                )
            })?;
        let Some((default, named)) = arms.split_last() else {
            bail!(InvalidInput, "BrTable32 names no arm to reach")
        };
        let default = default.ok_or_else(|| {
            error!(InvalidInput, "BrTable32 has an absent arm")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // One compare and one conditional transfer per named arm, then the
        // last arm for every index the table leaves unnamed.
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for (position, arm) in (0_u64..).zip(named) {
            let target = arm.ok_or_else(|| {
                error!(InvalidInput, "BrTable32 has an absent arm")
            })?;
            sink.text("    setp.eq.u32 %p0, %word, ")?;
            sink.decimal(position)?;
            sink.text(";\n    @%p0")?;
            sink.text(
                [" bra.uni ", " bra "][usize::from(self.divergent_branches)],
            )?;
            sink.label(target)?;
            sink.text(";\n")?;
            self.frame.branch(target).ok_or_else(|| {
                error!(
                    InvalidInput,
                    "inconsistent frame depth at branch {target}"
                )
            })?;
        }
        sink.text("    bra.uni ")?;
        sink.label(default)?;
        sink.text(";\n")?;
        self.frame.branch(default).ok_or_else(|| {
            error!(InvalidInput, "inconsistent frame depth at branch {default}")
        })?;
        self.frame.stop();
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmov { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xmov names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xmov names an unavailable from register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xzero(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xzero<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xzero { into } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xzero names an unavailable into register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xone(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xone<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xone { into } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xone names an unavailable into register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xconst8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst8 { into, immediate } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xconst8 names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.decimal(i64::from(immediate).cast_unsigned())?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xconst16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst16 { into, immediate } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xconst16 names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.decimal(i64::from(immediate).cast_unsigned())?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xconst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst32 { into, immediate } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xconst32 names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.decimal(i64::from(immediate).cast_unsigned())?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xconst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xconst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xconst64 { into, immediate } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xconst64 names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.decimal(immediate.cast_unsigned())?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xadd32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xadd32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    add.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd32U8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd32U8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    add.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd32U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd32U32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd32U32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    add.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xadd64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xadd64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd64U8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd64U8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd64U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd64U32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xadd64U32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmadd32 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.multiply_add::<true>(
            into.register,
            lhs.register,
            rhs.register,
            addend.register,
        )
    }

    #[inline]
    fn emit_Xmadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmadd64 {
            into,
            lhs,
            rhs,
            addend,
        } = *operands;
        self.multiply_add::<false>(
            into.register,
            lhs.register,
            rhs.register,
            addend.register,
        )
    }

    #[inline]
    fn emit_Xsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xsub32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xsub32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    sub.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub32U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub32U8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub32U8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    sub.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsub32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub32U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub32U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub32U32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub32U32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    sub.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xsub64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xsub64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sub.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub64U8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub64U8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub64U8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sub.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsub64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub64U32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub64U32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub64U32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xsub64U32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sub.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XMul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMul32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XMul32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XMul32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XMul32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    mul.lo.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul32S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul32S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    mul.lo.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmul32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul32S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul32S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    mul.lo.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XMul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMul64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMul64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XMul64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XMul64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XMul64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mul.lo.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul64S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul64S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mul.lo.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmul64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmul64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmul64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul64S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xmul64S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mul.lo.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xctz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xctz32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into.register, from.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(InvalidInput, "Xctz32 names an unavailable register")
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // PTX counts leading zeros only, so the word is reversed first; a
        // zero word answers thirty-two either way.
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(
            ";\n    brev.b32 %bits, %word;\n    clz.b32 %bits, %bits;\n",
        )?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xctz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xctz64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xctz64: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xclz32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xclz32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xclz32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xclz32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    clz.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xclz64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xclz64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xclz64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xclz64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xclz64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    clz.b64 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xpopcnt32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xpopcnt32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xpopcnt32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    popc.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xpopcnt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpopcnt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xpopcnt64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xpopcnt64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xpopcnt64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    popc.b64 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xlowbits32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits32U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xlowbits32U6: this GPU lowers no packed shift-count operand layout"
        )
    }

    #[inline]
    fn emit_Xlowbits64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xlowbits64U6<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xlowbits64U6: this GPU lowers no packed shift-count operand layout"
        )
    }

    #[inline]
    fn emit_XaddBrIfXneq32I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq32I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XaddBrIfXneq32I32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_XaddBrIfXneq64I32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XaddBrIfXneq64I32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XaddBrIfXneq64I32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xacc32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xacc32U32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xacc64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xacc64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xacc64U32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xand32U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand32U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xand32U32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xand64U32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xand64U32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xand64U32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xrotl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xrotl32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xrotl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotl64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xrotl64: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xrotr32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xrotr32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xrotr64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xrotr64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xrotr64: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xshl32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshl32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xshl32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xshl32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 %shift, %shift, 31;\n")?;
        sink.text("    shl.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xshr32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr32S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr32S names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr32S names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 %shift, %shift, 31;\n")?;
        sink.text("    shr.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xshr32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr32U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr32U names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr32U names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 %shift, %shift, 31;\n")?;
        sink.text("    shr.u32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xshl64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshl64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xshl64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xshl64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 %shift, %shift, 63;\n")?;
        sink.text("    shl.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xshr64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr64S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr64S names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr64S names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 %shift, %shift, 63;\n")?;
        sink.text("    shr.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xshr64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr64U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr64U names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xshr64U names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 %shift, %shift, 63;\n")?;
        sink.text("    shr.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xshl32U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl32U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl32U6 { into, from, by } =
            *operands;
        self.shift_immediate::<32>(into.register, from.register, by, "shl.b32")
    }

    #[inline]
    fn emit_Xshr32SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32SU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32SU6 { into, from, by } =
            *operands;
        self.shift_immediate::<32>(into.register, from.register, by, "shr.s32")
    }

    #[inline]
    fn emit_Xshr32UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr32UU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr32UU6 { into, from, by } =
            *operands;
        self.shift_immediate::<32>(into.register, from.register, by, "shr.u32")
    }

    #[inline]
    fn emit_Xshl64U6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshl64U6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshl64U6 { into, from, by } =
            *operands;
        self.shift_immediate::<64>(into.register, from.register, by, "shl.b64")
    }

    #[inline]
    fn emit_Xshr64SU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64SU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64SU6 { into, from, by } =
            *operands;
        self.shift_immediate::<64>(into.register, from.register, by, "shr.s64")
    }

    #[inline]
    fn emit_Xshr64UU6(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xshr64UU6<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xshr64UU6 { into, from, by } =
            *operands;
        self.shift_immediate::<64>(into.register, from.register, by, "shr.u64")
    }

    #[inline]
    fn emit_Xneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneg32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xneg32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xneg32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    neg.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneg64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xneg64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xneg64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    neg.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xeq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xeq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xeq64 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xeq64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xeq64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xneq64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xneq64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xneq64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xslt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslt64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslt64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xslt64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xslt64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xslteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslteq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslteq64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslteq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslteq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.s64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xult64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xult64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xult64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xult64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xult64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xulteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xulteq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xulteq64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xulteq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xulteq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.u64 %p0, ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xeq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xeq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xeq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xeq32 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xeq32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xeq32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xneq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xneq32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xneq32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xneq32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.ne.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xslt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslt32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslt32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xslt32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xslt32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xslteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xslteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xslteq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslteq32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslteq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xslteq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.s32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xult32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xult32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xult32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xult32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xult32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Xult32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.lt.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xulteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xulteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xulteq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xulteq32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xulteq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xulteq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.le.u32 %p0, ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgt32 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xslt32(&::polyasm_format::operands::carried::Xslt32 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgteq32 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xslteq32(&::polyasm_format::operands::carried::Xslteq32 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugt32 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xult32(&::polyasm_format::operands::carried::Xult32 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugteq32 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xulteq32(&::polyasm_format::operands::carried::Xulteq32 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgt64 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xslt64(&::polyasm_format::operands::carried::Xslt64 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsgteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsgteq64 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xslteq64(&::polyasm_format::operands::carried::Xslteq64 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugt64 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xult64(&::polyasm_format::operands::carried::Xult64 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_Xugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xugteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xugteq64 { into, lhs, rhs } =
            *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_Xulteq64(&::polyasm_format::operands::carried::Xulteq64 {
            into,
            lhs: rhs,
            rhs: lhs,
        })
    }

    #[inline]
    fn emit_BrIfXsgt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt32 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXslt32(&::polyasm_format::operands::carried::BrIfXslt32 {
            lhs: rhs,
            rhs: lhs,
            target,
        })
    }

    #[inline]
    fn emit_BrIfXsgteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXslteq32(
            &::polyasm_format::operands::carried::BrIfXslteq32 {
                lhs: rhs,
                rhs: lhs,
                target,
            },
        )
    }

    #[inline]
    fn emit_BrIfXugt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt32 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXult32(&::polyasm_format::operands::carried::BrIfXult32 {
            lhs: rhs,
            rhs: lhs,
            target,
        })
    }

    #[inline]
    fn emit_BrIfXugteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq32 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXulteq32(
            &::polyasm_format::operands::carried::BrIfXulteq32 {
                lhs: rhs,
                rhs: lhs,
                target,
            },
        )
    }

    #[inline]
    fn emit_BrIfXsgt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgt64 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXslt64(&::polyasm_format::operands::carried::BrIfXslt64 {
            lhs: rhs,
            rhs: lhs,
            target,
        })
    }

    #[inline]
    fn emit_BrIfXsgteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXsgteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXsgteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXslteq64(
            &::polyasm_format::operands::carried::BrIfXslteq64 {
                lhs: rhs,
                rhs: lhs,
                target,
            },
        )
    }

    #[inline]
    fn emit_BrIfXugt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugt64 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXult64(&::polyasm_format::operands::carried::BrIfXult64 {
            lhs: rhs,
            rhs: lhs,
            target,
        })
    }

    #[inline]
    fn emit_BrIfXugteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BrIfXugteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BrIfXugteq64 {
            lhs,
            rhs,
            target,
        } = *operands;
        // The row is its less-than mirror with the operands exchanged.
        self.emit_BrIfXulteq64(
            &::polyasm_format::operands::carried::BrIfXulteq64 {
                lhs: rhs,
                rhs: lhs,
                target,
            },
        )
    }

    #[inline]
    fn emit_XLoad8U32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32O32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32O32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32O32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32O32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        memory::integer64::<false>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore8O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8O32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u8 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u16 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u32 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        memory::integer64::<true>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32Z names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32Z names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32Z names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32Z names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32Z names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32Z names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32Z {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32Z names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32Z names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        memory::integer64::<false>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore8Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8Z {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8Z names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8Z names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u8 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u16 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u32 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        memory::integer64::<true>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad8U32G32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad8S32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad8S32G32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad16LeU32G32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad16LeS32G32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad32LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad64LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore8G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(Unsupported, "XStore8G32: PTX spells no guarded bound check")
    }

    #[inline]
    fn emit_XStore16LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore16LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore32LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore64LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad8U32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad8U32G32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad8S32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad8S32G32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad16LeU32G32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad16LeS32G32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad32LeG32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad64LeG32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore8G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore8G32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore16LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore16LeG32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore32LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore32LeG32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore64LeG32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeG32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore64LeG32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_PushFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PushFrame {} = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let bytes = 0_u32;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        stack::adjust::<REGISTERS>(&mut sink, "sub", bytes)?;
        self.frame.change(i64::from(bytes)).ok_or_else(|| {
            error!(
                InvalidInput,
                "stack operation exceeds the configured frame bounds"
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_PopFrame(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrame<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PopFrame {} = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let bytes = 0_u32;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        stack::adjust::<REGISTERS>(&mut sink, "add", bytes)?;
        self.frame.change(-i64::from(bytes)).ok_or_else(|| {
            error!(
                InvalidInput,
                "stack operation exceeds the configured frame bounds"
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_PushFrameSave(
        &mut self,
        operands: &::polyasm_format::operands::carried::PushFrameSave<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PushFrameSave {
            extent,
            preserved,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let bytes = extent.map(::core::num::NonZeroU32::get).unwrap_or(0);
        ::polyasm_format::saved::banked(preserved).ok_or_else(|| {
            error!(
                InvalidInput,
                "PushFrameSave promises no preservable register bank"
            )
        })?;
        for bit in (0..u32::BITS).filter(|bit| preserved & (1_u32 << bit) != 0)
        {
            let register =
                ::polyasm_format::saved::named(bit).ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "PushFrameSave promises an invalid register"
                    )
                })?;
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "PushFrameSave promises an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        stack::bank::<REGISTERS, false>(&mut sink, preserved)?;
        stack::adjust::<REGISTERS>(&mut sink, "sub", bytes)?;
        self.frame.change(i64::from(bytes)).ok_or_else(|| {
            error!(
                InvalidInput,
                "stack operation exceeds the configured frame bounds"
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_PopFrameRestore(
        &mut self,
        operands: &::polyasm_format::operands::carried::PopFrameRestore<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::PopFrameRestore {
            extent,
            preserved,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let bytes = extent.map(::core::num::NonZeroU32::get).unwrap_or(0);
        ::polyasm_format::saved::banked(preserved).ok_or_else(|| {
            error!(
                InvalidInput,
                "PopFrameRestore promises no preservable register bank"
            )
        })?;
        for bit in (0..u32::BITS).filter(|bit| preserved & (1_u32 << bit) != 0)
        {
            let register =
                ::polyasm_format::saved::named(bit).ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "PopFrameRestore promises an invalid register"
                    )
                })?;
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "PopFrameRestore promises an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        stack::adjust::<REGISTERS>(&mut sink, "add", bytes)?;
        stack::bank::<REGISTERS, true>(&mut sink, preserved)?;
        self.frame.change(-i64::from(bytes)).ok_or_else(|| {
            error!(
                InvalidInput,
                "stack operation exceeds the configured frame bounds"
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_StackAlloc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackAlloc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::StackAlloc32 { word } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let bytes = word;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        stack::adjust::<REGISTERS>(&mut sink, "sub", bytes)?;
        self.frame.change(i64::from(bytes)).ok_or_else(|| {
            error!(
                InvalidInput,
                "stack operation exceeds the configured frame bounds"
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_StackFree32(
        &mut self,
        operands: &::polyasm_format::operands::carried::StackFree32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::StackFree32 { word } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let bytes = word;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        stack::adjust::<REGISTERS>(&mut sink, "add", bytes)?;
        self.frame.change(-i64::from(bytes)).ok_or_else(|| {
            error!(
                InvalidInput,
                "stack operation exceeds the configured frame bounds"
            )
        })?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Zext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Zext8 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Zext8 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Zext8 names an unavailable from register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", 255")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Zext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Zext16 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Zext16 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Zext16 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", 65535")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Zext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Zext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Zext32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Zext32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Zext32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", 4294967295")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Sext8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Sext8 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Sext8 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Sext8 names an unavailable from register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.s64.s8 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Sext16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Sext16 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Sext16 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Sext16 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.s64.s16 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Sext32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Sext32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Sext32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Sext32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Sext32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XAbs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XAbs32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_XAbs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XAbs64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XAbs64: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_XDiv32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv32S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv32S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv32S names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv32S names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%shift")?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    div.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XDiv64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv64S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv64S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv64S names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv64S names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(rhs.register)?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    div.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XDiv32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv32U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv32U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv32U names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv32U names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%shift")?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    div.u32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XDiv64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XDiv64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XDiv64U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv64U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv64U names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XDiv64U names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(rhs.register)?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    div.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XRem32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem32S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem32S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem32S names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem32S names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%shift")?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    rem.s32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XRem64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem64S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem64S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem64S names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem64S names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(rhs.register)?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    rem.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XRem32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem32U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem32U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem32U names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem32U names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, ")?;
        sink.text("%shift")?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    rem.u32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XRem64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRem64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRem64U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem64U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem64U names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XRem64U names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.u64 %p0, ")?;
        sink.register(rhs.register)?;
        sink.text(", 0;\n    @%p0 trap;\n")?;
        sink.text("    rem.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBand32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBand32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBand32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBand32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBand32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xband32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband32S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband32S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xband32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband32S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband32S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    and.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBand64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBand64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBand64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBand64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBand64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBand64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xband64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband64S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband64S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xband64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xband64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xband64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband64S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xband64S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBor32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBor32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XBor32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XBor32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    or.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor32S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor32S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    or.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor32S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor32S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    or.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBor64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBor64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XBor64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "XBor64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    or.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor64S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor64S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    or.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor64S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbor64S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    or.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBxor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBxor32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBxor32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBxor32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBxor32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        sink.text("    xor.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.text("%shift")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor32S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor32S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor32S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    xor.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbxor32S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor32S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor32S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor32S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor32S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    xor.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBxor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBxor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBxor64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBxor64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBxor64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBxor64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    xor.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S8(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor64S8 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor64S8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor64S8 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    xor.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xbxor64S32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbxor64S32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xbxor64S32 {
            into,
            from,
            immediate,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor64S32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Xbxor64S32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    xor.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(immediate.cast_signed()))?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBnot32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBnot32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBnot32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBnot32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    not.b32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XBnot64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XBnot64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XBnot64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBnot64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XBnot64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    not.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmin32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmin32U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into.register, lhs.register, rhs.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xmin32U names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n    cvt.u32.u64 %bits, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    min.u32 %word, %word, %bits;\n    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %word;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmin32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xmin32S: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xmax32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmax32U { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into.register, lhs.register, rhs.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xmax32U names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(lhs.register)?;
        sink.text(";\n    cvt.u32.u64 %bits, ")?;
        sink.register(rhs.register)?;
        sink.text(";\n    max.u32 %word, %word, %bits;\n    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %word;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmax32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xmax32S: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xmin64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xmin64U: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xmin64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmin64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmin64S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into.register, lhs.register, rhs.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xmin64S names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    min.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xmax64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xmax64U: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xmax64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xmax64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xmax64S { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into.register, lhs.register, rhs.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xmax64S names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    max.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(lhs.register)?;
        sink.text(", ")?;
        sink.register(rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSelect32 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.select_integer::<true>(
            into.register,
            condition.register,
            if_true.register,
            if_false.register,
        )
    }

    #[inline]
    fn emit_XSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSelect64 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.select_integer::<false>(
            into.register,
            condition.register,
            if_true.register,
            if_false.register,
        )
    }

    #[inline]
    fn emit_Trap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Trap<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Trap { site: _ } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    trap;\n")?;
        self.frame.stop();
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_CallIndirectHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::CallIndirectHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this GPU has no generic indirect-host-call ABI"
        )
    }

    #[inline]
    fn emit_Xpcadd(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xpcadd<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xpcadd { into, address } =
            *operands;
        // Loads add the launch's linear-memory base. Keep the resolved
        // guest address unsigned here, including its upper bit.
        self.emit_Xconst64(&::polyasm_format::operands::carried::Xconst64 {
            into,
            immediate: i64::from(address),
        })
    }

    #[inline]
    fn emit_XmovFp(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovFp<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XmovFp { into } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XmovFp names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.u64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        stack::pointer::<REGISTERS>(&mut sink)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XmovLr(
        &mut self,
        operands: &::polyasm_format::operands::carried::XmovLr<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XmovLr: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_XSpill64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XSpill64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XSpill64 { slot, value } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "private storage names an unavailable register"
                )
            })?;
        let position = self.private_slots[..self.private_count]
            .iter()
            .position(|held| *held == slot)
            .unwrap_or(self.private_count);
        self.private_slots.get(position).ok_or_else(|| {
            error!(OutOfMemory, "this invocation exceeds 128 private slots")
        })?;
        let offset = u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private storage offset exceeds PTX")
        })? * 8;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    st.local.u64 [private_values+")?;
        sink.decimal(offset)?;
        sink.text("], ")?;
        sink.register(value.register)?;
        sink.text(";\n    setp.eq.u32 %private_valid")?;
        sink.decimal(u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private validity index exceeds PTX")
        })?)?;
        sink.text(", 0, 0;\n")?;
        self.emitted += sink.written();
        self.private_slots[position] = slot;
        self.private_count = self.private_count.max(position + 1);
        Ok(())
    }

    #[inline]
    fn emit_XRestore64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XRestore64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XRestore64 { slot, answer } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(answer.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "private storage names an unavailable register"
                )
            })?;
        let position = self.private_slots[..self.private_count]
            .iter()
            .position(|held| *held == slot)
            .unwrap_or(self.private_count);
        self.private_slots.get(position).ok_or_else(|| {
            error!(OutOfMemory, "this invocation exceeds 128 private slots")
        })?;
        let offset = u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private storage offset exceeds PTX")
        })? * 8;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    @!%private_valid")?;
        sink.decimal(u64::try_from(position).map_err(|_| {
            error!(OutOfMemory, "private validity index exceeds PTX")
        })?)?;
        sink.text(" trap;\n    ld.local.u64 ")?;
        sink.register(answer.register)?;
        sink.text(", [private_values+")?;
        sink.decimal(offset)?;
        sink.text("];\n")?;
        self.emitted += sink.written();
        self.private_slots[position] = slot;
        self.private_count = self.private_count.max(position + 1);
        Ok(())
    }

    #[inline]
    fn emit_Bswap16(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap16<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap16 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable destination"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable source"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(
            ";\n    prmt.b32 %bits, %word, 0, 0x4401;\n    cvt.u64.u32 ",
        )?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable destination"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable source"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(from.register)?;
        sink.text(
            ";\n    prmt.b32 %bits, %word, 0, 0x0123;\n    cvt.u64.u32 ",
        )?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Bswap64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Bswap64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Bswap64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable destination"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "byte reversal names an unavailable source"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.b64 {%word, %bits}, ")?;
        sink.register(from.register)?;
        sink.text(";\n    prmt.b32 %word, %word, 0, 0x0123;\n    prmt.b32 %bits, %bits, 0, 0x0123;\n    mov.b64 ")?;
        sink.register(into.register)?;
        sink.text(", {%bits, %word};\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xadd32UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd32UoverflowTrap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xadd32UoverflowTrap: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xadd64UoverflowTrap(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd64UoverflowTrap<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xadd64UoverflowTrap: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_XMulHi64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMulHi64S { into, lhs, rhs } =
            *operands;
        self.multiply_high::<true>(into.register, lhs.register, rhs.register)
    }

    #[inline]
    fn emit_XMulHi64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::XMulHi64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XMulHi64U { into, lhs, rhs } =
            *operands;
        self.multiply_high::<false>(into.register, lhs.register, rhs.register)
    }

    #[inline]
    fn emit_Xbmask32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xbmask32: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xbmask64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xbmask64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xbmask64: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_XLoad16BeU32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeU32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16BeU32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16BeU32O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16BeU32O32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XLoad16BeU32O32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_XLoad16BeS32O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16BeS32O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16BeS32O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16BeS32O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16BeS32O32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XLoad16BeS32O32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_XLoad32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XLoad32BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_XLoad64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XLoad64BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_XStore16BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XStore16BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_XStore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XStore32BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_XStore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XStore64BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_Fload32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "Fload32BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_Fload64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "Fload64BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_Fstore32BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "Fstore32BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_Fstore64BeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64BeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64BeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64BeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64BeO32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "Fstore64BeO32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_Fload32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.f32 ")?;
        sink.float(crate::float::Width::Single, value.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.f64 ")?;
        sink.float(crate::float::Width::Double, value.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    st.global.f32 [%addr], ")?;
        sink.float(crate::float::Width::Single, value.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeO32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeO32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeO32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    st.global.f64 [%addr], ")?;
        sink.float(crate::float::Width::Double, value.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.f32 ")?;
        sink.float(crate::float::Width::Single, value.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.f64 ")?;
        sink.float(crate::float::Width::Double, value.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    st.global.f32 [%addr], ")?;
        sink.float(crate::float::Width::Single, value.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    st.global.f64 [%addr], ")?;
        sink.float(crate::float::Width::Double, value.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.f32 ")?;
        sink.float(crate::float::Width::Single, value.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fload64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.f64 ")?;
        sink.float(crate::float::Width::Double, value.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fstore32LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    st.global.f32 [%addr], ")?;
        sink.float(crate::float::Width::Single, value.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fstore64LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeZ<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeZ {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeZ names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeZ names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    st.global.f64 [%addr], ")?;
        sink.float(crate::float::Width::Double, value.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fload32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload32LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "Fload32LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_Fload64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fload64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fload64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fload64LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "Fload64LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_Fstore32LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore32LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore32LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore32LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "Fstore32LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_Fstore64LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fstore64LeG32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fstore64LeG32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeG32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeG32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeG32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fstore64LeG32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "Fstore64LeG32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_VLoad128O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128O32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad128O32: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_Vstore128LeO32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeO32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Vstore128LeO32: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VLoad128Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128Z<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad128Z names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_Vstore128LeZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Vstore128LeZ: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VLoad128G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad128G32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad128G32: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_Vstore128LeG32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vstore128LeG32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Vstore128LeG32: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_Fmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmov<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmov { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fmov names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fmov names an unavailable from register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        sink.text("    mov.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Vmov(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vmov<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Vmov names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_BitcastIntFromFloat32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat32<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastIntFromFloat32 {
            into,
            from,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastIntFromFloat32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastIntFromFloat32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.b32 %bits, ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BitcastIntFromFloat64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastIntFromFloat64<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastIntFromFloat64 {
            into,
            from,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastIntFromFloat64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastIntFromFloat64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.b64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt32<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastFloatFromInt32 {
            into,
            from,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastFloatFromInt32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastFloatFromInt32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(from.register)?;
        sink.text(";\n    mov.b32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_BitcastFloatFromInt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::BitcastFloatFromInt64<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::BitcastFloatFromInt64 {
            into,
            from,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastFloatFromInt64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "BitcastFloatFromInt64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.b64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_FConst32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FConst32 { into, value } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FConst32 names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", 0f")?;
        sink.hexadecimal(u64::from(value), 8)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_FConst64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FConst64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FConst64 { into, immediate } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FConst64 names an unavailable into register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mov.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", 0d")?;
        sink.hexadecimal(immediate.cast_unsigned(), 16)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Feq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Feq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Feq32 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Feq32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Feq32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.f32 %p0, ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fneq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fneq32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fneq32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fneq32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.neu.f32 %p0, ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Flt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flt32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Flt32 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Flt32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Flt32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.f32 %p0, ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Flteq32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flteq32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Flteq32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Flteq32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Flteq32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.f32 %p0, ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Feq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Feq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Feq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Feq64 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Feq64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Feq64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.eq.f64 %p0, ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fneq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fneq64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fneq64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fneq64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.neu.f64 %p0, ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Flt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flt64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Flt64 names an unavailable into register")
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Flt64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Flt64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.lt.f64 %p0, ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Flteq64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Flteq64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Flteq64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Flteq64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Flteq64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Flteq64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.le.f64 %p0, ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n    selp.u64 ")?;
        sink.register(into.register)?;
        sink.text(", 1, 0, %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_FSelect32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FSelect32 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(condition.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect32 names an unavailable condition register"
                )
            })?;
        self.registers
            .get(usize::from(if_true.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect32 names an unavailable if_true register"
                )
            })?;
        self.registers
            .get(usize::from(if_false.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect32 names an unavailable if_false register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(condition.register)?;
        sink.text(", 0;\n    selp.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, if_true.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, if_false.register)?;
        sink.text(", %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_FSelect64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FSelect64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FSelect64 {
            into,
            condition,
            if_true,
            if_false,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(condition.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect64 names an unavailable condition register"
                )
            })?;
        self.registers
            .get(usize::from(if_true.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect64 names an unavailable if_true register"
                )
            })?;
        self.registers
            .get(usize::from(if_false.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FSelect64 names an unavailable if_false register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    setp.ne.u64 %p0, ")?;
        sink.register(condition.register)?;
        sink.text(", 0;\n    selp.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, if_true.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, if_false.register)?;
        sink.text(", %p0;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F32FromF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromF64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromF64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromF64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromF64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rn.f32.f64 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F64FromF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromF32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromF32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromF32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromF32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.f64.f32 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX32S { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX32S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX32S names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.rn.f32.s32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F32FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX32U { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX32U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX32U names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.rn.f32.u32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX64S { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX64S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX64S names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rn.f32.s64 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F32FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F32FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F32FromX64U { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX64U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F32FromX64U names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rn.f32.u64 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX32S { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX32S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX32S names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.rn.f64.s32 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F64FromX32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX32U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX32U { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX32U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX32U names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.rn.f64.u32 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64S<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX64S { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX64S names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX64S names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rn.f64.s64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_F64FromX64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::F64FromX64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::F64FromX64U { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX64U names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "F64FromX64U names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rn.f64.u64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.register(from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X32FromF32S: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X32FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X32FromF32U: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X32FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X32FromF64S: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X32FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X32FromF64U: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X64FromF32S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X64FromF32S: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X64FromF32U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X64FromF32U: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X64FromF64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X64FromF64S: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X64FromF64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64U<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "X64FromF64U: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_X32FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF32SSat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF32SSat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF32SSat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.s32.f32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X32FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF32USat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF32USat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF32USat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.u32.f32 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF64SSat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF64SSat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF64SSat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.s32.f64 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X32FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X32FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X32FromF64USat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF64USat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X32FromF64USat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.u32.f64 ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF32SSat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF32SSat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF32SSat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.s64.f32 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X64FromF32USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF32USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF32USat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF32USat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF32USat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.u64.f32 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64SSat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64SSat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF64SSat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF64SSat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF64SSat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.s64.f64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_X64FromF64USat(
        &mut self,
        operands: &::polyasm_format::operands::carried::X64FromF64USat<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::X64FromF64USat { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF64USat names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "X64FromF64USat names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.sat.u64.f64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_FCopySign32(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FCopySign32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FCopySign32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FCopySign32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FCopySign32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    copysign.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_FCopySign64(
        &mut self,
        operands: &::polyasm_format::operands::carried::FCopySign64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::FCopySign64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FCopySign64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FCopySign64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "FCopySign64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    copysign.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fadd32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fadd32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fadd32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fadd32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fadd32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fsub32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsub32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fsub32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fsub32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fsub32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sub.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fmul32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmul32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmul32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fmul32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fmul32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mul.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fdiv32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fdiv32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fdiv32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fdiv32 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fdiv32 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    div.rn.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmaximum32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmaximum32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmaximum32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmaximum32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    max.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fminimum32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fminimum32 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fminimum32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fminimum32 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fminimum32 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    min.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ftrunc32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ftrunc32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ftrunc32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.f32.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Ffloor32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ffloor32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ffloor32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ffloor32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rmi.f32.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fceil32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fceil32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fceil32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fceil32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rpi.f32.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fnearest32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fnearest32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fnearest32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fnearest32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rni.f32.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsqrt32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fsqrt32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fsqrt32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sqrt.rn.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fexp32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fexp32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fexp32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [into.register, from.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Fexp32 requires an available float register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mul.rn.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(", 0f3FB8AA3B;\n    ex2.approx.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fneg32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneg32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fneg32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fneg32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    neg.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fabs32(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fabs32 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fabs32 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fabs32 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    abs.f32 ")?;
        sink.float(crate::float::Width::Single, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Single, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fadd64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fadd64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fadd64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fadd64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fadd64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fadd64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fsub64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsub64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsub64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fsub64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fsub64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fsub64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sub.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fmul64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmul64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmul64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmul64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fmul64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fmul64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    mul.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fdiv64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fdiv64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fdiv64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fdiv64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fdiv64 names an unavailable lhs register")
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(InvalidInput, "Fdiv64 names an unavailable rhs register")
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    div.rn.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fmaximum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fmaximum64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fmaximum64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmaximum64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmaximum64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fmaximum64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    max.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fminimum64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fminimum64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fminimum64 { into, lhs, rhs } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fminimum64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(lhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fminimum64 names an unavailable lhs register"
                )
            })?;
        self.registers
            .get(usize::from(rhs.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fminimum64 names an unavailable rhs register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    min.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, lhs.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, rhs.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Ftrunc64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ftrunc64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ftrunc64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ftrunc64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ftrunc64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rzi.f64.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Ffloor64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Ffloor64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Ffloor64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ffloor64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Ffloor64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rmi.f64.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fceil64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fceil64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fceil64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fceil64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fceil64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rpi.f64.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fnearest64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fnearest64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fnearest64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fnearest64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fnearest64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.rni.f64.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fsqrt64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fsqrt64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fsqrt64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fsqrt64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fsqrt64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    sqrt.rn.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fneg64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fneg64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fneg64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fneg64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fneg64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    neg.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Fabs64(
        &mut self,
        operands: &::polyasm_format::operands::carried::Fabs64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Fabs64 { into, from } =
            *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fabs64 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(from.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "Fabs64 names an unavailable from register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    abs.f64 ")?;
        sink.float(crate::float::Width::Double, into.register)?;
        sink.text(", ")?;
        sink.float(crate::float::Width::Double, from.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Vconst128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Vconst128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Vconst128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VLoad8x8SZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8SZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad8x8SZ names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VLoad8x8UZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad8x8UZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad8x8UZ names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VLoad16x4LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad16x4LeSZ: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VLoad16x4LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad16x4LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad16x4LeUZ: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VLoad32x2LeSZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeSZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad32x2LeSZ: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VLoad32x2LeUZ(
        &mut self,
        operands: &::polyasm_format::operands::carried::VLoad32x2LeUZ<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VLoad32x2LeUZ: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_XExtractV8x16(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV8x16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XExtractV8x16 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_XExtractV16x8(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV16x8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XExtractV16x8 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_XExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XExtractV32x4 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_XExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::XExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "XExtractV64x2 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_FExtractV32x4(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV32x4<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "FExtractV32x4 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_FExtractV64x2(
        &mut self,
        operands: &::polyasm_format::operands::carried::FExtractV64x2<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "FExtractV64x2 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VInsertX8(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VInsertX8: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VInsertX16(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX16<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VInsertX16: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VInsertX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VInsertX32: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VInsertX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertX64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VInsertX64: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VInsertF32(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF32<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VInsertF32: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_VInsertF64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VInsertF64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VInsertF64: this GPU has no native spelling with the required float or vector semantics"
        )
    }

    #[inline]
    fn emit_VShuffle(
        &mut self,
        operands: &::polyasm_format::operands::carried::VShuffle<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VShuffle names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_Xadd128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xadd128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xadd128 {
            into_low,
            into_high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [
            into_low.register,
            into_high.register,
            lhs_low.register,
            lhs_high.register,
            rhs_low.register,
            rhs_high.register,
        ] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xadd128 names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // Both halves land in scoped registers first, because either
        // destination names at times a source the other half still reads.
        sink.text("    {\n    .reg .b64 %wide_low, %wide_high;\n")?;
        for (operation, left, right) in [
            ("    add.cc.u64 %wide_low, ", lhs_low, rhs_low),
            ("    addc.u64 %wide_high, ", lhs_high, rhs_high),
        ] {
            sink.text(operation)?;
            sink.register(left.register)?;
            sink.text(", ")?;
            sink.register(right.register)?;
            sink.text(";\n")?;
        }
        for (into, wide) in [(into_low, "%wide_low"), (into_high, "%wide_high")]
        {
            sink.text("    mov.u64 ")?;
            sink.register(into.register)?;
            sink.text(", ")?;
            sink.text(wide)?;
            sink.text(";\n")?;
        }
        sink.text("    }\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xsub128(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xsub128<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xsub128 {
            into_low,
            into_high,
            lhs_low,
            lhs_high,
            rhs_low,
            rhs_high,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [
            into_low.register,
            into_high.register,
            lhs_low.register,
            lhs_high.register,
            rhs_low.register,
            rhs_high.register,
        ] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xsub128 names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // Both halves land in scoped registers first, because either
        // destination names at times a source the other half still reads.
        sink.text("    {\n    .reg .b64 %wide_low, %wide_high;\n")?;
        for (operation, left, right) in [
            ("    sub.cc.u64 %wide_low, ", lhs_low, rhs_low),
            ("    subc.u64 %wide_high, ", lhs_high, rhs_high),
        ] {
            sink.text(operation)?;
            sink.register(left.register)?;
            sink.text(", ")?;
            sink.register(right.register)?;
            sink.text(";\n")?;
        }
        for (into, wide) in [(into_low, "%wide_low"), (into_high, "%wide_high")]
        {
            sink.text("    mov.u64 ")?;
            sink.register(into.register)?;
            sink.text(", ")?;
            sink.text(wide)?;
            sink.text(";\n")?;
        }
        sink.text("    }\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_Xwidemul64S(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64S<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "Xwidemul64S: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_Xwidemul64U(
        &mut self,
        operands: &::polyasm_format::operands::carried::Xwidemul64U<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::Xwidemul64U {
            into_low,
            into_high,
            lhs,
            rhs,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [
            into_low.register,
            into_high.register,
            lhs.register,
            rhs.register,
        ] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "Xwidemul64U names an unavailable register"
                    )
                })?;
        }
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // Both halves land in scoped registers first, because either
        // destination names at times a factor the other half still reads.
        sink.text("    {\n    .reg .b64 %wide_low, %wide_high;\n")?;
        for operation in
            ["    mul.lo.u64 %wide_low, ", "    mul.hi.u64 %wide_high, "]
        {
            sink.text(operation)?;
            sink.register(lhs.register)?;
            sink.text(", ")?;
            sink.register(rhs.register)?;
            sink.text(";\n")?;
        }
        for (into, wide) in [(into_low, "%wide_low"), (into_high, "%wide_high")]
        {
            sink.text("    mov.u64 ")?;
            sink.register(into.register)?;
            sink.text(", ")?;
            sink.text(wide)?;
            sink.text(";\n")?;
        }
        sink.text("    }\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI8 {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI8 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI16Little {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI16Little names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI16Big {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI16Big names an unavailable base register"
                )
            })?;
        let _ = (into, base, displacement);
        bail!(
            Unsupported,
            "AtomicLoadI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicLoadI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI32Little {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI32Little names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI32Big {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI32Big names an unavailable base register"
                )
            })?;
        let _ = (into, base, displacement);
        bail!(
            Unsupported,
            "AtomicLoadI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicLoadI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI64Little {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI64Little names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr];\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicLoadI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicLoadI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicLoadI64Big {
            into,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicLoadI64Big names an unavailable base register"
                )
            })?;
        let _ = (into, base, displacement);
        bail!(
            Unsupported,
            "AtomicLoadI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicStoreI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI8 {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI8 names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u8 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI16Little {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI16Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u16 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI16Big {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI16Big names an unavailable operand register"
                )
            })?;
        let _ = (base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicStoreI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicStoreI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI32Little {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI32Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u32 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI32Big {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI32Big names an unavailable operand register"
                )
            })?;
        let _ = (base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicStoreI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicStoreI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI64Little {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI64Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    st.global.u64 [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicStoreI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicStoreI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicStoreI64Big {
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicStoreI64Big names an unavailable operand register"
                )
            })?;
        let _ = (base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicStoreI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI8<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicCompareAndSwapI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicCompareAndSwapI8 names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI8 names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI16Little { into, base, operand, displacement } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI16Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI16Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI16Little names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI16Big names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI16Big names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI16Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI32Little { into, base, operand, displacement } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI32Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI32Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI32Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(into.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".cas.b32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%bits")?;
        sink.text(", ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI32Big names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI32Big names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI32Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI64Little { into, base, operand, displacement } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI64Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI64Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI64Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".cas.b64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicCompareAndSwapI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicCompareAndSwapI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI64Big names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI64Big names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicCompareAndSwapI64Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicCompareAndSwapI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicAddI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAddI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicAddI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI16Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAddI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicAddI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAddI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicAddI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI32Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".add.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAddI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicAddI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI64Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".add.u64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicAddI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAddI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAddI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAddI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAddI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSubI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSubI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicSubI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI16Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSubI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicSubI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSubI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSubI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI32Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    neg.s32 %word, %word;\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".add.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSubI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSubI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI64Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    neg.s64 ")?;
        sink.register(into.register)?;
        sink.text(", ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".add.u64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(into.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicSubI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSubI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSubI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSubI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSubI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicAndI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAndI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicAndI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI16Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAndI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicAndI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAndI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicAndI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI32Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".and.b32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAndI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicAndI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI64Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".and.b64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicAndI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicAndI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicAndI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicAndI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicAndI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicNandI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicNandI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI16Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicNandI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicNandI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI32Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI32Little: PTX has no native NAND atomic"
        )
    }

    #[inline]
    fn emit_AtomicNandI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicNandI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI64Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI64Little: PTX has no native NAND atomic"
        )
    }

    #[inline]
    fn emit_AtomicNandI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicNandI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicNandI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicNandI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicNandI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicOrI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicOrI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicOrI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI16Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicOrI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicOrI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicOrI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicOrI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI32Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".or.b32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicOrI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicOrI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI64Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".or.b64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicOrI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicOrI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicOrI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicOrI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicOrI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicXorI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicXorI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicXorI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI16Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI16Little names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicXorI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicXorI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI16Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicXorI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicXorI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI32Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI32Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".xor.b32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI32Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicXorI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicXorI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI64Little names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI64Little names an unavailable operand register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".xor.b64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicXorI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicXorI64Big<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicXorI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicXorI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicXorI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicExchangeI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI16Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI16Little names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicExchangeI16Little names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicExchangeI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI16Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI16Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicExchangeI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI32Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI32Little names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicExchangeI32Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".exch.b32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI32Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI32Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicExchangeI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicExchangeI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Little<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI64Little names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI64Little names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicExchangeI64Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".exch.b64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicExchangeI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicExchangeI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicExchangeI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI64Big names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicExchangeI64Big names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicExchangeI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMinI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI16Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI16Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI16Little names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMinI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI16Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI16Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMinI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI32Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI32Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI32Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".min.s32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI32Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI32Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMinI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI64Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI64Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI64Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".min.s64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMinI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMinI64Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMinI64Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMinI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMaxI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI16Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI16Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI16Little names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMaxI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI16Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI16Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMaxI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI32Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI32Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI32Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".max.s32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI32Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI32Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMaxI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI64Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI64Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI64Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".max.s64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicSignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicSignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicSignedMaxI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicSignedMaxI64Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicSignedMaxI64Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicSignedMaxI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMinI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI16Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI16Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI16Little names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMinI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI16Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI16Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMinI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI32Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI32Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI32Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".min.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI32Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI32Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMinI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI64Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI64Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI64Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".min.u64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMinI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMinI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMinI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMinI64Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMinI64Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMinI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI8(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI8<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI8 {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI8 names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI8 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(operand.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI8 names an unavailable operand register"
                )
            })?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI8: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI16Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI16Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI16Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI16Little names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI16Little: PTX sm_70 has no subword read-modify-write atomic"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI16Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI16Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI16Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI16Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI16Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI16Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI32Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI32Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI32Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI32Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".max.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr], ")?;
        sink.text("%word")?;
        sink.text(";\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(into.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI32Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI32Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI32Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI32Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI32Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI32Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Little(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI64Little {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers.get(usize::from(into.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI64Little names an unavailable into register"))?;
        self.registers.get(usize::from(base.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI64Little names an unavailable base register"))?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI64Little names an unavailable operand register"))?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    atom.global.")?;
        sink.text(self.atomic_scope)?;
        sink.text(".max.u64 ")?;
        sink.register(into.register)?;
        sink.text(", [%addr], ")?;
        sink.register(operand.register)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_AtomicUnsignedMaxI64Big(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big<
            '_,
        >,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicUnsignedMaxI64Big {
            into,
            base,
            operand,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(into.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI64Big names an unavailable into register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "AtomicUnsignedMaxI64Big names an unavailable base register"
                )
            })?;
        self.registers.get(usize::from(operand.register.number())).ok_or_else(|| error!(InvalidInput, "AtomicUnsignedMaxI64Big names an unavailable operand register"))?;
        let _ = (into, base, operand, displacement);
        bail!(
            Unsupported,
            "AtomicUnsignedMaxI64Big: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_AtomicFence(
        &mut self,
        operands: &::polyasm_format::operands::carried::AtomicFence<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::AtomicFence {} = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    membar.")?;
        sink.text(self.fence_scope)?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_VectorSplat8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorSplat8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorLoadX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorLoadX128: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorStoreX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorStoreX128: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareEq8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorAndX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorAndX128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorOrX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorOrX128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorBitmask8X128: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorSwizzle8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftLeft8X128: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftRightUnsigned8X128: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftRightSigned8X128: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShuffle8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorCompareSlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareSlt8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorCompareSlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareSlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareSlteq8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorCompareUlt8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlt8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareUlt8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorCompareUlteq8X128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareUlteq8X128<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareUlteq8X128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorSplat8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorSplat8X256 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorLoadX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorLoadX256: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorStoreX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorStoreX256: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareEq8X256 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorAndX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorAndX256 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorOrX256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorOrX256 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorBitmask8X256: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorSwizzle8X256 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X256<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftLeft8X256: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftRightUnsigned8X256: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftRightSigned8X256: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X256(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X256<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShuffle8X256 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorSplat8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSplat8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorSplat8X512 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorLoadX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorLoadX512: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorStoreX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorStoreX512: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorCompareEq8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorCompareEq8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorCompareEq8X512 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorAndX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorAndX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorAndX512 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorOrX512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorOrX512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorOrX512 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorBitmask8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorBitmask8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorBitmask8X512: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorSwizzle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorSwizzle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorSwizzle8X512 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorShiftLeft8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftLeft8X512<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftLeft8X512: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShiftRightUnsigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightUnsigned8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftRightUnsigned8X512: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShiftRightSigned8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShiftRightSigned8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShiftRightSigned8X512: this GPU writes no vector register file"
        )
    }

    #[inline]
    fn emit_VectorShuffle8X512(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorShuffle8X512<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorShuffle8X512 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_VectorLoadX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX128O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorLoadX128O64: this GPU writes zero vector register files"
        )
    }

    #[inline]
    fn emit_VectorStoreX128O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX128O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorStoreX128O64: this GPU writes zero vector register files"
        )
    }

    #[inline]
    fn emit_VectorLoadX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX256O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorLoadX256O64: this GPU writes zero vector register files"
        )
    }

    #[inline]
    fn emit_VectorStoreX256O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX256O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorStoreX256O64: this GPU writes zero vector register files"
        )
    }

    #[inline]
    fn emit_VectorLoadX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorLoadX512O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorLoadX512O64: this GPU writes zero vector register files"
        )
    }

    #[inline]
    fn emit_VectorStoreX512O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorStoreX512O64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorStoreX512O64: this GPU writes zero vector register files"
        )
    }

    #[inline]
    fn emit_XLoad8U32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32O64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32O64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.u8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32O64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32O64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.s8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32O64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32O64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.u16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32O64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32O64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.s16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    ld.global.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        memory::integer64::<false>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore8O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8O64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8O64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u8 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u16 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u32 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeO64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeO64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeO64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeO64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeO64 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    add.s64 %addr, ")?;
        sink.register(base.register)?;
        sink.text(", ")?;
        sink.signed(i64::from(displacement))?;
        sink.text(";\n    add.u64 %addr, %base, %addr;\n")?;
        memory::integer64::<true>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32G64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad8U32G64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad8S32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32G64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad8S32G64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32G64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad16LeU32G64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32G64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad16LeS32G64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeG64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad32LeG64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeG64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad64LeG64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore8G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8G64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(Unsupported, "XStore8G64: PTX spells no guarded bound check")
    }

    #[inline]
    fn emit_XStore16LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeG64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore16LeG64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore32LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeG64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore32LeG64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XStore64LeG64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeG64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeG64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeG64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XStore64LeG64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64O32 names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64Z(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64Z<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64Z {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64Z names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64Z names an unavailable base register"
                )
            })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    setp.eq.u32 %p0, %word, 0;\n    @%p0 trap;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64G32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64G32 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad32LeS64G32: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G32Bne(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G32Bne<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64G32Bne {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32Bne names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32Bne names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32Bne names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G32Bne names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad32LeS64G32Bne: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64O64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64O64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64O64 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64O64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64O64 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XLoad32LeS64O64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64G64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64G64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64G64 {
            value,
            memory,
            bound,
            address,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(memory.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G64 names an unavailable memory register"
                )
            })?;
        self.registers
            .get(usize::from(bound.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G64 names an unavailable bound register"
                )
            })?;
        self.registers
            .get(usize::from(address.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64G64 names an unavailable address register"
                )
            })?;
        let _ = (value, memory, bound, address, displacement);
        bail!(
            Unsupported,
            "XLoad32LeS64G64: PTX spells no guarded bound check"
        )
    }

    #[inline]
    fn emit_XLoad32BeS64O32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32BeS64O32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32BeS64O32 {
            value,
            base,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32BeS64O32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32BeS64O32 names an unavailable base register"
                )
            })?;
        let _ = (value, base, displacement);
        bail!(
            Unsupported,
            "XLoad32BeS64O32: PTX has no big-endian memory access"
        )
    }

    #[inline]
    fn emit_VectorXorX128(
        &mut self,
        operands: &::polyasm_format::operands::carried::VectorXorX128<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "VectorXorX128 names the vector file, and this machine writes none, which is why its capabilities answer that it has none"
        )
    }

    #[inline]
    fn emit_XLoad8U32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32X32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32X32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32X32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8S32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32X32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32X32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32X32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s8 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeU32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32X32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32X32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32X32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad16LeS32X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32X32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32X32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32X32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s16 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeX32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeX32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeX32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.u32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.u64.u32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeX32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeX32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeX32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        memory::integer64::<false>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad32LeS64X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64X32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64X32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64X32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    ld.global.s32 ")?;
        sink.text("%bits")?;
        sink.text(", [%addr];\n")?;
        sink.text("    cvt.s64.s32 ")?;
        sink.register(value.register)?;
        sink.text(", %bits;\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore8X32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8X32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8X32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8X32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8X32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u8 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore16LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeX32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeX32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeX32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u16 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore32LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeX32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeX32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeX32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        sink.text("    cvt.u32.u64 %bits, ")?;
        sink.register(value.register)?;
        sink.text(";\n")?;
        sink.text("    st.global.u32 [%addr], ")?;
        sink.text("%bits")?;
        sink.text(";\n")?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XStore64LeX32(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX32<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeX32 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeX32 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeX32 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeX32 names an unavailable index register"
                )
            })?;
        indexed_scale(scale)?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    cvt.u32.u64 %word, ")?;
        sink.register(base.register)?;
        sink.text(";\n")?;
        sink.text("    cvt.u32.u64 %shift, ")?;
        sink.register(index.register)?;
        sink.text(";\n")?;
        for scale in ::core::iter::once(scale).take(usize::from(scale != 0)) {
            sink.text("    shl.b32 %shift, %shift, ")?;
            sink.decimal(u64::from(scale))?;
            sink.text(";\n")?;
        }
        sink.text("    add.u32 %word, %word, %shift;\n")?;
        for displacement in ::core::iter::once(displacement)
            .take(usize::from(displacement != 0))
        {
            sink.text("    add.s32 %word, %word, ")?;
            sink.signed(i64::from(displacement))?;
            sink.text(";\n")?;
        }
        sink.text(
            "    cvt.u64.u32 %addr, %word;\n    add.u64 %addr, %base, %addr;\n",
        )?;
        memory::integer64::<true>(
            &mut sink,
            value.register,
            &mut self.temporary_labels,
        )?;
        self.emitted += sink.written();
        Ok(())
    }

    #[inline]
    fn emit_XLoad8U32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8U32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8U32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32X64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32X64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8U32X64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad8U32X64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad8S32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad8S32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad8S32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32X64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32X64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad8S32X64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad8S32X64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad16LeU32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeU32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeU32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32X64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32X64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeU32X64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad16LeU32X64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad16LeS32X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad16LeS32X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad16LeS32X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32X64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32X64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad16LeS32X64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad16LeS32X64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeX64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeX64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeX64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad32LeX64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad64LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeX64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeX64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad64LeX64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad64LeX64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XLoad32LeS64X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XLoad32LeS64X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XLoad32LeS64X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64X64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64X64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XLoad32LeS64X64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XLoad32LeS64X64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XStore8X64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore8X64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore8X64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8X64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8X64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore8X64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XStore8X64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XStore16LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore16LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore16LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeX64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeX64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore16LeX64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XStore16LeX64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XStore32LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore32LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore32LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeX64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeX64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore32LeX64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XStore32LeX64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_XStore64LeX64(
        &mut self,
        operands: &::polyasm_format::operands::carried::XStore64LeX64<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::XStore64LeX64 {
            value,
            base,
            index,
            scale,
            displacement,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        self.registers
            .get(usize::from(value.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeX64 names an unavailable value register"
                )
            })?;
        self.registers
            .get(usize::from(base.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeX64 names an unavailable base register"
                )
            })?;
        self.registers
            .get(usize::from(index.register.number()))
            .ok_or_else(|| {
                error!(
                    InvalidInput,
                    "XStore64LeX64 names an unavailable index register"
                )
            })?;
        let _ = (value, base, index, scale, displacement);
        bail!(
            Unsupported,
            "XStore64LeX64: this module only forms 32-bit guest addresses"
        )
    }

    #[inline]
    fn emit_MemoryCopy(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryCopy {
            destination,
            source,
            count,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [destination.register, source.register, count.register]
        {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(InvalidInput, "copy names an unavailable register")
                })?;
        }
        let label = self.temporary_labels;
        let next_label = label.checked_add(1).ok_or_else(|| {
            error!(InvalidInput, "the internal PTX label range is exhausted")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    {\n    .reg .b64 %copy_source, %copy_destination, %copy_count;\n    .reg .b32 %copy_byte;\n    .reg .pred %copy_done;\n")?;
        for (name, register) in [
            ("%copy_source", source.register),
            ("%copy_destination", destination.register),
        ] {
            sink.text("    add.u64 ")?;
            sink.text(name)?;
            sink.text(", %base, ")?;
            sink.register(register)?;
            sink.text(";\n")?;
        }
        sink.text("    mov.u64 %copy_count, ")?;
        sink.register(count.register)?;
        sink.text(";\n$copy_loop_")?;
        sink.decimal(label)?;
        sink.text(":\n    setp.eq.u64 %copy_done, %copy_count, 0;\n    @%copy_done bra $copy_end_")?;
        sink.decimal(label)?;
        sink.text(";\n    ld.global.u8 %copy_byte, [%copy_source];\n    st.global.u8 [%copy_destination], %copy_byte;\n    add.u64 %copy_source, %copy_source, 1;\n    add.u64 %copy_destination, %copy_destination, 1;\n    sub.u64 %copy_count, %copy_count, 1;\n    bra $copy_loop_")?;
        sink.decimal(label)?;
        sink.text(";\n$copy_end_")?;
        sink.decimal(label)?;
        sink.text(":\n    }\n")?;
        self.emitted += sink.written();
        self.temporary_labels = next_label;
        Ok(())
    }

    #[inline]
    fn emit_MemoryMove(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryMove<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryMove {
            destination,
            source,
            count,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [destination.register, source.register, count.register]
        {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(InvalidInput, "move names an unavailable register")
                })?;
        }
        let label = self.temporary_labels;
        let next_label = label.checked_add(1).ok_or_else(|| {
            error!(InvalidInput, "the internal PTX label range is exhausted")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // A destination above its source walks down from the last byte, so an
        // overlapping run reads every byte before it is written.
        sink.text("    {\n    .reg .b64 %move_source, %move_destination, %move_count;\n    .reg .b32 %move_byte;\n    .reg .pred %move_done;\n")?;
        for (name, register) in [
            ("%move_source", source.register),
            ("%move_destination", destination.register),
        ] {
            sink.text("    add.u64 ")?;
            sink.text(name)?;
            sink.text(", %base, ")?;
            sink.register(register)?;
            sink.text(";\n")?;
        }
        sink.text("    mov.u64 %move_count, ")?;
        sink.register(count.register)?;
        sink.text(";\n    setp.gt.u64 %move_done, ")?;
        sink.register(destination.register)?;
        sink.text(", ")?;
        sink.register(source.register)?;
        sink.text(";\n    @%move_done bra $move_down_")?;
        sink.decimal(label)?;
        sink.text(";\n$move_up_")?;
        sink.decimal(label)?;
        sink.text(":\n    setp.eq.u64 %move_done, %move_count, 0;\n    @%move_done bra $move_end_")?;
        sink.decimal(label)?;
        sink.text(";\n    ld.global.u8 %move_byte, [%move_source];\n    st.global.u8 [%move_destination], %move_byte;\n    add.u64 %move_source, %move_source, 1;\n    add.u64 %move_destination, %move_destination, 1;\n    sub.u64 %move_count, %move_count, 1;\n    bra $move_up_")?;
        sink.decimal(label)?;
        sink.text(";\n$move_down_")?;
        sink.decimal(label)?;
        sink.text(":\n    add.u64 %move_source, %move_source, %move_count;\n    add.u64 %move_destination, %move_destination, %move_count;\n$move_back_")?;
        sink.decimal(label)?;
        sink.text(":\n    setp.eq.u64 %move_done, %move_count, 0;\n    @%move_done bra $move_end_")?;
        sink.decimal(label)?;
        sink.text(";\n    sub.u64 %move_source, %move_source, 1;\n    sub.u64 %move_destination, %move_destination, 1;\n    ld.global.u8 %move_byte, [%move_source];\n    st.global.u8 [%move_destination], %move_byte;\n    sub.u64 %move_count, %move_count, 1;\n    bra $move_back_")?;
        sink.decimal(label)?;
        sink.text(";\n$move_end_")?;
        sink.decimal(label)?;
        sink.text(":\n    }\n")?;
        self.emitted += sink.written();
        self.temporary_labels = next_label;
        Ok(())
    }

    #[inline]
    fn emit_MemorySet(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemorySet<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemorySet {
            destination,
            fill,
            count,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in [destination.register, fill.register, count.register] {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(InvalidInput, "fill names an unavailable register")
                })?;
        }
        let label = self.temporary_labels;
        let next_label = label.checked_add(1).ok_or_else(|| {
            error!(InvalidInput, "the internal PTX label range is exhausted")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        sink.text("    {\n    .reg .b64 %fill_destination, %fill_count;\n    .reg .b32 %fill_byte;\n    .reg .pred %fill_done;\n    add.u64 %fill_destination, %base, ")?;
        sink.register(destination.register)?;
        sink.text(";\n    mov.u64 %fill_count, ")?;
        sink.register(count.register)?;
        sink.text(";\n    cvt.u32.u64 %fill_byte, ")?;
        sink.register(fill.register)?;
        sink.text(";\n$fill_loop_")?;
        sink.decimal(label)?;
        sink.text(":\n    setp.eq.u64 %fill_done, %fill_count, 0;\n    @%fill_done bra $fill_end_")?;
        sink.decimal(label)?;
        sink.text(";\n    st.global.u8 [%fill_destination], %fill_byte;\n    add.u64 %fill_destination, %fill_destination, 1;\n    sub.u64 %fill_count, %fill_count, 1;\n    bra $fill_loop_")?;
        sink.decimal(label)?;
        sink.text(";\n$fill_end_")?;
        sink.decimal(label)?;
        sink.text(":\n    }\n")?;
        self.emitted += sink.written();
        self.temporary_labels = next_label;
        Ok(())
    }

    #[inline]
    fn emit_MemoryCompare(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCompare<'_>,
    ) -> Result<()> {
        let ::polyasm_format::operands::carried::MemoryCompare {
            answer,
            lhs,
            rhs,
            count,
        } = *operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        for register in
            [answer.register, lhs.register, rhs.register, count.register]
        {
            self.registers
                .get(usize::from(register.number()))
                .ok_or_else(|| {
                    error!(
                        InvalidInput,
                        "compare names an unavailable register"
                    )
                })?;
        }
        let label = self.temporary_labels;
        let next_label = label.checked_add(1).ok_or_else(|| {
            error!(InvalidInput, "the internal PTX label range is exhausted")
        })?;
        let mut sink =
            Sink::new(self.object.get_mut(self.emitted..).ok_or_else(
                || error!(StorageFull, "the PTX buffer is full"),
            )?);
        // The answer is the sign of the first differing byte pair: minus one,
        // zero or one, written once every input register has been read.
        sink.text("    {\n    .reg .b64 %compare_left, %compare_right, %compare_count, %compare_answer;\n    .reg .b32 %compare_one, %compare_other;\n    .reg .pred %compare_done;\n")?;
        for (name, register) in [
            ("%compare_left", lhs.register),
            ("%compare_right", rhs.register),
        ] {
            sink.text("    add.u64 ")?;
            sink.text(name)?;
            sink.text(", %base, ")?;
            sink.register(register)?;
            sink.text(";\n")?;
        }
        sink.text("    mov.u64 %compare_count, ")?;
        sink.register(count.register)?;
        sink.text(";\n    mov.u64 %compare_answer, 0;\n$compare_loop_")?;
        sink.decimal(label)?;
        sink.text(":\n    setp.eq.u64 %compare_done, %compare_count, 0;\n    @%compare_done bra $compare_end_")?;
        sink.decimal(label)?;
        sink.text(";\n    ld.global.u8 %compare_one, [%compare_left];\n    ld.global.u8 %compare_other, [%compare_right];\n    setp.ne.u32 %compare_done, %compare_one, %compare_other;\n    @%compare_done bra $compare_differ_")?;
        sink.decimal(label)?;
        sink.text(";\n    add.u64 %compare_left, %compare_left, 1;\n    add.u64 %compare_right, %compare_right, 1;\n    sub.u64 %compare_count, %compare_count, 1;\n    bra $compare_loop_")?;
        sink.decimal(label)?;
        sink.text(";\n$compare_differ_")?;
        sink.decimal(label)?;
        sink.text(":\n    setp.lt.u32 %compare_done, %compare_one, %compare_other;\n    selp.s64 %compare_answer, -1, 1, %compare_done;\n$compare_end_")?;
        sink.decimal(label)?;
        sink.text(":\n    mov.u64 ")?;
        sink.register(answer.register)?;
        sink.text(", %compare_answer;\n    }\n")?;
        self.emitted += sink.written();
        self.temporary_labels = next_label;
        Ok(())
    }

    #[inline]
    fn emit_MemoryCopy8(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy8<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "MemoryCopy8: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_MemoryCopy64(
        &mut self,
        operands: &::polyasm_format::operands::carried::MemoryCopy64<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "MemoryCopy64: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_DataAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::DataAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "DataAddress: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_FunctionAddress(
        &mut self,
        operands: &::polyasm_format::operands::carried::FunctionAddress<'_>,
    ) -> Result<()> {
        let _ = operands;
        self.open.ok_or_else(|| {
            error!(InvalidInput, "an instruction needs an open record")
        })?;
        bail!(
            Unsupported,
            "FunctionAddress: this GPU has no native spelling for this opcode"
        )
    }

    #[inline]
    fn emit_EpipeRunHost(
        &mut self,
        operands: &::polyasm_format::operands::carried::EpipeRunHost<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this GPU has no host-owned ePipe execution ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkRead(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkRead<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU has no runtime work-read ABI")
    }

    #[inline]
    fn emit_RuntimeWorkAbort(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkAbort<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU has no runtime work-abort ABI")
    }

    #[inline]
    fn emit_RuntimeWorkWake(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWake<'_>,
    ) -> Result<()> {
        let _ = operands;
        bail!(
            Unsupported,
            "this GPU has no targeted runtime work-wake ABI"
        )
    }

    #[inline]
    fn emit_RuntimeWorkWakeCurrent(
        &mut self,
        operands: &::polyasm_format::operands::carried::RuntimeWorkWakeCurrent<
            '_,
        >,
    ) -> Result<()> {
        let _ = operands;
        bail!(Unsupported, "this GPU has no current runtime work-wake ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Abs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeAbs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad8Ind<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad16BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketMacLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketMacLoad32BeInd<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Abs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Abs<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeAbs(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeAbs<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad8Ind(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad8Ind<
            '_,
        >,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad16BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad16BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketNetworkLoad32BeInd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketNetworkLoad32BeInd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataStart(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataStart<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataEnd(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataEnd<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }

    #[inline]
    fn emit_PacketDataRange(
        &mut self,
        _operands: &::polyasm_format::operands::carried::PacketDataRange<'_>,
    ) -> Result<()> {
        bail!(Unsupported, "this GPU has no packet-context ABI")
    }
}

/// This machine walks the program it is handed, and nothing else here reads
/// one.
impl<P: Program + ?Sized, const REGISTERS: usize, const RECORDS: usize>
    Machine<P> for GpuMachine<'_, REGISTERS, RECORDS>
{
    /// One selected step per step, because a selection carries names.
    ///
    /// Exact rather than generous: [`Emitter::select`] answers one emit for
    /// one step whatever PTX then spells it as, so a caller that lends this
    /// lends neither too little nor room that goes unwritten. How many
    /// *instructions* those emits become is a different number entirely, and
    /// it is [`Emitter::finish`] that answers it, in bytes of text, once the
    /// whole selection is in hand.
    #[inline]
    fn upper_bound(&self, bounding: Bounding<'_, P>) -> usize {
        let Bounding { program, record } = bounding;
        program.length(record).to_usize()
    }
}

/// Writes every guest register into the `%state` array.
///
/// Each guest register owns a [`STATE_CELL_BYTES`] cell there holding its
/// integer word, its single-precision view and its double-precision view, so
/// a callee reads the caller's whole file through one pointer.
fn store_state<const REGISTERS: usize>(sink: &mut Sink<'_>) -> Result<()> {
    for index in (0_u64..).take(REGISTERS) {
        for (prefix, kind, offset) in STATE_VIEWS {
            sink.text("    st.")?;
            sink.text(kind)?;
            sink.text(" [%state+")?;
            sink.decimal(index * STATE_CELL_BYTES + offset)?;
            sink.text("], ")?;
            sink.text(prefix)?;
            sink.decimal(index)?;
            sink.text(";\n")?;
        }
    }
    Ok(())
}

/// Reads every guest register back out of the `%state` array that
/// [`store_state`] fills.
fn load_state<const REGISTERS: usize>(sink: &mut Sink<'_>) -> Result<()> {
    for index in (0_u64..).take(REGISTERS) {
        for (prefix, kind, offset) in STATE_VIEWS {
            sink.text("    ld.")?;
            sink.text(kind)?;
            sink.text(" ")?;
            sink.text(prefix)?;
            sink.decimal(index)?;
            sink.text(", [%state+")?;
            sink.decimal(index * STATE_CELL_BYTES + offset)?;
            sink.text("];\n")?;
        }
    }
    Ok(())
}

/// Stops with an error at an index scale a 32-bit indexed address exceeds.
///
/// The address is a `.u32` word, so its index shifts by less than its
/// thirty-two bits.
#[inline]
fn indexed_scale(scale: u8) -> Result<()> {
    if scale >= 32 {
        bail!(
            Unsupported,
            "a 32-bit indexed address shifts by less than 32"
        )
    }
    Ok(())
}
