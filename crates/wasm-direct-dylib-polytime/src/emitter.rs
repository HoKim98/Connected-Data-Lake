//! Which lowering a `.poly` becomes a shared object through.
//!
//! `polytime-machine-host` carries the lowering a guest is emitted by, built
//! on `polytime-core` and `polyasm-format` alone.
//!
//! The switch stands because the question it asks is a run-time one. A second
//! lowering beside this one is selected here without rebuilding anything, so
//! two measurements differ in the route taken alone: the harness, the profile
//! and every crate below stay the same.

use core::fmt;

use ::polytime_core::plugin::{Guard, Stop, Stopped};
use ::wasm_direct_core::{error::bail, result::Result};

use crate::consts::DEFAULT_EMITTER;

/// Which lowering emits the shared object one `.poly` is compiled into.
///
/// A closed set, so the command line reads exactly the spellings a lowering
/// implements, before a guest is half compiled.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
pub enum Emitter {
    /// the host machine's own emission
    MachineHost,
}

impl Default for Emitter {
    /// Answers [`DEFAULT_EMITTER`], so which route is the default is stated
    /// in one place and read everywhere else.
    #[inline]
    fn default() -> Self {
        DEFAULT_EMITTER
    }
}

impl fmt::Display for Emitter {
    /// Writes the word the command line accepts for this emitter.
    ///
    /// The same spelling `clap` derives, so a help text, an environment
    /// variable and a message all name the route identically.
    #[inline]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl Emitter {
    /// The word this emitter is asked for by.
    ///
    /// Written out rather than derived from the variant, because it is the
    /// public spelling of a command-line value: the flag a benchmark script
    /// sets keeps its spelling whatever the variant is named.
    #[inline]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MachineHost => "machine-host",
        }
    }
}

/// Answers the most directives any one record of a program takes.
///
/// What the trial emission has to be lent. A record the machine could spell
/// but is lent too little room for is stopped for the wrong reason, and a
/// per-record byte budget is exactly that: records differ by two orders of
/// magnitude in how many steps they carry, so a figure generous for the
/// median turned away every body above it. Directives are the unit code size
/// scales with, and the walk counts them before anything is written.
///
/// A body the walk stops contributes nothing, because nothing is ever
/// emitted for it. Its stop is dropped here and reported by the walk that
/// follows, so a record that fails is counted once rather than twice.
///
/// One call site is left pending per directive at most, so this is also the
/// exact bound on the pending table one record needs, and that table takes no
/// budget of its own.
fn widest_record(
    bodies: &::polytime_backend_jit::analysis::Bodies,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> usize {
    use ::wasm_direct_core::primitive::ShortPrimitive;

    let mut counting = ::polytime_backend_jit::Counting {
        capabilities: ::polytime_core::capability::Capabilities::NATIVE,
        ..::polytime_backend_jit::Counting::default()
    };
    let mut scratch = ::alloc::vec::Vec::new();
    for body in bodies.bodies() {
        if ::polytime_backend_jit::walk::direct(
            ::polytime_backend_jit::walk::Directing {
                bodies,
                body,
                plugin: &(),
                machine: &mut counting,
                scratch: &mut scratch,
                placed: &[],
                here: usize::from(::polytime_core::consts::DEFAULT_MACHINE),
                forwarding: shape.forward_register_cells,
                widening: shape.widen_forwarded_cells,
                turning: shape.turn_forwarded_comparisons,
                ending: shape.spread_at_an_ending,
            },
        )
        .is_err()
        {
            continue;
        }
    }
    counting.widest.to_usize()
}

/// Every record's one reason for being stopped.
///
/// The first stop each record reported is its cause, so the tally below
/// counts causes, apart from the opcodes a stopped record merely contains.
///
/// It admits everything it is asked about, so every stop it is told of is
/// the walk's own.
#[derive(Debug, Default)]
struct Causes {
    seen: ::core::cell::RefCell<::alloc::vec::Vec<(u32, u32, Stop)>>,
}

impl Causes {
    /// Answers the cause one record is stopped for.
    fn of(&self, record: u32) -> Option<(u32, Stop)> {
        let seen = self.seen.try_borrow().ok()?;
        seen.iter()
            .find(|(held, _, _)| *held == record)
            .map(|(_, pc, fault)| (*pc, *fault))
    }
}

impl Guard for Causes {
    /// Answers the identity, because this check establishes nothing.
    ///
    /// It admits every question it is asked and only writes down what it is
    /// told, so the role it fills is the one a chain has when it is
    /// assembled from nothing.
    fn name(&self) -> ::polyasm_format::plugin::Role {
        ::polyasm_format::plugin::Role::Noop
    }

    /// Keeps the first stop each record reported.
    ///
    /// The first, because the walk stops at the first step it fails to direct
    /// and reaches nothing after it. A borrow already held drops the stop
    /// rather than trapping, and this guard runs one call at a time, so the
    /// borrow is free whenever it is asked for.
    fn stopped(&self, halt: Stopped) -> Result<()> {
        let Stopped { site, stop: fault } = halt;
        if let Ok(mut seen) = self.seen.try_borrow_mut()
            && !seen.iter().any(|(held, _, _)| *held == site.function)
        {
            seen.push((site.function, site.pc, fault));
        }
        Ok(())
    }
}

/// Answers the opcode one record's step at one program counter is spelled as.
///
/// The opcode itself, because a person reads a tally for which spelling to
/// answer next, and the opcode name says it directly.
fn spelled_at(
    bodies: &::polytime_backend_jit::analysis::Bodies,
    record: u32,
    pc: u32,
) -> Option<::polyasm_format::executable::Opcode> {
    let body = bodies.bodies().iter().find(|body| body.record == record)?;
    bodies
        .steps()
        .get(::polytime_backend_jit::analysis::Bodies::range(body))?
        .iter()
        .find(|step| step.pc == pc)
        .map(|step| step.opcode)
}

/// One `.poly` file read the whole way down to what an object needs.
///
/// Two things, because emission needs both. The records a walk directs are
/// [`Self::program`]; which of them a run is entered at is [`Self::lifecycle`],
/// and no record table says that, the work table does, and it is published
/// beside the executable section rather than inside it.
pub(crate) struct Linked {
    /// The initialized linear-memory image.
    pub(crate) data: ::alloc::vec::Vec<u8>,
    /// The work table, naming the record behind each lifecycle role.
    pub(crate) lifecycle: ::polyasm_format::work::Table,
    /// The compiler-visible name of every record, by record.
    ///
    /// The linker keeps a body's name beside its bytes, and this carries the
    /// pair past the decode that drops the bodies. It is where a work's
    /// namespace and name are read from: the identity in the table above is a
    /// one-way hash of the two, and the manifest beside it carries whatever
    /// the guest declared about the work.
    pub(crate) names: ::alloc::vec::Vec<(u32, ::alloc::string::String)>,
    /// The width every guest address of this image is spelled at.
    pub(crate) pointer_width: ::polyasm_format::syscall::PointerWidth,
    /// Every record, linked and decoded.
    pub(crate) program: ::polytime_core::portable::decode::Program,
}

/// Reads and relocates the image once, leaving instruction decoding to the
/// consumer that needs it. Native emission shapes the original container
/// separately so it can retain relocation ordinals; decoding the linked
/// instructions there would duplicate that full body walk.
fn linked_image(
    bytes: &[u8],
    heap_end: Option<u64>,
) -> ::wasm_direct_core::result::Result<
    ::polytime_core::portable::link::LinkedImage,
> {
    let ::polytime_core::portable::container::ExecutableContainer {
        header,
        sections,
    } = crate::core_host::map_result(
        ::polytime_core::portable::container::decode(bytes),
    )?;
    crate::core_host::map_result(::polytime_core::portable::link::link(
        ::polytime_core::portable::link::Linkable {
            sections: &sections,
            header,
            heap_end,
        },
    ))
}

pub(crate) fn pointer_width(
    bytes: &[u8],
) -> ::wasm_direct_core::result::Result<::polyasm_format::syscall::PointerWidth>
{
    let container =
        crate::map_result(::polytime_core::portable::container::decode(bytes))?;
    crate::core_host::map_result(
        ::polytime_core::portable::link::pointer_width(&container.sections),
    )
}

/// Reads one `.poly` file the whole way down to the records a walk directs.
///
/// Four steps and no shortcut, which is the path `polytime-machine-polyasm`'s
/// own load tests assert: the envelope, the section table, the linker and the
/// instruction decoder. The envelope and the section table are read by
/// `polytime-artifact`, because a toolchain artifact carries its source
/// records ahead of the section table and that crate is the one reader in
/// this tree that resolves both layouts; the linker and the decoder are read
/// straight from `polytime-portable`.
///
/// The two steps that are missing are the ones that matter. Decoding the
/// executable section alone answers an image whose relocations are unapplied,
/// whose bodies are still per-record byte strings and whose calls name a
/// relocation target where a program counter belongs, so a walk over it
/// reaches
/// nothing a real guest calls. `link` applies the relocations and lays the
/// bodies out at the program counters they run at, and `decode` turns those
/// into the record table a walk indexes. Re-enveloping the container and
/// stopping at the executable section, which is what stood here, could read
/// only an image that had no calls at all.
pub(crate) fn linked_program(
    bytes: &[u8],
    heap_end: Option<u64>,
) -> ::wasm_direct_core::result::Result<Linked> {
    let linked = self::linked_image(bytes, heap_end)?;
    let data = linked.data;
    let pointer_width = linked.pointer_width;
    let Some(lifecycle) = linked.lifecycle else {
        bail!(
            InvalidData,
            "the image publishes no work table, so nothing names the record \
             a lifecycle role is entered at"
        )
    };
    let names = linked
        .functions
        .iter()
        .map(|function| (function.record, function.name.clone()))
        .collect();
    let program = crate::core_host::map_result(
        ::polytime_core::portable::decode::decode(&linked.functions),
    )?;
    Ok(Linked {
        data,
        lifecycle,
        names,
        pointer_width,
        program,
    })
}

/// Emits one `.poly` through `polytime-machine-host`'s own lowering.
///
/// The policy is `polytime-backend-aot`'s (every record is opened before any is
/// entered), and the passes and the classifier are `polytime-analysis`' and
/// `polytime-backend-jit`'s, so the route this is compared against differs in
/// the machine each directive is handed to alone.
///
/// The walk is spelled here rather than reached through
/// [`::polytime_backend_aot::Backend::reach_ir`] for two reasons a
/// measurement depends on. Here the whole program is shaped once, where that
/// method shapes it once per record. And here a record that stays unlowered
/// is counted and the walk goes on, so what this answers is *how much of a
/// real guest this machine can emit*, the question the second path settles.
///
/// Each record is directed up to three times, and the first two runs make the
/// answer say *which half* is missing. The classifier is exercised against
/// [`::polytime_backend_jit::Counting`], which issues zero instructions and
/// admits every directive, so a record that fails there failed in the walk's
/// own vocabulary: every [`::polytime_backend_jit::walk::Shape`] passes that
/// step by. A record that survives that and fails against a real machine over
/// throwaway buffers failed in the machine: the shape exists and this silicon
/// lacks the instruction for it. A record that survived both is the one
/// directed into the machine whose code is kept, because a directive that
/// fails leaves the record it is emitting half written and open.
///
/// The trial's landings, its waiting jumps and its unwritten entries are
/// emptied before every body for that same reason, so every body lands on
/// steps of its own record and the room the trial holds serves kept bodies
/// alone.
///
/// The opcode tallies are the live opcodes of the records that failed, less
/// every opcode some record did lower, counted by how many stopped records
/// carry each one and ordered by that count. A record stops for one reason
/// and carries many opcodes, so a tally names candidates rather than
/// culprits; what is exact is which half stopped and how many records each
/// half cost, and the ordering is what says which candidate to spell next.
///
/// What the machine answers is instructions and a record table, and what a run
/// loads is a shared object, so the last step is [`crate::object::write`]: the
/// bodies become one section with a symbol per record, every call site the
/// machine left open becomes a relocation, the five lifecycle roles become
/// entry points, and a record no body is emitted for is bound to a stop
/// rather than left dangling. Nothing here calls the machine's own `link`,
/// because a distance written into one buffer is the answer for a caller that
/// keeps the buffer and this one hands it to a linker.
pub(crate) fn compile_shared_object(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> ::wasm_direct_core::result::Result<()> {
    compile_with_offloads(poly, out, shape, &[])
}

#[cfg(not(target_arch = "arm"))]
pub(crate) fn compile_with_offloads(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
    offloads: &[crate::object::OffloadBinding],
) -> ::wasm_direct_core::result::Result<()> {
    use ::alloc::{vec, vec::Vec};

    use ::polytime_backend_aot::{
        AheadOfTime, Capabilities, JitBackend, options::AotBackendOptions,
    };
    use ::polytime_backend_jit::analysis::{Metrics, shape as shape_container};
    use ::polytime_backend_jit::options::JitOptions;
    use ::polytime_backend_jit::walk::Directing;
    use ::polytime_backend_jit::walk::direct;
    use ::wasm_direct_core::primitive::Primitive;

    use ::polytime_machine_host::{
        NativeDataBindings, NativeMachine, NativeMachineInput, Waiting,
        native::Pending, options::NativeMachineOptions,
    };

    use crate::{
        consts::{
            MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE,
            MACHINE_HOST_CODE_BYTES_PER_RECORD,
            MACHINE_HOST_PENDING_ENTRIES_PER_RECORD, MACHINE_HOST_REGISTERS,
        },
        object::Placement,
    };

    let bytes = ::std::fs::read(poly)?;
    let width = self::pointer_width(&bytes)?;
    let linked = self::linked_image(
        &bytes,
        ::polytime_machine_host::portable::memory::stack_base_for(width),
    )?;
    let data_placements = linked.data_placements;
    let pointer_width = linked.pointer_width;
    let Some(lifecycle) = linked.lifecycle else {
        bail!(
            InvalidData,
            "the image publishes no work table, so nothing names the record \
             a lifecycle role is entered at"
        )
    };
    let backend = AheadOfTime::new(
        JitBackend {
            options: JitOptions {
                shape: *shape,
                ..JitOptions::default()
            },
            ..JitBackend::default()
        },
        AotBackendOptions::default(),
    );
    let options = backend.jit().options();
    let mut metrics = Metrics::default();
    // The container retains the original relocation ordinals. A decoded
    // linked operand already holds an address, so the container is what names
    // a data record.
    let bodies = shape_container(&bytes, &options.shape, &mut metrics)?;
    let function_placements: Vec<_> = bodies
        .bodies()
        .iter()
        .map(|body| (body.record, body.pc))
        .collect();
    let records = bodies.bodies().len();
    let progress = ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some();
    if progress {
        ::wasm_direct_core::tracing::info!(
            "Polytime AOT shaped records={records}"
        );
    }
    let lent = records.max(1);

    let native = NativeMachineOptions::default();
    let widest = self::widest_record(&bodies, &options.shape).max(1);
    let mut trial_code =
        vec![0_u8; widest * MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE];
    let mut trial_landings: Vec<Option<usize>> = vec![None; widest];
    let mut trial_transfers: Vec<Option<Waiting>> = vec![None; widest];
    let mut trial_pending: Vec<Option<Pending>> = vec![None; widest];
    let mut trial_linear = Vec::new();
    let mut trial_file = vec![0_u64; MACHINE_HOST_REGISTERS];

    let mut code = vec![0_u8; lent * MACHINE_HOST_CODE_BYTES_PER_RECORD];
    let mut landings: Vec<Option<usize>> = vec![None; widest];
    let mut transfers: Vec<Option<Waiting>> = vec![None; widest];
    let mut pending: Vec<Option<Pending>> =
        vec![None; lent * MACHINE_HOST_PENDING_ENTRIES_PER_RECORD];
    let mut linear = Vec::new();
    let mut file = vec![0_u64; MACHINE_HOST_REGISTERS];
    let mut placed: Vec<Placement> = Vec::with_capacity(lent);
    let mut machine = NativeMachine::create(NativeMachineInput {
        code: &mut code,
        capabilities: Capabilities::NATIVE,
        register_file: &mut file,
        landings: &mut landings,
        linear_memory: &mut linear,
        options: native,
        pending_relocations: &mut pending,
        waiting_transfers: &mut transfers,
    })?;

    machine.bind_data(NativeDataBindings {
        placements: &data_placements,
    });
    machine.bind_functions(&function_placements);

    let here = usize::from(::polytime_core::consts::DEFAULT_MACHINE);
    // The trial walk, the counting walk and the walk that writes bytes are
    // one walk asked three times, so all three are given the same answer
    // here, and the counting walk budgets for the body the machine spells.
    let forwarding = options.shape.forward_register_cells;
    let widening = options.shape.widen_forwarded_cells;
    let turning = options.shape.turn_forwarded_comparisons;
    let ending = options.shape.spread_at_an_ending;
    let mut scratch = Vec::new();
    let mut compiled = 0_usize;
    let causes = Causes::default();
    let mut stopped: Vec<(::alloc::string::String, usize)> = Vec::new();
    for (ordinal, body) in bodies.bodies().iter().enumerate() {
        if progress && ordinal % 1000 == 0 {
            ::wasm_direct_core::tracing::info!(
                "Polytime AOT emitted {ordinal}/{records} records"
            );
        }
        let mut counting = ::polytime_backend_jit::Counting {
            capabilities: Capabilities::NATIVE,
            ..::polytime_backend_jit::Counting::default()
        };
        let shaped = direct(Directing {
            bodies: &bodies,
            body,
            plugin: &causes,
            machine: &mut counting,
            scratch: &mut scratch,
            placed: &[],
            here,
            forwarding,
            widening,
            turning,
            ending,
        });
        for landing in &mut trial_landings {
            *landing = None;
        }
        for transfer in &mut trial_transfers {
            *transfer = None;
        }
        for pending in &mut trial_pending {
            *pending = None;
        }
        let mut attempt = NativeMachine::create(NativeMachineInput {
            code: &mut trial_code,
            capabilities: Capabilities::NATIVE,
            register_file: &mut trial_file,
            landings: &mut trial_landings,
            linear_memory: &mut trial_linear,
            options: native,
            pending_relocations: &mut trial_pending,
            waiting_transfers: &mut trial_transfers,
        })?;
        attempt.bind_data(NativeDataBindings {
            placements: &data_placements,
        });
        attempt.bind_functions(&function_placements);
        let spelling = match shaped {
            Ok(_) => direct(Directing {
                bodies: &bodies,
                body,
                plugin: &causes,
                machine: &mut attempt,
                scratch: &mut scratch,
                placed: &[],
                here,
                forwarding,
                widening,
                turning,
                ending,
            }),
            Err(fault) => Err(fault),
        };
        drop(attempt);
        if let Err(fault) = spelling {
            let kind = fault.kind();
            let cause = match causes.of(body.record) {
                Some((pc, Stop::Shape)) => {
                    match self::spelled_at(&bodies, body.record, pc) {
                        Some(tag) => ::alloc::format!(
                            "the walk directs no step spelled {tag:?}"
                        ),
                        None => ::alloc::string::String::from(
                            "the walk directs no step of this body",
                        ),
                    }
                }
                Some((_, Stop::File)) => ::alloc::string::String::from(
                    "a step names a register past this machine's file",
                ),
                Some((_, fault)) => {
                    ::alloc::format!("a check stopped the body: {fault:?}")
                }
                None => ::alloc::format!(
                    "the machine stops {kind} while spelling this body"
                ),
            };
            match stopped.iter_mut().find(|(held, _)| *held == cause) {
                Some((_, records)) => *records += 1,
                None => stopped.push((cause, 1)),
            }
            continue;
        }
        direct(Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: &mut machine,
            scratch: &mut scratch,
            placed: &[],
            here,
            forwarding,
            widening,
            turning,
            ending,
        })?;
        let closed = machine.output().current_offset;
        // The machine may spend bytes reaching the boundary it opens a record
        // on, so where the record's first instruction stands is the machine's
        // own answer, and every entry lands past that filling.
        let Some(opened) = machine.output().record_offset else {
            bail!(
                InvalidData,
                "record {} closed and the machine names no byte it began at",
                body.record
            )
        };
        let (Some(code), Some(code_len)) = (
            u32::try_from_usize(opened),
            closed.checked_sub(opened).and_then(u32::try_from_usize),
        ) else {
            bail!(
                InvalidData,
                "record {} is written past the bytes an object addresses",
                body.record
            )
        };
        placed.push(Placement {
            record: body.record,
            code,
            code_len,
        });
        compiled += 1;
    }
    stopped.sort_unstable_by(|left, right| right.1.cmp(&left.1));

    let output = machine.output();
    let emitted_pending: Vec<Pending> = output
        .pending_relocations
        .iter()
        .flatten()
        .copied()
        .collect();
    let emitted_code = output.code;

    let mut labels: Vec<(u32, u32, ::alloc::string::String)> = Vec::new();
    for body in bodies.bodies() {
        let label = match ::core::str::from_utf8(bodies.name(body)) {
            Ok(label) => ::alloc::string::String::from(label),
            Err(_) => ::alloc::string::String::new(),
        };
        labels.push((body.record, body.pc, label));
    }

    let Some(stack) =
        ::polytime_machine_host::portable::memory::stack_top_for(pointer_width)
    else {
        bail!(
            InvalidData,
            "this host states no private stack for a guest to run on"
        )
    };
    ::wasm_direct_core::tracing::info!(
        "machine-host compiled {compiled}/{records} records; {} stopped, by \
         cause {stopped:?}; {} bytes emitted, {} call sites left open",
        records.saturating_sub(compiled),
        emitted_code.len(),
        emitted_pending.len(),
    );

    let emitted = {
        if progress {
            ::wasm_direct_core::tracing::info!(
                "Polytime AOT writes shared object"
            );
        }
        crate::object::write_with_offloads(
            crate::object::Image {
                code: emitted_code,
                lifecycle: &lifecycle,
                machine: &machine,
                pending: &emitted_pending,
                placed: &placed,
                pointer_width,
                stack,
            },
            &labels,
            out,
            offloads,
        )?
    };
    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT shared object ready");
    }

    ::wasm_direct_core::tracing::info!(
        "machine-host bound {} call sites by relocation, {} of them to a \
         record no body stands for; {} records a computed call reaches \
         through the index; {} works publish; {} object bytes link to {} \
         bytes fingerprinted {:016x} at {}",
        emitted.bound,
        emitted.stopped,
        emitted.indexed,
        emitted.published,
        emitted.object_bytes,
        emitted.library_bytes,
        emitted.library_fingerprint,
        out.display(),
    );
    Ok(())
}

#[cfg(target_arch = "arm")]
pub(crate) fn compile_with_offloads(
    _poly: &::std::path::Path,
    _out: &::std::path::Path,
    _shape: &::polytime_backend_jit::analysis::ShapeOptions,
    _offloads: &[crate::object::OffloadBinding],
) -> ::wasm_direct_core::result::Result<()> {
    Err(::wasm_direct_core::error::Error::from_kind(
        ::wasm_direct_core::error::ErrorKind::Unsupported,
    ))
}
