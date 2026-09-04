//! Which lowering a `.poly` becomes a shared object through.
//!
//! Two lowerings once answered the same question. `polytime-jit` emitted the
//! code every recorded number is taken from; `polytime-machine-host` carries
//! an independent one, built on `polytime-core` and `polyasm-format` alone.
//! The first is gone, so the second is what a guest is emitted by.
//!
//! The switch stays because the question it asks is a run-time one. When a
//! second lowering stands beside this one it is selected here without
//! rebuilding anything, so the two measurements differ in the route taken and
//! in nothing else, neither in the harness, nor in the profile, nor in any
//! crate below.

use core::fmt;

use ::polytime_core::{
    plugin::{Guard, Refusal, Refused},
    portable::site::Site,
};
use ::wasm_direct_core::result::Result;

use crate::consts::DEFAULT_EMITTER;

/// Which lowering emits the shared object one `.poly` is compiled into.
///
/// A closed set, because a spelling nothing implements
/// has to be refused when the command line is read and not when a guest is
/// half compiled.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
pub enum Emitter {
    /// `polytime-machine-host`'s own emission.
    ///
    /// The only route left. The one it is written to be measured against
    /// lived in `polytime-jit`, and that crate is gone, so this is what
    /// [`DEFAULT_EMITTER`] names and what every guest is emitted by until a
    /// second lowering stands beside it.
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
    /// public spelling of a command-line value: renaming the variant must not
    /// silently rename the flag a benchmark script sets.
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
/// but is lent too little room for is refused for the wrong reason, and a
/// per-record byte budget is exactly that: records differ by two orders of
/// magnitude in how many steps they carry, so a figure generous for the
/// median turned away every body above it. Directives are the unit code size
/// scales with, and the walk counts them before anything is written.
///
/// A body the walk refuses contributes nothing, because nothing is ever
/// emitted for it. Its refusal is dropped here and reported by the walk that
/// follows, so a record that fails is counted once rather than twice.
///
/// One call site is left pending per directive at most, so this is also the
/// exact bound on the pending table one record needs, and that table takes no
/// budget of its own.
fn widest_record(bodies: &::polytime_backend_jit::analysis::Bodies) -> usize {
    use ::wasm_direct_core::primitive::ShortPrimitive;

    let mut counting = ::polytime_backend_jit::Counting {
        capabilities: ::polytime_core::capability::Capabilities::NATIVE,
        ..::polytime_backend_jit::Counting::default()
    };
    let mut scratch = ::alloc::vec::Vec::new();
    for body in bodies.bodies() {
        if ::polytime_backend_jit::walk::direct(
            bodies,
            body,
            &(),
            &mut counting,
            &mut scratch,
            &[],
            usize::from(::polytime_core::consts::DEFAULT_MACHINE),
        )
        .is_err()
        {
            continue;
        }
    }
    counting.widest.to_usize()
}

/// Every record's one reason for being refused.
///
/// A report built from the opcodes a refused record *contains* names every
/// one of them and says which is the cause of none. Four fifths of one such
/// list is opcodes that had never refused anything: they sat in
/// records refused for a neighbour, and the entry at the top of the list is
/// read as the thing to fix for as long as the list is the only answer. This
/// keeps the first refusal each record reported and nothing else, so the
/// tally below counts causes.
///
/// It admits everything it is asked about, so the only refusals it is ever
/// told of are the walk's own.
#[derive(Debug, Default)]
struct Causes {
    seen: ::core::cell::RefCell<::alloc::vec::Vec<(u32, u32, Refusal)>>,
}

impl Causes {
    /// Answers the cause one record is refused for.
    fn of(&self, record: u32) -> Option<(u32, Refusal)> {
        let seen = self.seen.try_borrow().ok()?;
        seen.iter()
            .find(|(held, _, _)| *held == record)
            .map(|(_, pc, refusal)| (*pc, *refusal))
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

    /// Keeps the first refusal each record reported.
    ///
    /// The first and not the last, because the walk stops at the step it
    /// cannot direct: everything after it is never reached and so refused
    /// nothing. A borrow that cannot be taken drops the refusal rather than
    /// trapping, and nothing re-enters this guard, so the borrow is free
    /// whenever it is asked for.
    fn refuse(&self, refused: Refused) -> Result<()> {
        let Refused { site, refusal } = refused;
        if let Ok(mut seen) = self.seen.try_borrow_mut()
            && !seen.iter().any(|(held, _, _)| *held == site.function)
        {
            seen.push((site.function, site.pc, refusal));
        }
        Ok(())
    }
}

/// Answers the opcode one record's step at one program counter is spelled as.
///
/// The opcode and not its tag, because a tally read by a person is read for
/// which spelling to answer next and a number sends the reader back to the
/// registry to find out which one it names.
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
struct Linked {
    /// The work table, naming the record behind each lifecycle role.
    lifecycle: ::polyasm_format::work::Table,
    /// The width every guest address of this image is spelled at.
    pointer_width: ::polyasm_format::syscall::PointerWidth,
    /// Every record, linked and decoded.
    program: ::polytime_core::portable::decode::Program,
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
fn linked_program(bytes: &[u8]) -> ::wasm_direct_core::result::Result<Linked> {
    let ::polytime_core::portable::container::ExecutableContainer {
        header,
        sections,
    } = crate::core_host::map_result(
        ::polytime_core::portable::container::decode(bytes),
    )?;
    let linked =
        crate::core_host::map_result(::polytime_core::portable::link::link(
            &sections,
            header,
            ::polytime_machine_host::portable::memory::stack_base(),
        ))?;
    let pointer_width = linked.pointer_width;
    let Some(lifecycle) = linked.lifecycle else {
        refuse!(
            InvalidData,
            "the image publishes no work table, so nothing names the record \
             a lifecycle role is entered at"
        )
    };
    let program = crate::core_host::map_result(
        ::polytime_core::portable::decode::decode(&linked.functions),
    )?;
    Ok(Linked {
        lifecycle,
        pointer_width,
        program,
    })
}

/// Emits one `.poly` through `polytime-machine-host`'s own lowering.
///
/// The policy is `polytime-backend-aot`'s (every record is opened before any is
/// entered), and the passes and the classifier are `polytime-analysis`' and
/// `polytime-backend-jit`'s, so what differs from the route this is compared
/// against is the machine each directive is handed to and nothing else.
///
/// The walk is spelled here rather than reached through
/// [`::polytime_backend_aot::Backend::reach_ir`] for two reasons a
/// measurement cannot do without. That method shapes the whole program once
/// per record, which on a guest of four thousand records is four thousand
/// passes over four thousand bodies; here the shaping happens once. And it
/// stops at the first record no machine can spell, which reports a whole
/// guest as a single refusal; here a record that will not lower is counted
/// and the walk goes on, so what this answers is *how much of a real guest
/// this machine can emit*, which is the question the second path exists to
/// settle.
///
/// Each record is directed up to three times, and the first two runs are what
/// make the answer say *which half* is missing. The classifier is exercised
/// against [`::polytime_backend_jit::Counting`], which issues no instruction
/// and refuses no directive, so a record that fails there failed in the walk's
/// own vocabulary: no [`::polytime_backend_jit::walk::Shape`] spells that
/// step. A record that survives that and fails against a real machine over
/// throwaway buffers failed in the machine: the shape exists and this silicon
/// has no instruction for it. Only a record that survived both is directed
/// into the machine whose code is kept, because a directive that fails leaves
/// the record it is emitting half written and open and a machine has no way
/// to abandon one.
///
/// The opcode tallies are the live opcodes of the records that failed, less
/// every opcode some record did lower, counted by how many refused records
/// carry each one and ordered by that count. A record refuses for one reason
/// and carries many opcodes, so a tally names candidates rather than
/// culprits; what is exact is which half refused and how many records each
/// half cost, and the ordering is what says which candidate to spell next.
///
/// What the machine answers is instructions and a record table, and what a run
/// loads is a shared object, so the last step is [`crate::object::write`]: the
/// bodies become one section with a symbol per record, every call site the
/// machine left open becomes a relocation, the five lifecycle roles become
/// entry points, and a record no body is emitted for is bound to a refusal
/// rather than left dangling. Nothing here calls the machine's own `link`,
/// because a distance written into one buffer is the answer for a caller that
/// keeps the buffer and this one hands it to a linker.
pub(crate) fn compile_shared_object(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> ::wasm_direct_core::result::Result<()> {
    use ::alloc::{vec, vec::Vec};

    use ::polytime_backend_aot::{
        AheadOfTime, Capabilities, JitBackend, options::AotBackendOptions,
    };
    use ::polytime_backend_jit::analysis::{Metrics, shape_ir};
    use ::polytime_backend_jit::options::JitOptions;
    use ::polytime_backend_jit::walk::direct;
    use ::polytime_machine_host::{
        NativeMachine,
        arch::x86_64::Entry,
        native::{Pending, Placed},
        options::NativeMachineOptions,
    };

    use crate::consts::{
        MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE,
        MACHINE_HOST_CODE_BYTES_PER_RECORD,
        MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE,
        MACHINE_HOST_MAP_ENTRIES_PER_RECORD,
        MACHINE_HOST_PENDING_ENTRIES_PER_RECORD, MACHINE_HOST_REGISTERS,
    };

    let Linked {
        lifecycle,
        pointer_width,
        program,
    } = self::linked_program(&::std::fs::read(poly)?)?;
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
    let bodies = shape_ir(&program, &options.shape, &mut metrics)?;
    let records = bodies.bodies().len();
    let lent = records.max(1);

    let native = NativeMachineOptions::default();
    let widest = self::widest_record(&bodies);
    let mut trial_code =
        vec![0_u8; widest * MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE];
    let mut trial_map =
        vec![Entry::EMPTY; widest * MACHINE_HOST_INSTRUCTIONS_PER_DIRECTIVE];
    let mut trial_placed = vec![Placed::EMPTY; 1];
    let mut trial_pending = vec![Pending::EMPTY; widest];
    let mut trial_linear = Vec::new();

    let mut code = vec![0_u8; lent * MACHINE_HOST_CODE_BYTES_PER_RECORD];
    let mut map =
        vec![Entry::EMPTY; lent * MACHINE_HOST_MAP_ENTRIES_PER_RECORD];
    let mut placed = vec![Placed::EMPTY; lent];
    let mut pending =
        vec![Pending::EMPTY; lent * MACHINE_HOST_PENDING_ENTRIES_PER_RECORD];
    let mut linear = Vec::new();
    let mut machine = NativeMachine::<MACHINE_HOST_REGISTERS>::new(
        native,
        Capabilities::NATIVE,
        &mut code,
        &mut map,
        &mut placed,
        &mut pending,
        &mut linear,
    );

    let here = usize::from(::polytime_core::consts::DEFAULT_MACHINE);
    let mut scratch = Vec::new();
    let mut compiled = 0_usize;
    let causes = Causes::default();
    let mut refused: Vec<(::alloc::string::String, usize)> = Vec::new();
    for body in bodies.bodies() {
        let mut counting = ::polytime_backend_jit::Counting {
            capabilities: Capabilities::NATIVE,
            ..::polytime_backend_jit::Counting::default()
        };
        let shaped = direct(
            &bodies,
            body,
            &causes,
            &mut counting,
            &mut scratch,
            &[],
            here,
        );
        let mut attempt = NativeMachine::<MACHINE_HOST_REGISTERS>::new(
            native,
            Capabilities::NATIVE,
            &mut trial_code,
            &mut trial_map,
            &mut trial_placed,
            &mut trial_pending,
            &mut trial_linear,
        );
        let spelling = match shaped {
            Ok(_) => direct(
                &bodies,
                body,
                &causes,
                &mut attempt,
                &mut scratch,
                &[],
                here,
            ),
            Err(refusal) => Err(refusal),
        };
        let directed = attempt.at_pc();
        drop(attempt);
        if let Err(refusal) = spelling {
            let kind = refusal.kind();
            let cause = match causes.of(body.record) {
                Some((pc, Refusal::Shape)) => {
                    match self::spelled_at(&bodies, body.record, pc) {
                        Some(tag) => ::alloc::format!(
                            "the walk directs no step spelled {tag:?}"
                        ),
                        None => ::alloc::string::String::from(
                            "the walk directs no step of this body",
                        ),
                    }
                }
                Some((_, Refusal::File)) => ::alloc::string::String::from(
                    "a step names a register past this machine's file",
                ),
                Some((_, refusal)) => {
                    ::alloc::format!("a check refused the body: {refusal:?}")
                }
                None => match directed
                    .and_then(|pc| self::spelled_at(&bodies, body.record, pc))
                {
                    Some(tag) => ::alloc::format!(
                        "the machine refuses {kind}, directed last at the \
                         step spelled {tag:?}"
                    ),
                    None => ::alloc::format!(
                        "the walk refuses {kind} before directing any step \
                         of this body"
                    ),
                },
            };
            match refused.iter_mut().find(|(held, _)| *held == cause) {
                Some((_, records)) => *records += 1,
                None => refused.push((cause, 1)),
            }
            continue;
        }
        direct(&bodies, body, &(), &mut machine, &mut scratch, &[], here)?;
        compiled += 1;
    }
    refused.sort_unstable_by(|left, right| right.1.cmp(&left.1));

    let emitted_code = machine.code().to_vec();
    let emitted_map = machine.map().to_vec();
    let emitted_placed = machine.placed().to_vec();
    let emitted_pending = machine.pending().to_vec();
    drop(machine);

    let mut labels: Vec<(u32, u32, ::alloc::string::String)> = Vec::new();
    for body in bodies.bodies() {
        let label = match ::core::str::from_utf8(bodies.name(body)) {
            Ok(label) => ::alloc::string::String::from(label),
            Err(_) => ::alloc::string::String::new(),
        };
        labels.push((body.record, body.pc, label));
    }

    let Some(stack) = ::polytime_machine_host::portable::memory::stack_top()
    else {
        refuse!(
            InvalidData,
            "this host states no private stack for a guest to run on"
        )
    };
    #[cfg(feature = "tracing")]
    ::tracing::info!(
        "machine-host compiled {compiled}/{records} records; {} refused, by \
         cause {refused:?}; {} bytes emitted, {} call sites left open",
        records.saturating_sub(compiled),
        emitted_code.len(),
        emitted_pending.len(),
    );

    let emitted = crate::object::write(
        crate::object::Image {
            code: &emitted_code,
            lifecycle: &lifecycle,
            map: &emitted_map,
            options: native,
            pending: &emitted_pending,
            placed: &emitted_placed,
            pointer_width,
            stack,
        },
        &labels,
        out,
    )?;

    #[cfg(feature = "tracing")]
    ::tracing::info!(
        "machine-host bound {} call sites by relocation, {} of them to a \
         record no body stands for; {} records a computed call reaches \
         through the index; {} works publish; {} object bytes link to {} \
         bytes fingerprinted {:016x} at {}",
        emitted.bound,
        emitted.refused,
        emitted.indexed,
        emitted.published,
        emitted.object_bytes,
        emitted.library_bytes,
        emitted.library_fingerprint,
        out.display(),
    );
    Ok(())
}
