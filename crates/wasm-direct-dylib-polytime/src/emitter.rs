//! How a `.poly` becomes the shared object the AOT lane loads.
//!
//! One `polytime::Runtime` composes the three roles: the PolyASM frontend
//! links and decodes the container once, the ahead-of-time backend is the
//! form (every record laid before any is entered, each one tried against a
//! throwaway machine before the kept machine receives it), and the host
//! machine is the target that spells every directive. What this crate adds
//! is the object around the bytes: [`crate::object::write`] links what the
//! machine wrote into the shared object a run loads.

use ::alloc::vec::Vec;

use ::polytime::frontend_polyasm::PolyasmFrontend;
use ::polytime_backend_aot::{
    AheadOfTime, JitBackend, Keeping, Laid, Laying, Records, Trial,
};
use ::polytime_backend_jit::options::JitOptions;
use ::polytime_core::{
    backend::Reach, capability::Capabilities, consts::DEFAULT_MACHINE,
    ir::Image, portable::link::DataPlacement,
};
use ::polytime_machine_host::{
    NativeMachine, NativeMachineInput, Waiting, native::Pending,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive},
    result::Result,
};

use crate::{
    consts::{
        CRANELIFT_FRONTEND, CRANELIFT_TARGET_FLAG, LLVM_HOST_TARGET,
        MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE,
        MACHINE_HOST_CODE_BYTES_PER_RECORD,
        MACHINE_HOST_PENDING_ENTRIES_PER_RECORD, MACHINE_HOST_REGISTERS,
    },
    object::Placement,
};

/// The combination one container is laid down through: the PolyASM frontend,
/// the identity check, the ahead-of-time form and every record on the
/// default machine.
type Lowering = ::polytime::Runtime<PolyasmFrontend, (), AheadOfTime, ()>;

/// Answers the combination that lays one container down under `shape`,
/// linked against the heap ceiling `heap_end`.
///
/// `polytime::Runtime::polyasm` names the PolyASM frontend linked against
/// that ceiling, and the ahead-of-time form joins it as the backend.
fn lowering(
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
    heap_end: Option<u64>,
    progress: bool,
) -> Lowering {
    ::polytime::Runtime::polyasm(heap_end).with_backend(AheadOfTime {
        progress,
        ..AheadOfTime::from(JitBackend {
            options: JitOptions {
                shape: *shape,
                ..JitOptions::default()
            },
            ..JitBackend::default()
        })
    })
}

/// The throwaway host machine every record is tried against before the kept
/// machine receives it.
///
/// A directive the machine stops leaves the record it is writing half
/// written and open, so each trial starts from empty room: its landings, its
/// waiting jumps and its unwritten entries are emptied before every body, so
/// every body lands on steps of its own record.
struct Throwaway<'b> {
    code: &'b mut [u8],
    file: &'b mut [u64],
    landings: &'b mut [Option<usize>],
    linear: &'b mut Vec<u8>,
    pending: &'b mut [Option<Pending>],
    transfers: &'b mut [Option<Waiting>],
    data: &'b [DataPlacement],
    functions: &'b [(u32, u32)],
}

impl Trial for Throwaway<'_> {
    type Machine<'t>
        = NativeMachine<'t>
    where
        Self: 't;

    fn fresh(&mut self) -> Result<Option<Self::Machine<'_>>> {
        self.landings.fill(None);
        self.transfers.fill(None);
        self.pending.fill(None);
        Ok(Some(NativeMachine::try_from(NativeMachineInput {
            code: &mut *self.code,
            data_placements: self.data,
            function_placements: self.functions,
            capabilities: Capabilities::NATIVE,
            register_file: &mut *self.file,
            landings: &mut *self.landings,
            linear_memory: &mut *self.linear,
            pending_relocations: &mut *self.pending,
            waiting_transfers: &mut *self.transfers,
        })?))
    }
}

/// Where every kept record stands in the kept machine's code.
#[derive(Default)]
struct Placing {
    placed: Vec<Placement>,
}

impl<'m> Keeping<NativeMachine<'m>> for Placing {
    /// Reads where the record's first instruction stands and how far it
    /// reaches.
    ///
    /// The machine spends bytes at times reaching the boundary it opens a
    /// record on, so where the record begins is the machine's own answer,
    /// and every entry lands past that filling.
    fn closed(
        &mut self,
        record: u32,
        machine: &mut NativeMachine<'m>,
    ) -> Result<()> {
        let output = machine.output();
        let closed = output.current_offset;
        let Some(opened) = output.record_offset else {
            bail!(
                InvalidData,
                "record {record} closed and the machine names no byte it \
                 began at"
            )
        };
        let (Some(code), Some(code_len)) = (
            u32::try_from_usize(opened),
            closed.checked_sub(opened).and_then(u32::try_from_usize),
        ) else {
            bail!(
                InvalidData,
                "record {record} is written past the bytes an object addresses"
            )
        };
        self.placed.push(Placement {
            record,
            code,
            code_len,
        });
        Ok(())
    }
}

/// Reads one `.poly` through the PolyASM frontend, linked against the heap
/// ceiling `heap_end`.
///
/// The frontend is the one reader of a container: the envelope, the section
/// table, the linker and the instruction decoder are its own, composed here
/// as `polytime::Runtime::polyasm`. A linked image applies the relocations,
/// lays the bodies out at the program counters they run at and decodes the
/// record table a walk indexes, so every call a guest makes reaches a record.
pub(crate) fn translated(bytes: &[u8], heap_end: Option<u64>) -> Result<Image> {
    ::polytime::Runtime::polyasm(heap_end).translate(bytes)
}

/// Answers the work table a linked image publishes.
///
/// Which record a lifecycle role is entered at is the work table's, published
/// beside the executable section, so the work table alone names every entry.
pub(crate) fn lifecycle(
    image: &Image,
) -> Result<&::polyasm_format::work::Table> {
    let Some(lifecycle) = image.lifecycle() else {
        bail!(
            InvalidData,
            "the image publishes no work table, so nothing names the record \
             a lifecycle role is entered at"
        )
    };
    Ok(lifecycle)
}

/// Answers the width every guest address of one container is spelled at,
/// read through the PolyASM frontend's own reading of the container.
pub(crate) fn pointer_width(
    bytes: &[u8],
) -> Result<::polyasm_format::syscall::PointerWidth> {
    crate::core_host::map_result(::polytime::pointer_width(bytes))
}

/// Emits one `.poly` through the host machine's own lowering.
///
/// The form is `polytime-backend-aot`'s: the whole program is shaped once,
/// and each record is directed up to three times. The walk is tried against
/// a counter that issues zero instructions, so a record that stops there
/// stops in the walk's own vocabulary; a record that survives that and stops
/// against the throwaway host machine stops in the machine, whose silicon
/// lacks the instruction for it; a record that survives both is directed into
/// the machine whose code is kept, because a directive that stops leaves the
/// record it is emitting half written and open. A record left out is tallied
/// under its cause and the walk goes on, so what this answers is how much of
/// a real guest this machine emits.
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
    cfg_select! {
        target_arch = "x86_64" => {
            let _ = shape;
            self::compile_through_llvm(poly, out)
        }
        _ => compile_with_offloads(poly, out, shape, &[]),
    }
}

/// Compiles one `.poly` into the shared object a run loads, through the
/// runtime the host's ahead-of-time lane composes: `polytime-frontend-llvm`
/// (or `polytime-frontend-cranelift`, where the settings name it) translates
/// the container into the host's code, `polytime-backend-aot` links every
/// record into one object ahead of entry, and `polytime-machine-host` is the
/// target.
#[cfg(target_arch = "x86_64")]
fn compile_through_llvm(
    poly: &::std::path::Path,
    out: &::std::path::Path,
) -> ::wasm_direct_core::result::Result<()> {
    let bytes = ::std::fs::read(poly)?;
    let object = if crate::settings::settings().cranelift_target {
        self::compiled(self::cranelift_frontend()?, &bytes)?
    } else {
        self::compiled(self::host_frontend(), &bytes)?
    };
    ::std::fs::write(out, object)?;
    Ok(())
}

/// Answers the shared object the relocatable `object` the host machine wrote
/// for `container` links into, through the ahead-of-time form.
///
/// The object stands as the target section of the container it was emitted
/// from, the way a frontend that carries a container into this host's code
/// hands its parts on, and `polytime-backend-aot` links it with the compiler
/// driver the settings name, so one link and one kept object serve every
/// lane that writes this host's code.
#[cfg(not(target_arch = "arm"))]
pub(crate) fn linked(container: &[u8], object: Vec<u8>) -> Result<Vec<u8>> {
    let kind = cfg_select! {
        target_arch = "aarch64" => {
            ::polyasm_format::SectionKind::NativeAarch64
        }
        target_arch = "riscv64" => {
            ::polyasm_format::SectionKind::NativeRiscv64
        }
        target_arch = "x86_64" => {
            ::polyasm_format::SectionKind::NativeX86_64
        }
    };
    let ::polytime_core::portable::container::ExecutableContainer {
        header,
        mut sections,
    } = match ::polytime_core::portable::container::decode(container) {
        Err(error) => {
            bail!(InvalidData, "the image holds no container: {error}")
        }
        Ok(container) => container,
    };
    sections.retain(|section| section.standardized_kind() != kind);
    sections.push(::polyasm_format::Section::standardized(kind, object));
    let targeted = match ::polyasm_format::container::encode_container(
        ::polyasm_format::container::Container {
            domain: &[],
            header: ::polyasm_format::Header {
                source_count: 0,
                ..header
            },
            sections: &sections,
        },
    ) {
        Err(error) => {
            bail!(InvalidData, "the targeted image stops encoding: {error}")
        }
        Ok(encoded) => encoded,
    };
    let Some(linker) = crate::settings::settings().linker.to_str() else {
        bail!(
            InvalidInput,
            "the compiler driver the settings name is no UTF-8 path"
        )
    };
    let width = self::pointer_width(container)?;
    let runtime = ::polytime::Runtime::polyasm(
        ::polytime_core::geometry::stack_base_for(width),
    )
    .with_backend(self::kept(::polytime_backend_aot::AotBackend {
        linker: ::alloc::string::String::from(linker),
        ..::polytime_backend_aot::AotBackend::from(
            JitBackend::default().composed::<(NativeMachine<'_>,), ()>(),
        )
    }));
    let program = runtime.translate(&targeted)?;
    Ok(runtime
        .compile(&program, &mut (NativeMachine::default(),))?
        .object)
}

/// Answers the shared object `frontend` and the ahead-of-time form make of
/// one container for this host.
#[cfg(target_arch = "x86_64")]
fn compiled<F>(frontend: F, bytes: &[u8]) -> Result<Vec<u8>>
where
    F: ::polytime_core::frontend::Frontend<Output = Image>,
{
    let runtime = ::polytime::Runtime::new(
        frontend,
        (),
        self::kept(::polytime_backend_aot::AotBackend::from(
            JitBackend::default().composed::<(NativeMachine<'_>,), ()>(),
        )),
        (),
    );
    let program = runtime.translate(bytes)?;
    Ok(runtime
        .compile(&program, &mut (NativeMachine::default(),))?
        .object)
}

/// Answers `backend` keeping every linked object in the directory the
/// settings name, else in the ahead-of-time form's own directory.
#[cfg(not(target_arch = "arm"))]
fn kept<J>(
    mut backend: ::polytime_backend_aot::AotBackend<J>,
) -> ::polytime_backend_aot::AotBackend<J> {
    if let Some(directory) = &crate::settings::settings().aot_directory {
        backend.directory.clone_from(directory);
    }
    backend
}

/// Loads one `.poly` into this process, through the runtime the host's
/// just-in-time lane composes: `polytime-frontend-llvm` (or
/// `polytime-frontend-cranelift`, where the settings name it) translates the
/// container into the host's code, `polytime-backend-jit` loads every part
/// into this process's memory when the container is reached, and
/// `polytime-machine-host` is the target. Answers every symbol of the image
/// at its address, and the image that keeps them standing.
#[cfg(target_arch = "x86_64")]
pub(crate) fn load_through_llvm(bytes: &[u8]) -> Result<crate::image::Memory> {
    if crate::settings::settings().cranelift_target {
        return self::loaded(self::cranelift_frontend()?, bytes);
    }
    self::loaded(self::host_frontend(), bytes)
}

/// Loads what `frontend` and the just-in-time form make of one container
/// into this process.
#[cfg(target_arch = "x86_64")]
fn loaded<F>(frontend: F, bytes: &[u8]) -> Result<crate::image::Memory>
where
    F: ::polytime_core::frontend::Frontend<Output = Image>,
{
    let runtime = ::polytime::Runtime::new(
        frontend,
        (),
        JitBackend::default().composed::<(NativeMachine<'_>,), ()>(),
        (),
    );
    let program = runtime.translate(bytes)?;
    let (_, symbols, image) =
        runtime.compile(&program, &mut (NativeMachine::default(),))?;
    let Some(image) = image else {
        bail!(
            InvalidData,
            "the frontend carried this container into zero code of this host"
        )
    };
    Ok(crate::image::Memory::new(symbols, image))
}

/// The LLVM frontend set to carry a container on into this host's code,
/// every other setting at its default.
#[cfg(target_arch = "x86_64")]
fn host_frontend() -> ::polytime::frontend_llvm::LlvmFrontend {
    let mut frontend = ::polytime::frontend_llvm::LlvmFrontend::default();
    frontend.target = Some(::alloc::string::String::from(LLVM_HOST_TARGET));
    frontend
}

/// The Cranelift frontend set to carry a container on into this host's code.
#[cfg(target_arch = "x86_64")]
fn cranelift_frontend()
-> Result<::polytime::frontend_cranelift::CraneliftFrontend> {
    use ::clap::{Args, FromArgMatches};
    use ::polytime::frontend_cranelift::CraneliftFrontend;

    match CraneliftFrontend::augment_args(::clap::Command::new(
        CRANELIFT_FRONTEND,
    ))
    .try_get_matches_from([
        CRANELIFT_FRONTEND,
        CRANELIFT_TARGET_FLAG,
        LLVM_HOST_TARGET,
    ])
    .and_then(|matches| CraneliftFrontend::from_arg_matches(&matches))
    {
        Err(error) => {
            bail!(InvalidInput, "the Cranelift frontend reads {error}")
        }
        Ok(frontend) => Ok(frontend),
    }
}

/// [`compile_shared_object`] with the resident call sites `offloads` names
/// bound to their stubs; an `arm` host emits none.
///
/// On an x86-64 host `polytime-frontend-llvm` carries the resident call
/// sites into the host's code, each handing the argument registers its
/// callee reads and the guest stack pointer to its resident entry (the
/// linear call protocol); under the Cranelift target, and on every other
/// host, the host machine's own lowering binds them over the whole register
/// file (the source call protocol).
pub(crate) fn compile_with_offloads(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
    offloads: &[crate::object::OffloadBinding],
) -> ::wasm_direct_core::result::Result<()> {
    cfg_select! {
        target_arch = "arm" => {
            let _ = (poly, out, shape, offloads);
            Err(::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::Unsupported,
            ))
        }
        target_arch = "x86_64" => {
            if !self::linear_offloads() {
                return emit_with_offloads(poly, out, shape, offloads);
            }
            let bytes = ::std::fs::read(poly)?;
            let mut frontend = self::host_frontend();
            frontend.extend(offloads.iter().copied());
            ::std::fs::write(out, self::compiled(frontend, &bytes)?)?;
            Ok(())
        }
        _ => emit_with_offloads(poly, out, shape, offloads),
    }
}

/// Whether [`compile_with_offloads`] hands every resident call site the
/// linear call protocol: the LLVM target of an x86-64 host does.
pub(crate) fn linear_offloads() -> bool {
    cfg_select! {
        target_arch = "x86_64" => !crate::settings::settings().cranelift_target,
        _ => false,
    }
}

#[cfg(not(target_arch = "arm"))]
fn emit_with_offloads(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
    offloads: &[crate::object::OffloadBinding],
) -> Result<()> {
    use ::alloc::vec;

    let bytes = ::std::fs::read(poly)?;
    let width = self::pointer_width(&bytes)?;
    let progress = crate::settings::settings().aot_progress;
    let runtime = self::lowering(
        shape,
        ::polytime_core::geometry::stack_base_for(width),
        progress,
    );
    let image = runtime.translate(&bytes)?;
    let data_placements = &image.linked().data_placements;
    let pointer_width = image.pointer_width();
    let lifecycle = self::lifecycle(&image)?;
    // The container retains the original relocation ordinals, and the
    // backend shapes the container the image carries, so a decoded operand
    // that names a data record still names it here.
    let bodies = runtime.shape(&image)?;
    let function_placements: Vec<_> = bodies
        .bodies()
        .iter()
        .map(|body| (body.record, body.pc))
        .collect();
    let records = bodies.bodies().len();
    let lent = records.max(1);
    // The widest record the kept machine is handed is what one trial is lent
    // room for: directives are the unit code size scales with, and one call
    // site is left pending per directive at most.
    let extent =
        runtime.extent(&image, Reach::Loaded, &Capabilities::NATIVE)?;
    let widest = extent.widest.to_usize().max(1);

    let mut trial_code =
        vec![0_u8; widest * MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE];
    let mut trial_landings: Vec<Option<usize>> = vec![None; widest];
    let mut trial_transfers: Vec<Option<Waiting>> = vec![None; widest];
    let mut trial_pending: Vec<Option<Pending>> = vec![None; widest];
    let mut trial_linear = Vec::new();
    let mut trial_file = vec![0_u64; MACHINE_HOST_REGISTERS];
    let mut throwaway = Throwaway {
        code: &mut trial_code,
        file: &mut trial_file,
        landings: &mut trial_landings,
        linear: &mut trial_linear,
        pending: &mut trial_pending,
        transfers: &mut trial_transfers,
        data: data_placements,
        functions: &function_placements,
    };

    // Every directive the walk issues is lent its bound, and every record
    // keeps its share for the alignment its opening takes.
    let mut code = vec![
        0_u8;
        lent * MACHINE_HOST_CODE_BYTES_PER_RECORD
            + extent.directives.to_usize()
                * MACHINE_HOST_CODE_BYTES_PER_DIRECTIVE
    ];
    let mut landings: Vec<Option<usize>> = vec![None; widest];
    let mut transfers: Vec<Option<Waiting>> = vec![None; widest];
    let mut pending: Vec<Option<Pending>> =
        vec![None; lent * MACHINE_HOST_PENDING_ENTRIES_PER_RECORD];
    let mut linear = Vec::new();
    let mut file = vec![0_u64; MACHINE_HOST_REGISTERS];
    let mut machine = NativeMachine::try_from(NativeMachineInput {
        code: &mut code,
        data_placements,
        function_placements: &function_placements,
        capabilities: Capabilities::NATIVE,
        register_file: &mut file,
        landings: &mut landings,
        linear_memory: &mut linear,
        pending_relocations: &mut pending,
        waiting_transfers: &mut transfers,
    })?;

    let mut placing = Placing::default();
    let Laid { kept, stopped } = runtime.backend().lay(Laying {
        bodies: &bodies,
        records: Records::Every,
        plugin: &(),
        machine: &mut machine,
        trial: &mut throwaway,
        keeping: &mut placing,
        placed: &[],
        here: DEFAULT_MACHINE.to_usize(),
    })?;
    let compiled = kept.len();
    let placed = placing.placed;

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

    let Some(stack) = ::polytime_core::geometry::stack_top_for(pointer_width)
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

    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT writes shared object");
    }
    let emitted = crate::object::write_with_offloads(
        crate::object::Image {
            code: emitted_code,
            container: &bytes,
            lifecycle,
            machine: &machine,
            pending: &emitted_pending,
            placed: &placed,
            pointer_width,
            stack,
        },
        &labels,
        out,
        offloads,
    )?;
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
