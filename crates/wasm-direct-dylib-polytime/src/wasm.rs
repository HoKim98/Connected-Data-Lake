//! Which lowering a linked `.poly` becomes a standalone WebAssembly module
//! through.
//!
//! A [`::polytime_machine_wasm::WasmMachine`] writes record bodies, apart
//! from an artifact. This is the compiler seam around it: the PolyASM
//! frontend reads and links the container against the memory the module will
//! declare, the whole program is shaped once, the ahead-of-time form lays
//! every body into one machine, and that machine finally publishes the
//! original data and work-lifecycle table around those bodies.
//!
//! Nothing is written until all of that succeeds. In particular, a body the
//! target leaves unspelled stops the whole compilation rather than leaving a
//! module in which that record is an `unreachable` placeholder. The output
//! buffer is likewise completed in memory before [`::std::fs::write`] sees
//! the destination, so a retry caused by a short arena leaves every artifact
//! whole.

use ::alloc::vec::Vec;

use ::polyasm_format::{
    executable::REGISTER_SET_WIDTH, limits::MAX_EXECUTABLE_FUNCTIONS,
    syscall::PointerWidth,
};
use ::polytime_backend_aot::{
    AheadOfTime, JitBackend, Laying, Records,
    options::{AotBackendOptions, Stopping},
};
use ::polytime_backend_jit::{
    analysis::{Metrics, ShapeOptions, shape_ir},
    options::JitOptions,
};
use ::polytime_core::{consts::DEFAULT_MACHINE, ir::Image};
use ::polytime_machine_wasm::{
    LINEAR_BYTES, LinkedModule, PAGE_BYTES, WasmMachine, WasmMachineOptions,
};
use ::wasm_direct_core::{
    error::{ErrorKind, bail, error},
    result::Result,
};

use crate::consts::wasm::{
    CODE_BYTES, HEAP_BYTES, LINKED_MEMORY_BYTES, MAX_MODULE_BYTES, STACK_BYTES,
    STEPS_PER_RECORD,
};
use crate::emitter::{lifecycle, translated};

/// The build-time machine, whose large arenas are constructed by
/// [`WasmMachine::boxed`] without ever materialising on the compiler stack.
type BuildMachine = WasmMachine<
    REGISTER_SET_WIDTH,
    CODE_BYTES,
    MAX_EXECUTABLE_FUNCTIONS,
    STEPS_PER_RECORD,
>;

/// One module memory layout decided before relocations are applied.
///
/// Every field is named because the two extents are adjacent `u64`s and
/// exchanging them still describes a plausible but overlapping address map.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Geometry {
    /// Bytes of linear memory declared by the module.
    linear_bytes: u64,

    /// The first byte of the private stack and the byte past the guest heap.
    stack_base: u64,
}

/// Produces one standalone WebAssembly module from a `.poly` container.
pub(crate) fn compile(
    poly: &::std::path::Path,
    out: &::std::path::Path,
    shape: &ShapeOptions,
) -> Result<()> {
    let bytes = ::std::fs::read(poly)?;
    let width = crate::emitter::pointer_width(&bytes)?;
    // The frontend reads the header against the widest heap this width
    // addresses, and the header is the frontend's initialized-data estimate.
    // Link against that answer next; if alignment or grouped placement makes
    // the actual image wider, re-link once against the geometry derived from
    // the linked bytes. Relocations then carry exactly the heap end the
    // module declares.
    let declared =
        translated(&bytes, ::polytime_core::geometry::stack_base_for(width))?
            .header()
            .memory_bytes;
    let provisional = geometry(declared, 0)?;
    let mut linked = translated(&bytes, Some(provisional.stack_base))?;
    let linked_bytes = linked_bytes(&linked)?;
    let settled =
        geometry(declared.max(linked_bytes), manifest_bytes(&linked)?)?;
    if settled.stack_base != provisional.stack_base {
        linked = translated(&bytes, Some(settled.stack_base))?;
    }

    let options = options(linked.pointer_width(), settled);
    let mut machine = BuildMachine::boxed(options);
    let mut metrics = Metrics::default();
    let bodies = shape_ir(linked.program(), shape, &mut metrics)?;
    // The ahead-of-time form lays every body into the one machine, and a
    // body the machine leaves unspelled ends the compilation there.
    AheadOfTime::new(
        JitBackend {
            options: JitOptions {
                shape: *shape,
                ..JitOptions::default()
            },
            ..JitBackend::default()
        },
        AotBackendOptions {
            stopping: Stopping::Strict,
            ..AotBackendOptions::default()
        },
    )
    .lay(Laying {
        bodies: &bodies,
        records: Records::Every,
        plugin: &(),
        machine: machine.as_mut(),
        trial: &mut (),
        keeping: &mut (),
        placed: &[],
        here: usize::from(DEFAULT_MACHINE),
    })?;

    let module = module(machine.as_ref(), &linked)?;
    ::std::fs::write(out, module)?;
    Ok(())
}

/// Answers how far the relocated program data reaches.
fn linked_bytes(linked: &Image) -> Result<u64> {
    u64::try_from(linked.data().len())
        .map_err(|_| error!(OutOfMemory, "linked data outgrew an address"))
}

/// Counts manifests exactly as the module carries them after optional C
/// terminators are removed.
fn manifest_bytes(linked: &Image) -> Result<u64> {
    lifecycle(linked)?
        .works
        .iter()
        .try_fold(0_u64, |bytes, work| {
            let manifest = match work.manifest.split_last() {
                Some((0, manifest)) => manifest,
                _ => &work.manifest,
            };
            let length = u64::try_from(manifest.len()).map_err(|_| {
                error!(OutOfMemory, "a work manifest outgrew an address")
            })?;
            bytes.checked_add(length).ok_or_else(|| {
                error!(OutOfMemory, "work manifests overflowed an address")
            })
        })
}

/// Chooses a non-overlapping initialized-data, heap and stack layout.
fn geometry(initialized_bytes: u64, manifest_bytes: u64) -> Result<Geometry> {
    let stack_required = initialized_bytes
        .checked_add(HEAP_BYTES)
        .and_then(|bytes| bytes.checked_add(STACK_BYTES))
        .ok_or_else(|| error!(OutOfMemory, "guest memory extent overflowed"))?;
    let stack_end = stack_required
        .max(LINEAR_BYTES)
        .div_ceil(u64::from(PAGE_BYTES))
        .checked_mul(u64::from(PAGE_BYTES))
        .ok_or_else(|| error!(OutOfMemory, "guest pages overflowed"))?;
    let linear_bytes = stack_end
        .checked_add(manifest_bytes)
        .ok_or_else(|| error!(OutOfMemory, "guest manifests overflowed"))?
        .div_ceil(u64::from(PAGE_BYTES))
        .checked_mul(u64::from(PAGE_BYTES))
        .ok_or_else(|| error!(OutOfMemory, "guest pages overflowed"))?;
    if linear_bytes > LINKED_MEMORY_BYTES {
        bail!(
            OutOfMemory,
            "the linked image needs {linear_bytes} bytes, past the linker's \
             {LINKED_MEMORY_BYTES}-byte address space",
        )
    }
    let Some(stack_base) = stack_end.checked_sub(STACK_BYTES) else {
        bail!(InvalidData, "the module has no room for its private stack")
    };
    if stack_base <= initialized_bytes {
        bail!(
            InvalidData,
            "the guest heap ends no higher than its initialized data",
        )
    }
    Ok(Geometry {
        linear_bytes,
        stack_base,
    })
}

/// Spells the linked image's pointer width and settled memory as one policy.
fn options(
    pointer_width: PointerWidth,
    geometry: Geometry,
) -> WasmMachineOptions {
    let Geometry {
        linear_bytes,
        stack_base,
    } = geometry;
    let mut options = match pointer_width {
        PointerWidth::Bits32 => WasmMachineOptions::wasm32(),
        PointerWidth::Bits64 => WasmMachineOptions::wasm64(),
    };
    options.linear_bytes = linear_bytes;
    options.stack_base = stack_base;
    options.stack_bytes = STACK_BYTES;
    options
}

/// Writes the linked module into a growing in-memory arena.
///
/// `module_linked` distinguishes neither a short destination from an encoded
/// length that exceeds the binary format nor a fixed machine arena from
/// either: all are `OutOfMemory`. The estimate includes every byte copied
/// verbatim and deliberately overprices each work and record; a short slice
/// is retried geometrically, while a persistent semantic stop reaches the
/// caller after the bounded module-size ceiling.
fn module(machine: &BuildMachine, linked: &Image) -> Result<Vec<u8>> {
    // The name each record was compiled under, which is where the module
    // reads the namespace and the name it re-exports a work under.
    let names: Vec<(u32, &str)> = linked
        .functions()
        .iter()
        .map(|function| (function.record, function.name.as_str()))
        .collect();
    let lifecycle = lifecycle(linked)?;
    let manifests = lifecycle
        .works
        .iter()
        .try_fold(0_usize, |bytes, work| {
            bytes.checked_add(work.manifest.len())
        })
        .ok_or_else(|| error!(OutOfMemory, "work manifests overflowed"))?;
    let work_bytes = lifecycle
        .works
        .len()
        .checked_mul(1 << 11)
        .ok_or_else(|| error!(OutOfMemory, "work wrappers overflowed"))?;
    let record_bytes = machine
        .declared()
        .try_into()
        .ok()
        .and_then(|records: usize| records.checked_mul(32))
        .ok_or_else(|| error!(OutOfMemory, "record declarations overflowed"))?;
    let copied = machine
        .instructions()
        .len()
        .checked_add(linked.data().len())
        .and_then(|bytes| bytes.checked_add(manifests))
        .and_then(|bytes| bytes.checked_add(work_bytes))
        .and_then(|bytes| bytes.checked_add(record_bytes))
        .and_then(|bytes| bytes.checked_add(1 << 16))
        .ok_or_else(|| error!(OutOfMemory, "module estimate overflowed"))?;
    let mut capacity = copied
        .checked_next_power_of_two()
        .unwrap_or(MAX_MODULE_BYTES)
        .min(MAX_MODULE_BYTES);
    loop {
        let mut output = Vec::new();
        output.try_reserve_exact(capacity).map_err(|_| {
            error!(
                OutOfMemory,
                "the compiler finds {capacity} module bytes beyond its reservation",
            )
        })?;
        output.resize(capacity, 0);
        match machine.module_linked(
            LinkedModule {
                data: linked.data(),
                lifecycle,
                names: &names,
                pointer_width: linked.pointer_width(),
            },
            &mut output,
        ) {
            Ok(written) => {
                output.truncate(written);
                return Ok(output);
            }
            Err(error)
                if error.kind() == &ErrorKind::OutOfMemory
                    && capacity < MAX_MODULE_BYTES =>
            {
                capacity = capacity.saturating_mul(2).min(MAX_MODULE_BYTES);
            }
            Err(error) => return Err(error),
        }
    }
}
