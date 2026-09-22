//! Which lowering a linked `.poly` becomes a standalone WebAssembly module
//! through.
//!
//! A [`::polytime_machine_wasm::WasmMachine`] writes record bodies, not an
//! artifact. This is the compiler seam around it: it reads and links the
//! container against the memory the module will declare, shapes the whole
//! program once, directs every body into one machine, and finally asks that
//! machine to publish the original data and work-lifecycle table around those
//! bodies.
//!
//! Nothing is written until all of that succeeds. In particular, a body the
//! target cannot spell refuses the whole compilation rather than leaving a
//! module in which that record is an `unreachable` placeholder. The output
//! buffer is likewise completed in memory before [`::std::fs::write`] sees
//! the destination, so a retry caused by a short arena never creates a
//! partial artifact.

use ::alloc::vec::Vec;

use ::polyasm_format::{
    executable::REGISTER_SET_WIDTH, limits::MAX_EXECUTABLE_FUNCTIONS,
    syscall::PointerWidth,
};
use ::polytime_backend_jit::{
    analysis::{Metrics, ShapeOptions, shape_ir},
    walk::{Directing, direct},
};
use ::polytime_machine_wasm::{
    LINEAR_BYTES, PAGE_BYTES, WasmMachine, WasmMachineOptions,
    module::LinkedModule,
};
use ::wasm_direct_core::{error::ErrorKind, result::Result};

use crate::emitter::{Linked, linked_program};

/// Bytes reserved for every record's WebAssembly instructions together.
///
/// The machine is deliberately fixed-arena: it can be embedded in a target
/// that owns no allocator, while this compiler chooses a generous build-time
/// arena and constructs it directly on the heap. Sixty-four mebibytes covers
/// more than a million ordinary WebAssembly instructions and costs the build
/// process only while an explicitly requested `.wasm` is being produced.
const CODE_BYTES: usize = 1 << 26;

/// Bytes of heap guaranteed between initialized data and the private stack.
///
/// One WebAssembly page is also the module allocator's growth unit. Keeping
/// one in the initial memory means the source allocator has a non-empty
/// extent even for an image whose initialized data ends on a page boundary.
const HEAP_BYTES: u64 = PAGE_BYTES as u64;

/// Largest module arena this compiler retries with.
///
/// A WebAssembly binary uses thirty-two-bit section and body lengths, and a
/// one-gibibyte compiler-side buffer is already wider than any image this
/// fixed instruction arena can produce. The ceiling also distinguishes a
/// short output slice from a semantic `OutOfMemory` refusal: the latter is
/// returned after bounded retries rather than making the compiler chase the
/// format's four-gibibyte theoretical limit.
const MAX_MODULE_BYTES: usize = 1 << 30;

/// How many landing and transfer fixups one record may carry.
///
/// This arena is reset when a record closes, so its bound is per body and not
/// per module. It is intentionally wider than the executable function-count
/// bound: a single generated state machine may have many more basic-block
/// edges than the image has functions.
const STEPS_PER_RECORD: usize = 1 << 20;

/// Bytes in the private stack at the top of the declared linear memory.
const STACK_BYTES: u64 = PAGE_BYTES as u64;

/// The maximum linear memory whose heap boundary the PolyASM linker can name.
///
/// Linked data addresses and heap-boundary records are currently `u32` even
/// for a `polyasm64` image. A `wasm64` module can declare more memory, but
/// doing so here would make the linker truncate the heap authority before the
/// WebAssembly target ever saw it, so both widths close at the linker's real
/// boundary.
const LINKED_MEMORY_BYTES: u64 = 1_u64 << u32::BITS;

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
    let container = crate::core_host::map_result(
        ::polytime_core::portable::container::decode(&bytes),
    )?;

    // The header is the frontend's initialized-data estimate. Link against
    // that answer first; if alignment or grouped placement makes the actual
    // image wider, re-link once against the geometry derived from the linked
    // bytes. Relocations then carry exactly the heap end the module declares.
    let provisional = geometry(container.header.memory_bytes, 0)?;
    let mut linked = linked_program(&bytes, Some(provisional.stack_base))?;
    let linked_bytes = linked_bytes(&linked)?;
    let settled = geometry(
        container.header.memory_bytes.max(linked_bytes),
        manifest_bytes(&linked)?,
    )?;
    if settled.stack_base != provisional.stack_base {
        linked = linked_program(&bytes, Some(settled.stack_base))?;
    }

    let options = options(linked.pointer_width, settled);
    let mut machine = BuildMachine::boxed(options);
    let mut metrics = Metrics::default();
    let bodies = shape_ir(&linked.program, shape, &mut metrics)?;
    let mut scratch = Vec::new();
    let here = usize::from(::polytime_core::consts::DEFAULT_MACHINE);
    for body in bodies.bodies() {
        direct(Directing {
            bodies: &bodies,
            body,
            plugin: &(),
            machine: machine.as_mut(),
            scratch: &mut scratch,
            placed: &[],
            here,
            forwarding: shape.forward_register_cells,
            widening: shape.widen_forwarded_cells,
            turning: shape.turn_forwarded_comparisons,
            ending: shape.spread_at_an_ending,
        })?;
    }

    let module = module(machine.as_ref(), &linked)?;
    ::std::fs::write(out, module)?;
    Ok(())
}

/// Answers how far the relocated program data reaches.
fn linked_bytes(linked: &Linked) -> Result<u64> {
    u64::try_from(linked.data.len())
        .map_err(|_| refused!(OutOfMemory, "linked data outgrew an address"))
}

/// Counts manifests exactly as the module carries them after optional C
/// terminators are removed.
fn manifest_bytes(linked: &Linked) -> Result<u64> {
    linked
        .lifecycle
        .works
        .iter()
        .try_fold(0_u64, |bytes, work| {
            let manifest = match work.manifest.split_last() {
                Some((0, manifest)) => manifest,
                _ => &work.manifest,
            };
            let length = u64::try_from(manifest.len()).map_err(|_| {
                refused!(OutOfMemory, "a work manifest outgrew an address")
            })?;
            bytes.checked_add(length).ok_or_else(|| {
                refused!(OutOfMemory, "work manifests overflowed an address")
            })
        })
}

/// Chooses a non-overlapping initialized-data, heap and stack layout.
fn geometry(initialized_bytes: u64, manifest_bytes: u64) -> Result<Geometry> {
    let stack_required = initialized_bytes
        .checked_add(HEAP_BYTES)
        .and_then(|bytes| bytes.checked_add(STACK_BYTES))
        .ok_or_else(|| {
            refused!(OutOfMemory, "guest memory extent overflowed")
        })?;
    let stack_end = stack_required
        .max(LINEAR_BYTES)
        .div_ceil(u64::from(PAGE_BYTES))
        .checked_mul(u64::from(PAGE_BYTES))
        .ok_or_else(|| refused!(OutOfMemory, "guest pages overflowed"))?;
    let linear_bytes = stack_end
        .checked_add(manifest_bytes)
        .ok_or_else(|| refused!(OutOfMemory, "guest manifests overflowed"))?
        .div_ceil(u64::from(PAGE_BYTES))
        .checked_mul(u64::from(PAGE_BYTES))
        .ok_or_else(|| refused!(OutOfMemory, "guest pages overflowed"))?;
    if linear_bytes > LINKED_MEMORY_BYTES {
        refuse!(
            OutOfMemory,
            "the linked image needs {linear_bytes} bytes, past the linker's \
             {LINKED_MEMORY_BYTES}-byte address space",
        )
    }
    let Some(stack_base) = stack_end.checked_sub(STACK_BYTES) else {
        refuse!(InvalidData, "the module has no room for its private stack")
    };
    if stack_base <= initialized_bytes {
        refuse!(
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
/// is retried geometrically, while a persistent semantic refusal reaches the
/// caller after the bounded module-size ceiling.
fn module(machine: &BuildMachine, linked: &Linked) -> Result<Vec<u8>> {
    // The name each record was compiled under, which is where the module
    // reads the namespace and the name it re-exports a work under.
    let names: Vec<(u32, &str)> = linked
        .names
        .iter()
        .map(|(record, name)| (*record, name.as_str()))
        .collect();
    let manifests = linked
        .lifecycle
        .works
        .iter()
        .try_fold(0_usize, |bytes, work| {
            bytes.checked_add(work.manifest.len())
        })
        .ok_or_else(|| refused!(OutOfMemory, "work manifests overflowed"))?;
    let work_bytes = linked
        .lifecycle
        .works
        .len()
        .checked_mul(1 << 11)
        .ok_or_else(|| refused!(OutOfMemory, "work wrappers overflowed"))?;
    let record_bytes = machine
        .declared()
        .try_into()
        .ok()
        .and_then(|records: usize| records.checked_mul(32))
        .ok_or_else(|| {
            refused!(OutOfMemory, "record declarations overflowed")
        })?;
    let copied = machine
        .instructions()
        .len()
        .checked_add(linked.data.len())
        .and_then(|bytes| bytes.checked_add(manifests))
        .and_then(|bytes| bytes.checked_add(work_bytes))
        .and_then(|bytes| bytes.checked_add(record_bytes))
        .and_then(|bytes| bytes.checked_add(1 << 16))
        .ok_or_else(|| refused!(OutOfMemory, "module estimate overflowed"))?;
    let mut capacity = copied
        .checked_next_power_of_two()
        .unwrap_or(MAX_MODULE_BYTES)
        .min(MAX_MODULE_BYTES);
    loop {
        let mut output = Vec::new();
        output.try_reserve_exact(capacity).map_err(|_| {
            refused!(
                OutOfMemory,
                "the compiler cannot reserve {capacity} module bytes",
            )
        })?;
        output.resize(capacity, 0);
        match machine.module_linked(
            LinkedModule {
                data: &linked.data,
                lifecycle: &linked.lifecycle,
                names: &names,
                pointer_width: linked.pointer_width,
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
