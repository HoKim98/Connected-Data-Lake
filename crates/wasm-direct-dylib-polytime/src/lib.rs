#![no_std]

extern crate alloc;
extern crate std;

mod abi;
mod consts;
mod emitter;
mod global;
mod work;

use alloc::{string::String, vec::Vec};
use core::fmt;
use std::{fs, path::Path};

pub use ::polyasm_format::work::Work;
use polytime_host::map_result;
// Re-exported so a consumer can assert, at compile time, that the lane it
// declared is the lane that was actually compiled: `is_compiled` reads
// `polytime-runtime`'s own `cfg!`, which is the only place that knows.
pub use polytime_runtime::PortableLane;
use wasm_direct_core::{default::TryDefault, result::Result};

pub use self::{
    abi::LinkedCoreAbi,
    emitter::Emitter,
    work::{
        PolytimeWork, PolytimeWorkInstance, PolytimeWorkModule,
        PolytimeWorkTemplate,
    },
};

/// Compiles one `.poly` into the shared object a run then loads.
///
/// `emitter` is the whole of what a caller decides here. Both lowerings are
/// compiled into this binary, so which one a guest is emitted by is answered
/// once, at the boundary, rather than by a `cfg` that would make the two
/// measurements come from two different builds.
#[cfg(feature = "runtime-jit")]
pub fn compile_shared_object(
    poly: &Path,
    out: &Path,
    exported: &[String],
    emitter: Emitter,
    options: ::polytime_runtime::JitLoweringOptions,
) -> Result<()> {
    use std::process::Command;

    if matches!(emitter, Emitter::MachineHost) {
        return self::emitter::compile_shared_object(poly, out, exported);
    }

    let bytes = fs::read(poly)?;
    let artifact =
        map_result(::polytime_runtime::PortableArtifact::decode(&bytes))?;
    // The path a guest takes is the composition and not a call into a
    // lowering: the ahead-of-time backend states the policy -- every record
    // compiled before any is entered -- and the emission underneath is the
    // implementation that is already measured, unchanged.
    let backend = ::polytime_backend_aot::AheadOfTime::default();
    let emitted = backend
        .compile_object(&artifact, exported, options)
        .map_err(|error| {
            ::std::eprintln!("failed to compile {}: {error}", poly.display());
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::InvalidData,
            )
        })?;

    ::std::eprintln!(
        "compiled {}/{} records; unlowered opcodes {:?}",
        emitted.compiled,
        emitted.slots,
        emitted.refused,
    );

    let object = out.with_extension("o");
    fs::write(&object, &emitted.object)?;

    let staged = out.with_extension("so.new");
    let _ = fs::remove_file(&staged);
    let mut command = Command::new("cc");
    command
        .arg("-shared")
        .arg("-fPIC")
        .arg("-o")
        .arg(&staged)
        .arg(&object);
    let status = command
        .arg("-Wl,-Bsymbolic")
        .arg("-lpthread")
        .arg("-ldl")
        .arg("-lm")
        .arg("-lrt")
        .status()?;
    if !status.success() {
        ::wasm_direct_core::error::bail!(
            InvalidData,
            "failed to link {}: {status}",
            out.display(),
        )
    }
    fs::rename(&staged, out)?;
    Ok(())
}

/// Reserves the fixed guest address space one AOT image runs in.
///
/// The image addresses its memory by absolute constant, so the reservation is
/// made once around a measurement and released when it ends rather than being
/// created and destroyed inside it.
pub fn reserve_aot_guest_memory(
    poly: &Path,
) -> Result<::polytime_runtime::virtual_memory::VirtualMemory> {
    let base: *mut u8 = ::core::ptr::without_provenance_mut(
        ::polytime_runtime::LINEAR_MEMORY_BASE,
    );
    let bytes = 1_usize << 32;
    let reserved = ::polytime_runtime::virtual_memory::reserve_at(base, bytes)
        .map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::OutOfMemory,
            )
        })?;
    // SAFETY: the reservation was just made at this address for this length.
    unsafe { ::polytime_runtime::virtual_memory::commit_at(base, bytes) }
        .map_err(|_| {
            ::wasm_direct_core::error::Error::from_kind(
                ::wasm_direct_core::error::ErrorKind::OutOfMemory,
            )
        })?;
    let bytes_read = fs::read(poly)?;
    let artifact =
        map_result(::polytime_runtime::PortableArtifact::decode(&bytes_read))?;
    let image = artifact.data();
    // SAFETY: the reservation covers the whole guest address space and the
    // image is smaller than it by construction.
    unsafe {
        ::core::ptr::copy_nonoverlapping(
            image.as_ptr(),
            base,
            image.len().min(bytes),
        );
    }
    Ok(reserved)
}

/// A global Polytime work engine builder.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeEngineBuilder {
    /// Polytime guest call-depth ceiling.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-call-depth",
            env = "POLYTIME_CALL_DEPTH",
            default_value_t = Self::default_call_depth(),
        )
    )]
    call_depth: u32,

    /// Polytime guest instruction ceiling for one invocation.
    ///
    /// The default leaves the ceiling unreachable, exactly as the Wasmtime
    /// engine leaves `consume_fuel` off: a ceiling low enough to be reached
    /// would be a cost this engine pays and the one it is compared against
    /// does not.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-fuel",
            env = "POLYTIME_FUEL",
            default_value_t = Self::default_fuel(),
        )
    )]
    fuel: u64,

    /// Whether a guest may retire its instructions on the switch loop.
    ///
    /// A run that quietly drops from the Cranelift lane to the interpreter
    /// reports interpreted time under the compiled lane's name, so the lane is
    /// declared rather than discovered. Turning this off refuses the
    /// interpreter outright: a guest the compiled lane cannot take fails with
    /// `LaneUnavailable` instead of being answered by the other lane. The
    /// `interpreter` cargo feature decides whether the switch loop's machine
    /// code exists at all; this decides whether a build that has it may use
    /// it.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-interpreter",
            env = "POLYTIME_INTERPRETER",
            default_value_t = Self::default_interpreter(),
        )
    )]
    interpreter: bool,

    /// Which lowering a guest of this engine is emitted by.
    ///
    /// `polytime-jit` and `polytime-machine-host` each carry a lowering of
    /// the same PolyASM image, and whether the first is still needed is a
    /// measurement rather than a reading. Both are linked in, so this
    /// selects between them without rebuilding anything, and it defaults to
    /// the one every recorded number was taken from.
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-emitter",
            env = "POLYTIME_EMITTER",
            value_enum,
            default_value = crate::consts::DEFAULT_EMITTER.name(),
        )
    )]
    emitter: Emitter,

    /// Every choice the Polytime lowering makes that nothing else forces.
    ///
    /// Flattened rather than restated: the lowering owns the fields and their
    /// defaults, so a knob added there reaches this command line without
    /// being spelled twice.
    #[cfg(feature = "runtime-jit")]
    #[cfg_attr(feature = "clap", command(flatten))]
    lowering: ::polytime_runtime::JitLoweringOptions,
}

impl PolytimeEngineBuilder {
    /// The call-depth ceiling one guest invocation is held to.
    ///
    /// Wasmtime bounds a guest by its native stack rather than by a counted
    /// depth, and the runtime default of 64 traps every ePipe guest measured
    /// here with `CallDepthExceeded`. This ceiling is therefore raised until
    /// it is unreachable for a real guest, while still bounding the host
    /// stack the portable machine recurses on.
    #[inline]
    const fn default_call_depth() -> u32 {
        1 << 10
    }

    #[inline]
    const fn default_fuel() -> u64 {
        u64::MAX
    }

    /// Whether the switch loop is offered when this build compiled it.
    ///
    /// A build without the `interpreter` feature has no switch loop to offer,
    /// so the default follows the build rather than contradicting it.
    #[inline]
    const fn default_interpreter() -> bool {
        cfg!(feature = "runtime-interpreter")
    }
}

impl Default for PolytimeEngineBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            call_depth: Self::default_call_depth(),
            emitter: Emitter::default(),
            fuel: Self::default_fuel(),
            interpreter: Self::default_interpreter(),
            #[cfg(feature = "runtime-jit")]
            lowering: ::polytime_runtime::JitLoweringOptions::default(),
        }
    }
}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            #[allow(unused_variables)]
            call_depth,
            emitter,
            #[allow(unused_variables)]
            fuel,
            interpreter,
            #[cfg(feature = "runtime-jit")]
            lowering,
        } = self;
        // A lane this build never compiled cannot be offered, and answering
        // the request on the other lane is exactly the substitution these
        // knobs exist to prevent.
        let lane = if interpreter {
            PortableLane::Interpreter
        } else {
            PortableLane::Native
        };
        map_result(lane.compiled())?;
        Ok(PolytimeEngine {
            emitter,
            lane,
            #[cfg(feature = "runtime-jit")]
            lowering,
            // `consume_fuel` is off here exactly as it is off on the engine
            // this one is placed beside, and it is said once, as a flag. The
            // sentinel is only how this engine spells "off" on its own
            // command line: nothing below it re-derives the answer from the
            // number, because a domain call hands its callee the remaining
            // budget and that is never the sentinel it started at.
        })
    }
}

/// A global Polytime work engine.
///
/// Polytime owns its own placement, compilation and execution, so the engine
/// carries only the deterministic envelope every guest invocation is held to.
/// Nothing here binds a guest to the host's asynchronous runtime.
#[derive(Copy, Clone, Debug)]
pub struct PolytimeEngine {
    /// The lowering every guest of this engine is emitted by.
    emitter: Emitter,
    lane: PortableLane,
    /// The lowering policy every guest of this engine is compiled under.
    #[cfg(feature = "runtime-jit")]
    lowering: ::polytime_runtime::JitLoweringOptions,
}

impl TryDefault for PolytimeEngine {
    #[inline]
    fn try_default() -> Result<Self> {
        PolytimeEngineBuilder::default().build()
    }
}

impl PolytimeEngine {
    /// Returns the lowering every guest of this engine is emitted by.
    #[inline]
    pub const fn emitter(&self) -> Emitter {
        self.emitter
    }

    /// Returns the lane every guest of this engine retires its work on.
    #[inline]
    pub const fn lane(&self) -> PortableLane {
        self.lane
    }

    /// Returns the lowering policy this engine compiles a guest under.
    #[cfg(feature = "runtime-jit")]
    #[inline]
    pub const fn lowering(&self) -> ::polytime_runtime::JitLoweringOptions {
        self.lowering
    }

    /// Creates a new [`PolytimeWorkModule`] with given file.
    #[inline]
    pub fn load(
        &self,
        filename: impl AsRef<Path> + fmt::Debug,
    ) -> Result<PolytimeWorkModule> {
        let bytes = fs::read(filename)?;
        self.load_bytes(&bytes)
    }

    /// Creates a new [`PolytimeWorkModule`] from exact loaded bytes.
    #[inline]
    pub fn load_bytes(&self, bytes: &[u8]) -> Result<PolytimeWorkModule> {
        self::work::load(*self, bytes)
    }
}

/// Returns every execution-authoritative numeric work identity.
///
/// PolyASM deleted `export` and `import`, so a work carries neither a
/// namespace nor a name: the artifact addresses its table by number alone.
#[inline]
pub(crate) fn collect(ids: impl Iterator<Item = u32>) -> Vec<u32> {
    ids.collect()
}
