#![no_std]

extern crate alloc;
extern crate std;

mod abi;
mod work;

#[cfg(feature = "clap")]
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use std::{fs, path::Path};

use polytime_host::map_result;
use polytime_runtime::Limits;
use wasm_direct_core::{default::TryDefault, result::Result};

// Re-exported so a consumer can assert, at compile time, that the lane it
// declared is the lane that was actually compiled: `is_compiled` reads
// `polytime-runtime`'s own `cfg!`, which is the only place that knows.
pub use polytime_runtime::PortableLane;

pub use self::abi::LinkedCoreAbi;
pub use self::work::{
    PolytimeWork, PolytimeWorkInstance, PolytimeWorkModule,
    PolytimeWorkTemplate,
};

#[cfg(feature = "runtime-jit")]
pub fn compile_shared_object(
    poly: &Path,
    out: &Path,
    namespace: &str,
    name: &str,
    limits: Limits,
) -> Result<()> {
    use std::process::Command;

    let bytes = fs::read(poly)?;
    let artifact = map_result(
        ::polytime_runtime::PortableArtifact::decode(&bytes),
    )?;
    let emitted =
        map_result(artifact.compile_object(namespace, name, limits))?;

    let object = out.with_extension("o");
    fs::write(&object, &emitted.object)?;

    let embedded = out.with_extension("program.S");
    let source = fs::canonicalize(poly)?;
    fs::write(
        &embedded,
        ::alloc::format!(
            "    .section .rodata\n\
                 .globl polytime_aot_program\n\
                 .balign 16\n\
             polytime_aot_program:\n\
                 .incbin \"{source}\"\n\
             polytime_aot_program_end:\n\
                 .globl polytime_aot_program_len\n\
                 .balign 8\n\
             polytime_aot_program_len:\n\
                 .quad polytime_aot_program_end - polytime_aot_program\n\
                 .section .note.GNU-stack,\"\",@progbits\n",
            source = source.display(),
        ),
    )?;

    let mut command = Command::new("cc");
    command
        .arg("-shared")
        .arg("-fPIC")
        .arg("-o")
        .arg(out)
        .arg(&object)
        .arg(&embedded);
    if let Ok(bridge) = ::std::env::var("POLYTIME_AOT_BRIDGE")
        && !bridge.is_empty()
    {
        command.arg(&bridge);
    }
    let status = command
        .arg("-Wl,-Bsymbolic")
        .arg("-Wl,--unresolved-symbols=ignore-all")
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
    Ok(())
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

    #[cfg(feature = "runtime-jit")]
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-inline-instruction-limit",
            env = "POLYTIME_JIT_INLINE_INSTRUCTION_LIMIT",
            default_value_t = Self::default_inline_instruction_limit(),
        )
    )]
    inline_instruction_limit: usize,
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

    #[cfg(feature = "runtime-jit")]
    #[inline]
    const fn default_inline_instruction_limit() -> usize {
        8
    }
}

impl Default for PolytimeEngineBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            call_depth: Self::default_call_depth(),
            fuel: Self::default_fuel(),
            interpreter: Self::default_interpreter(),
            #[cfg(feature = "runtime-jit")]
            inline_instruction_limit: Self::default_inline_instruction_limit(),
        }
    }
}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            call_depth,
            fuel,
            interpreter,
            #[cfg(feature = "runtime-jit")]
            inline_instruction_limit,
        } = self;
        #[cfg(feature = "runtime-jit")]
        polytime_runtime::set_jit_inline_instruction_limit(
            inline_instruction_limit,
        );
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
            lane,
            // `consume_fuel` is off here exactly as it is off on the engine
            // this one is placed beside, and it is said once, as a flag. The
            // sentinel is only how this engine spells "off" on its own
            // command line: nothing below it re-derives the answer from the
            // number, because a domain call hands its callee the remaining
            // budget and that is never the sentinel it started at.
            limits: Limits {
                call_depth,
                fuel,
                metered: fuel != Self::default_fuel(),
            },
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
    lane: PortableLane,
    limits: Limits,
}

impl TryDefault for PolytimeEngine {
    #[inline]
    fn try_default() -> Result<Self> {
        PolytimeEngineBuilder::default().build()
    }
}

impl PolytimeEngine {
    /// Returns the lane every guest of this engine retires its work on.
    #[inline]
    pub const fn lane(&self) -> PortableLane {
        self.lane
    }

    /// Creates a new [`PolytimeWorkModule`] with given file.
    pub fn load(
        &self,
        filename: impl AsRef<Path> + fmt::Debug,
    ) -> Result<PolytimeWorkModule> {
        let bytes = fs::read(filename)?;
        self.load_bytes(&bytes)
    }

    /// Creates a new [`PolytimeWorkModule`] from exact loaded bytes.
    pub fn load_bytes(&self, bytes: &[u8]) -> Result<PolytimeWorkModule> {
        self::work::load(*self, self.limits, bytes)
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
