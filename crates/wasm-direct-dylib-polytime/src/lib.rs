#![no_std]

extern crate alloc;
extern crate std;

/// Declares the `Host` overrides that route back to a type's `PortableHost`.
///
/// Came from `polytime-host` with [`crate::core_host`], which is the one module
/// that expands it. It lived in that crate's root because a `macro_rules!` is
/// only in scope after its definition, so it has to be declared before the
/// module that uses it, which is why it sits here and not beside the impls it
/// writes.
///
/// Both hosted providers expose the wider numeric `wasm-direct-core` table by
/// delegating to their own portable half, so that delegation is written once.
macro_rules! portable_host_override {
    () => {
        #[inline]
        fn supports_portable(&self, id: Id) -> bool {
            PortableHost::supports(self, id)
        }

        #[inline(always)]
        fn portable_call(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            site: Option<::polytime_core::portable::site::Site>,
        ) -> ::polytime_core::portable::error::Result<u64> {
            PortableHost::call(self, id, args, memory, site)
        }

        #[inline(always)]
        unsafe fn portable_call_admitted(
            &mut self,
            id: Id,
            args: &[u64],
            memory: &mut dyn PortableGuestMemory,
            site: Option<::polytime_core::portable::site::Site>,
        ) -> ::polytime_core::portable::error::Result<u64> {
            // SAFETY: the obligation is forwarded whole to this caller.
            unsafe { PortableHost::call_admitted(self, id, args, memory, site) }
        }
    };
}

mod abi;
mod consts;
mod core_host;
mod dispatch;
mod emitter;
mod global;
mod object;
mod stub;
mod work;

/// `String` is named by nothing *this module* writes and by everything
/// `clap` derives here: a `default_value_t` expands to one in this scope,
/// so the type has to be imported wherever the derive is enabled and is
/// idle wherever it is not. `emitter` and `object` write `String`
/// themselves and import it themselves.
#[allow(
    unused_imports,
    reason = "`clap`'s `default_value_t` expands to `String` in this scope, \
              so the import is read under that feature and idle without it"
)]
use alloc::{string::String, vec::Vec};
use core::fmt;
use std::{fs, path::Path};

pub use ::polyasm_format::syscall;
pub use ::polyasm_format::work::Work;
use wasm_direct_core::{default::TryDefault, result::Result};

/// Where this process maps the guest's linear memory.
///
/// Re-exported so that the binary publishing the symbol an emitted library
/// imports and the reservation that maps the memory read one value. They
/// is one constant baked into two separately compiled binaries,
/// which is an agreement by promise; this is the same constant reached
/// through the crate that makes the mapping, so a reader can see that the
/// address published and the address mapped are the same expression.
pub use self::{
    abi::LinkedCoreAbi,
    core_host::{CoreAbi, CorePortableHost, UnavailableCoreAbi, map_result},
    dispatch::host_call,
    emitter::Emitter,
    work::{
        PolytimeWork, PolytimeWorkInstance, PolytimeWorkModule,
        PolytimeWorkTemplate,
    },
};

/// Answers what one host operation is named in an emitted object.
///
/// Both sides of the boundary read this: the object leaves an undefined symbol
/// under the name for every registered operation, and the process a guest is
/// loaded into defines one under the same name. Spelled here rather than in
/// each of them, so the two cannot part.
///
/// The registered numeric identity and not the audit name the closed table
/// carries beside it. The number is what the format holds and what an emitted
/// call site is written from; the name is a label a table may respell, and it
/// is the link name of the host interface the operation reaches, so
/// reusing it would give one symbol two meanings.
#[inline]
pub fn host_call_symbol(named: u8) -> String {
    ::alloc::format!("{}{named}", self::consts::HOST_CALL_SYMBOL_PREFIX)
}

/// Compiles one `.poly` into the shared object a run then loads.
///
/// `emitter` is the whole of what a caller decides here, and there is one
/// lowering left to decide between: the route through `polytime-jit` went
/// with that crate, so what a guest is emitted by is the machine that owns
/// the silicon it is emitted for.
///
/// Which symbols the library publishes is not among what a caller decides. A
/// work is entered under the namespace and the name its own image carries, and
/// a caller that named them from the file would publish a library whose symbols
/// name a work the image does not have, which is exactly what a run then fails
/// to resolve. The harness discovers what a library published rather than
/// assuming it, so the image is the only authority needed.
pub fn compile_shared_object(
    poly: &Path,
    out: &Path,
    emitter: Emitter,
) -> Result<()> {
    match emitter {
        Emitter::MachineHost => self::emitter::compile_shared_object(poly, out),
    }
}

/// Reserves the fixed guest address space one AOT image runs in.
///
/// The image addresses its memory by absolute constant, so the reservation is
/// made once around a measurement and released when it ends rather than being
/// created and destroyed inside it.
///
/// How wide it is is the image's own answer and not a number written here. The
/// header carries the whole of the guest's linear memory in bytes (fixed by the
/// linker, since nothing grows it), so that is what is reserved. It is widened
/// to reach the private stack window when the image itself does not, because a
/// guest's stack pointer starts at the top of that window whichever lane
/// retires its steps, and a reservation that stopped below it would leave the
/// first push outside the mapping.
///
/// The runtime it reads the container with names no frontend, no plugin, no
/// backend and no placement, because asking where the linker put the guest's
/// bytes needs none of them.
pub fn reserve_aot_guest_memory(
    poly: &Path,
) -> Result<::polytime_machine_host::virtual_memory::GuestMapping> {
    use ::wasm_direct_core::primitive::{BigPrimitive, Primitive};

    let bytes_read = fs::read(poly)?;
    let container =
        map_result(::polytime_core::portable::container::decode(&bytes_read))?;
    let stack = ::polytime_machine_host::portable::memory::PORTABLE_STACK_BASE
        .checked_add(u64::from_usize(
            ::polytime_machine_host::portable::memory::PORTABLE_STACK_BYTES,
        ));
    let Some(bytes) = stack
        .map(|stack| container.header.memory_bytes().max(stack))
        .and_then(Primitive::try_to_usize)
    else {
        ::wasm_direct_core::error::bail!(
            OutOfMemory,
            "the image asks for more guest memory than this host addresses"
        )
    };
    self::global::set_guest_memory_bytes(bytes);
    // The mapping and the address an emitted guest reads are one value: it
    // publishes where the kernel placed it for exactly as long as it stands,
    // so a caller that holds this holds both and a caller that drops it has
    // neither.
    let reserved =
        ::polytime_machine_host::virtual_memory::GuestMapping::map(bytes)
            .map_err(|_| {
                ::wasm_direct_core::error::error!(
                    OutOfMemory,
                    "the kernel places no reservation of {bytes} guest bytes"
                )
            })?;
    let base = reserved.base();
    // SAFETY: the reservation is just made at this address for this length.
    unsafe { ::polytime_machine_host::virtual_memory::commit_at(base, bytes) }
        .map_err(|_| {
            ::wasm_direct_core::error::error!(
                OutOfMemory,
                "the kernel commits none of the {bytes} reserved guest bytes"
            )
        })?;
    let runtime = ::polytime::Runtime::<(), (), (), ()>::default();
    let artifact = map_result(runtime.image(&bytes_read))?;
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
    /// One lowering answers this: the route through `polytime-jit` went
    /// with that crate, and `polytime-machine-host` carries the emission that
    /// is left. The flag stays because the question it asks is a run-time one,
    /// a second lowering is linked in beside the first and selected without
    /// rebuilding anything, so two measurements differ in the route taken and
    /// in nothing else.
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
}

impl PolytimeEngineBuilder {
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
            emitter: Emitter::default(),
            interpreter: Self::default_interpreter(),
        }
    }
}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    ///
    /// A lane this build never compiled cannot be offered, and answering the
    /// request on the other lane is exactly the substitution these knobs
    /// exist to prevent. Which lanes exist is what the combination
    /// `polytime` names decides, and `cfg!` is the one place that
    /// knows whether the crate behind one is linked in at all.
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            emitter,
            interpreter,
        } = self;
        if interpreter && !cfg!(feature = "runtime-interpreter") {
            ::wasm_direct_core::error::bail!(
                Unsupported,
                "this build compiled no stepping backend, so the interpreted \
                 lane cannot be offered",
            )
        }
        Ok(PolytimeEngine {
            emitter,
            interpreter,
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

    /// Whether a guest of this engine may retire its steps on the
    /// interpreted lane.
    interpreter: bool,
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

    /// Returns whether a guest of this engine may retire its steps on the
    /// interpreted lane.
    ///
    /// Declared and not discovered: a run that quietly drops to stepping
    /// reports interpreted time under a compiled lane's name, so what a
    /// measurement is taken on is read off the engine rather than off the
    /// guest that happened to be loaded.
    #[inline]
    pub const fn interpreter(&self) -> bool {
        self.interpreter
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
