#![no_std]
#![feature(macro_attr)]

extern crate alloc;
extern crate std;

/// Declares the `Host` overrides that route back to a type's `PortableHost`.
///
/// [`crate::core_host`] is the one module that expands it. A `macro_rules!`
/// stands in scope from its definition onward, so it sits at the crate root
/// ahead of that module.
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
#[cfg(feature = "std")]
mod lane;
cfg_select! {
    target_arch = "arm" => {
        /// The offload binding an `arm` host reads from `machine-host`.
        mod object {
            pub(crate) use ::polytime_machine_host::library::OffloadBinding;
        }
    },
    _ => {
        mod object;
    },
}
#[cfg(feature = "std")]
mod offload;
mod operator;
mod publish;
mod symbol;
#[cfg(feature = "std")]
mod wasm;
#[cfg(feature = "std")]
mod work;

/// `String` is named by everything `clap` derives here: a
/// `default_value_t` expands to one in this scope, so the type is imported
/// for the derive and idle without it. `emitter` and `object` write
/// `String` themselves and import it themselves. `ToOwned` stands beside
/// it for the same reason: a `value_enum` default expands to a `to_owned`
/// call.
#[allow(
    unused_imports,
    reason = "`clap`'s `default_value_t` expands to `String` and `to_owned` \
              in this scope, so the import is read under that feature and \
              idle without it"
)]
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use std::{fs, path::Path};

pub use ::polyasm_format::syscall;
pub use ::polyasm_format::work::Work;
use wasm_direct_core::{
    default::TryDefault,
    error::{bail, error},
    result::Result,
};

#[cfg(feature = "std")]
pub use self::lane::{
    PolytimeLane, PolytimeLaneBuilder, PolytimeMode, PolytimeModule,
    PolytimeTemplate, PolytimeWork, ResidentPhase, open_native,
};
#[cfg(feature = "std")]
pub use self::publish::{addresses_guest_memory, unresolved_imports};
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
};

/// Answers what one host operation is named in an emitted object.
///
/// Both sides of the boundary read this: the object leaves an undefined symbol
/// under the name for every registered operation, and the process a guest is
/// loaded into defines one under the same name. Spelled here once, so the two
/// always agree.
///
/// The name carries the registered numeric identity. The number is what the
/// format holds and what an emitted call site is written from; the audit name
/// the closed table carries beside it is the link name of the host interface
/// the operation reaches, so each symbol keeps one meaning.
#[inline]
pub fn host_call_symbol(named: u8) -> String {
    ::alloc::format!("{}{named}", self::consts::HOST_CALL_SYMBOL_PREFIX)
}

/// Compiles one `.poly` into the shared object a run then loads.
///
/// `emitter` names which lowering writes the bytes: the machine that owns the
/// silicon a guest is emitted for. `shape` is what the passes are asked to
/// decide about every body before one instruction is written, and it is a
/// parameter because the same policy reaches the stepped lane, so an emitted
/// artifact and a stepped run answer the same question.
///
/// The image decides which symbols the library publishes: a work is entered
/// under the namespace and the name its own image carries, and the harness
/// discovers what a library published, so the image is the one authority.
pub fn compile_shared_object(
    poly: &Path,
    out: &Path,
    emitter: Emitter,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> Result<()> {
    match emitter {
        Emitter::MachineHost => {
            self::emitter::compile_shared_object(poly, out, shape)
        }
    }
}

/// Compiles one `.poly` container into a standalone WebAssembly module.
///
/// The container remains the authority for its initialized data, pointer
/// width, work names and lifecycle records. The target machine spells those
/// linked records as WebAssembly instructions, and the work table stays the
/// container's own.
#[cfg(feature = "std")]
pub fn compile_wasm_module(
    poly: &Path,
    out: &Path,
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> Result<()> {
    self::wasm::compile(poly, out, shape)
}

/// Reserves the fixed guest address space one AOT image runs in.
///
/// The image addresses its memory by absolute constant, so the reservation is
/// made once around a measurement and released when it ends rather than being
/// created and destroyed inside it.
///
/// The image answers how wide it is. The header carries the whole of the
/// guest's linear memory in bytes (fixed by the linker, since nothing grows
/// it), so that is what is reserved. It is widened to reach the private stack
/// window, because a guest's stack pointer starts at the top of that window
/// whichever lane retires its steps, and the first push lands inside the
/// mapping.
///
/// The runtime it reads the container with names zero frontends, plugins,
/// backends and placements, because asking where the linker put the guest's
/// bytes needs none of them.
pub fn reserve_aot_guest_memory(
    poly: &Path,
) -> Result<::polytime_machine_host::sys::linux::virtual_memory::GuestMapping> {
    use ::wasm_direct_core::primitive::Primitive;

    let progress = ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some();
    if progress {
        ::wasm_direct_core::tracing::info!(
            "Polytime AOT reserve reads container"
        );
    }

    let bytes_read = fs::read(poly)?;
    let container =
        map_result(::polytime_core::portable::container::decode(&bytes_read))?;
    let width = self::emitter::pointer_width(&bytes_read)?;
    let stack = ::polytime_machine_host::portable::memory::stack_top_for(width);
    let Some(bytes) = stack
        .map(|stack| container.header.memory_bytes.max(stack))
        .and_then(Primitive::try_to_usize)
    else {
        bail!(
            OutOfMemory,
            "the image asks for more guest memory than this host addresses"
        )
    };
    if progress {
        ::wasm_direct_core::tracing::info!(
            "Polytime AOT reserve maps {bytes} bytes"
        );
    }
    self::global::set_guest_memory_bytes(bytes);
    // The mapping and the address an emitted guest reads are one value: it
    // publishes where the kernel placed it for exactly as long as it stands,
    // so a caller that holds this holds both and a caller that drops it has
    // neither.
    let reserved =
        ::polytime_machine_host::sys::linux::virtual_memory::GuestMapping::map(
            bytes,
        )
        .map_err(|_| {
            error!(
                OutOfMemory,
                "the kernel places no reservation of {bytes} guest bytes"
            )
        })?;
    let base = reserved.base();
    if progress {
        ::wasm_direct_core::tracing::info!(
            "Polytime AOT reserve commits memory"
        );
    }
    // SAFETY: the reservation is just made at this address for this length.
    unsafe {
        ::polytime_machine_host::sys::linux::virtual_memory::commit_at(
            base, bytes,
        )
    }
    .map_err(|_| {
        error!(
            OutOfMemory,
            "the kernel commits none of the {bytes} reserved guest bytes"
        )
    })?;
    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT reserve links image");
    }
    let runtime = ::polytime::Runtime::<(), (), (), ()>::default();
    let artifact = map_result(runtime.image(
        &bytes_read,
        ::polytime_machine_host::portable::memory::stack_base_for(width),
    ))?;
    let image = artifact.data();
    if progress {
        ::wasm_direct_core::tracing::info!(
            "Polytime AOT reserve copies {} bytes",
            image.len()
        );
    }
    // The two were reconciled by taking the smaller of them, which copies
    // what fits and says nothing about the rest. What the rest is is the tail
    // of the guest's own initialized data, and a guest reads an uncopied tail
    // as zeros: its statics stand at their const initializers' addresses
    // holding none of the bytes those initializers wrote, which is an absence
    // answered as a number rather than stopped.
    if image.len() > bytes {
        bail!(
            OutOfMemory,
            "the linker placed {} bytes of guest data and this host reserves \
             {bytes}, so the data past the reservation would be read as zero \
             rather than as what the linker placed there",
            image.len(),
        )
    }
    // SAFETY: the reservation is committed for `bytes` at `base`, and the
    // image is no wider than that, which is what the stop above settles.
    unsafe {
        ::core::ptr::copy_nonoverlapping(image.as_ptr(), base, image.len());
    }
    if progress {
        ::wasm_direct_core::tracing::info!(
            "Polytime AOT reserve protects read-only data"
        );
    }
    self::keep_read_only(base, bytes, artifact.read_only())?;
    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT reserve ready");
    }
    Ok(reserved)
}

/// Makes the object lane stop the writes the image itself forbids.
///
/// The stepping lane asks the host to keep the linker's non-writable extent
/// and stops testing once it has it. This lane emits zero tests, so the page
/// table stops the same stores here, and one body gets one answer whichever
/// lane retires it.
///
/// Each extent is the linker's own and is narrowed inward to whole pages
/// here, because a page is the smallest thing a host can stop, so every byte
/// the image allows stays writable. An extent shorter than one page keeps
/// zero pages: a guest whose non-writable objects fill less than a page.
///
/// # Why every extent stands on its own
///
/// A linked image puts its writable heap between two runs of non-writable
/// objects as often as not, so one hull `[first.start .. last.end]` would
/// cover the heap. Each extent is kept on its own, which is the answer the
/// list already holds. It costs one call per extent, before the guest is
/// entered, and the page table enforces it at zero cost per step.
fn keep_read_only(
    base: *mut u8,
    bytes: usize,
    read_only: &[::core::ops::Range<usize>],
) -> Result<()> {
    use ::polytime_machine_host::sys::linux::virtual_memory;

    for extent in read_only {
        if extent.end > bytes {
            bail!(
                InvalidData,
                "the image forbids writing up to {} of the {bytes} bytes \
                 this reservation covers",
                extent.end,
            )
        }
        let start = ::wasm_direct_core::page::page_size_upper(extent.start);
        let end = ::wasm_direct_core::page::page_size(extent.end);
        let Some(len) = end.checked_sub(start).filter(|len| *len > 0) else {
            continue;
        };
        let window = base.wrapping_add(start);
        // SAFETY: the reservation is live and covers `bytes`, this extent
        // ends no further than `bytes`, and narrowing moves both edges
        // inward, so this window lies inside the reservation just committed.
        unsafe {
            virtual_memory::protect_read_at(window, len)
        }
        .map_err(|_| {
            error!(
                PermissionDenied,
                "the kernel keeps none of the {len} bytes from {start} that \
                 this image forbids writing"
            )
        })?;
    }
    Ok(())
}

/// A global Polytime work engine builder.
#[derive(Copy, Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeEngineBuilder {
    /// Allow a guest to retire its steps on the interpreted lane
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-interpreter",
            env = "POLYTIME_INTERPRETER",
            default_value_t = Self::default_interpreter(),
        )
    )]
    interpreter: bool,

    /// Which lowering emits a guest of this engine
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

    /// What the shape passes decide about every body
    #[cfg_attr(feature = "clap", command(flatten))]
    shape: ::polytime_backend_jit::analysis::ShapeOptions,

    /// The pointer width a width-unfixed PolyASM image is instantiated at
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polyasm-width",
            env = "POLYASM_WIDTH",
            value_enum,
            default_value_t = Self::default_width(),
        )
    )]
    width: ::polyasm_format::syscall::PointerWidth,
}

impl PolytimeEngineBuilder {
    /// Whether the switch loop is offered when this build compiled it.
    ///
    /// A build without the `interpreter` feature has no switch loop to offer,
    /// so the default follows the build rather than contradicting it.
    #[inline]
    const fn default_interpreter() -> bool {
        cfg_select! {
            feature = "runtime-interpreter" => {
                true
            },
            _ => {
                false
            },
        }
    }

    /// The width of the machine this process runs on, which is the width a
    /// width-unfixed image takes when a caller names none.
    #[inline]
    const fn default_width() -> ::polyasm_format::syscall::PointerWidth {
        cfg_select! {
            target_pointer_width = "64" => {
                ::polyasm_format::syscall::PointerWidth::Bits64
            },
            _ => {
                ::polyasm_format::syscall::PointerWidth::Bits32
            },
        }
    }
}

impl Default for PolytimeEngineBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            emitter: Emitter::default(),
            interpreter: Self::default_interpreter(),
            shape: ::polytime_backend_jit::analysis::ShapeOptions::default(),
            width: Self::default_width(),
        }
    }
}

impl PolytimeEngineBuilder {
    /// Creates a new [`PolytimeEngine`].
    ///
    /// A lane this build compiled is the one lane offered, and these knobs
    /// keep every request on the lane it names. Which lanes exist is what the
    /// combination `polytime` names decides, and
    /// [`Self::default_interpreter`] is the one place that knows whether the
    /// crate behind one is linked in.
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            emitter,
            interpreter,
            shape,
            width,
        } = self;
        if interpreter && !Self::default_interpreter() {
            bail!(
                Unsupported,
                "this build compiled no stepping backend, so the interpreted \
                 lane cannot be offered",
            )
        }
        Ok(PolytimeEngine {
            emitter,
            interpreter,
            shape,
            width,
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

    /// What the shape passes decide about every body this engine reaches.
    shape: ::polytime_backend_jit::analysis::ShapeOptions,

    /// The pointer width every width-unfixed image of this engine is
    /// instantiated at.
    width: ::polyasm_format::syscall::PointerWidth,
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
    /// Declared on the engine, so what a measurement is taken on is read off
    /// the engine and every run reports its time under its own lane's name.
    #[inline]
    pub const fn interpreter(&self) -> bool {
        self.interpreter
    }

    /// Returns what the shape passes decide about every body this engine
    /// reaches.
    ///
    /// Read off the engine by both lanes, so an emitted artifact and a stepped
    /// run share one policy.
    #[inline]
    pub const fn shape(
        &self,
    ) -> &::polytime_backend_jit::analysis::ShapeOptions {
        &self.shape
    }

    /// Returns the pointer width every width-unfixed image of this engine is
    /// instantiated at.
    #[inline]
    pub const fn width(&self) -> ::polyasm_format::syscall::PointerWidth {
        self.width
    }

    /// Ports one image to this engine's instance width.
    ///
    /// A width-unfixed image answers its port of [`Self::width`]; a
    /// fixed-width image answers itself (`polyasm_format::port::port`).
    #[inline]
    pub fn port<'a>(&self, bytes: &'a [u8]) -> Result<&'a [u8]> {
        ::polyasm_format::port::port(bytes, self.width).map_err(|error| {
            error!(
                InvalidData,
                "porting the image to a {}-bit instance answered {error}",
                u8::from(self.width),
            )
        })
    }

    /// Ports the image at `poly` to this engine's instance width, and answers
    /// the path of the image every later stage reads.
    ///
    /// A fixed-width image answers its own path. A width-unfixed image
    /// answers the path of its port, so every stage that reads a container by
    /// path reads the instance's own fixed-width image.
    ///
    /// The port lands in the process's wasm-direct-fs root as an object under
    /// `artifacts/ports/<width>/`, and its path is the object of its contents.
    /// Every stage that keys what it keeps on the image it reads (the AOT
    /// cache, the offload cache) then keys a port the way it keys a
    /// fixed-width image, and the next open of the same port reuses what the
    /// first one emitted. Otherwise the port lands in `dir` under the same
    /// file name.
    #[cfg(feature = "std")]
    pub fn port_file(
        &self,
        poly: &Path,
        dir: &Path,
    ) -> Result<std::path::PathBuf> {
        let bytes = fs::read(poly)?;
        let ported = self.port(&bytes)?;
        if ported.len() == bytes.len() {
            return Ok(poly.to_path_buf());
        }
        let Some(name) = poly.file_name() else {
            bail!(InvalidInput, "{} names a directory to port", poly.display())
        };
        if let Some(store) = ::wasm_direct_fs::store::attached_or_default()
            && let Some(named) = name.to_str()
            && let Ok(key) = store.write(
                &::alloc::format!(
                    "artifacts/ports/{}/{named}",
                    u8::from(self.width)
                ),
                ported.to_vec(),
            )
            && let Some(path) = store.object_path(&key)
        {
            return Ok(std::path::PathBuf::from(path));
        }
        fs::create_dir_all(dir)?;
        let path = dir.join(name);
        fs::write(&path, ported)?;
        Ok(path)
    }

    /// Decodes one container from exact loaded bytes.
    ///
    /// Reached through [`PolytimeLane::open`] and by nothing else. What a
    /// caller holds is a container opened on the lane it declared, and a door
    /// that answered one lane's type directly would be a second way in that
    /// names a lane rather than declaring it.
    ///
    /// The policy is handed over only where a lane reads it. A build with no
    /// switch loop shapes nothing on this path, so it hands nothing over
    /// rather than handing over a decision that would be dropped.
    #[cfg(feature = "std")]
    #[inline]
    pub(crate) fn load_bytes(
        &self,
        bytes: &[u8],
    ) -> Result<self::work::JitModule> {
        cfg_select! {
            feature = "runtime-interpreter" => {
                self::work::load(bytes, self.shape)
            },
            _ => {
                self::work::load(bytes)
            },
        }
    }
}

/// Returns every execution-authoritative numeric work identity.
///
/// PolyASM deleted `export` and `import`, so a work carries neither a
/// namespace nor a name: the artifact addresses its table by number alone.
#[cfg(feature = "std")]
#[inline]
pub(crate) fn collect(ids: impl Iterator<Item = u32>) -> Vec<u32> {
    ids.collect()
}
