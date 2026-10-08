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

/// Breaks the procedure with a refusal that states its words and its place.
///
/// The one place forty-one refusals of this crate are stated from. It answers
/// `wasm_direct_core::error::bail!` and nothing else: that macro now hands its
/// words to a `tracing` event where one is linked, to standard error where
/// `std` is linked and `tracing` is not, and to a named-but-unsaid binding
/// where neither is, so a measurement build states the words and the source
/// coordinate without this crate saying them a second time.
///
/// It stays as a name of its own rather than being spelled away at the forty
/// call sites, because what a refusal says is a property of this crate and
/// the day it has to say something the common macro does not, one body
/// changes and no call site does. That is the whole of what it bought when
/// the words were dropped and the whole of what it buys now that they are
/// not.
macro_rules! refuse {
    ($($arg:tt)*) => {
        return ::core::result::Result::Err(refused!($($arg)*))
    };
}

/// Answers a refusal that states its words and its place, without returning.
///
/// The half of [`refuse`] that a caller holds rather than propagates: a
/// `map_err`, an `ok_or_else`, a branch that answers a refusal into a field.
/// The two are one macro and one text so a refusal cannot say one thing where
/// it is returned and another where it is held.
///
/// The coordinate is the call site's own: `wasm_direct_core::error::error!`
/// reaches a `#[track_caller]` constructor, and this macro expands where it is
/// written, so [`::core::panic::Location::caller`] there names the branch that
/// refused and not one line every branch shares.
macro_rules! refused {
    ($($arg:tt)*) => {
        ::wasm_direct_core::error::error!($($arg)*)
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
#[cfg(not(target_arch = "arm"))]
mod object;
#[cfg(target_arch = "arm")]
mod object { pub(crate) use ::polytime_machine_host::library::OffloadBinding; }
mod operator;
#[cfg(feature = "std")]
mod offload;
mod publish;
mod symbol;
#[cfg(feature = "std")]
mod wasm;
#[cfg(feature = "std")]
mod work;

/// Answers that a build without `tracing` leaves a value unsaid.
///
/// The events of this crate go through `tracing` alone, so a build without
/// that feature owns values whose only reader is an event it holds none of.
/// Taking each by name says where it ends: the configuration refuses it a
/// writer, and the event beside the call is the one that prints.
#[cfg(not(feature = "tracing"))]
#[inline(always)]
pub(crate) fn unsaid<T: ?Sized>(_value: &T) {}

/// `String` is named by nothing *this module* writes and by everything
/// `clap` derives here: a `default_value_t` expands to one in this scope,
/// so the type has to be imported wherever the derive is enabled and is
/// idle wherever it is not. `emitter` and `object` write `String`
/// themselves and import it themselves. `ToOwned` stands beside it for the
/// same reason: a `value_enum` default expands to a `to_owned` call.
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
use wasm_direct_core::{default::TryDefault, result::Result};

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
/// `emitter` names which lowering writes the bytes, and there is one lowering
/// left to decide between: the route through `polytime-jit` went with that
/// crate, so what a guest is emitted by is the machine that owns the silicon
/// it is emitted for. `shape` is what the passes are asked to decide about
/// every body before one instruction is written, and it is a parameter rather
/// than this crate's own preference because the same policy has to reach the
/// stepped lane: an artifact emitted under one policy and compared against a
/// run stepped under another differs in what it was asked.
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
    shape: &::polytime_backend_jit::analysis::ShapeOptions,
) -> Result<()> {
    match emitter {
        Emitter::MachineHost => {
            self::emitter::compile_shared_object(poly, out, shape)
        }
        Emitter::Llvm => {
            #[cfg(feature = "llvm")]
            {
                ::polytime_llvm_aot::compile_shared_object(poly, out, shape)
            }
            #[cfg(not(feature = "llvm"))]
            {
                refuse!(
                    Unsupported,
                    "this build carries the machine-host emitter alone"
                )
            }
        }
    }
}

/// Compiles one `.poly` container into a standalone WebAssembly module.
///
/// The container remains the authority for its initialized data, pointer
/// width, work names and lifecycle records. The target machine only spells
/// those linked records as WebAssembly instructions; it does not synthesize a
/// second work table from whichever bodies happened to lower.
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
) -> Result<::polytime_machine_host::sys::linux::virtual_memory::GuestMapping> {
    use ::wasm_direct_core::primitive::Primitive;

    let progress = ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some();
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve reads container"); }; }

    let bytes_read = fs::read(poly)?;
    let container =
        map_result(::polytime_core::portable::container::decode(&bytes_read))?;
    let width = self::emitter::pointer_width(&bytes_read)?;
    let stack = ::polytime_machine_host::portable::memory::stack_top_for(width);
    let Some(bytes) = stack
        .map(|stack| container.header.memory_bytes.max(stack))
        .and_then(Primitive::try_to_usize)
    else {
        refuse!(
            OutOfMemory,
            "the image asks for more guest memory than this host addresses"
        )
    };
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve maps {bytes} bytes"); }; }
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
            refused!(
                OutOfMemory,
                "the kernel places no reservation of {bytes} guest bytes"
            )
        })?;
    let base = reserved.base();
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve commits memory"); }; }
    // SAFETY: the reservation is just made at this address for this length.
    unsafe {
        ::polytime_machine_host::sys::linux::virtual_memory::commit_at(
            base, bytes,
        )
    }
    .map_err(|_| {
        refused!(
            OutOfMemory,
            "the kernel commits none of the {bytes} reserved guest bytes"
        )
    })?;
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve links image"); }; }
    let runtime = ::polytime::Runtime::<(), (), (), ()>::default();
    let artifact = map_result(runtime.image(
        &bytes_read,
        ::polytime_machine_host::portable::memory::stack_base_for(width),
    ))?;
    let image = artifact.data();
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve copies {} bytes", image.len()); }; }
    // The two were reconciled by taking the smaller of them, which copies
    // what fits and says nothing about the rest. What the rest is is the tail
    // of the guest's own initialized data, and a guest reads an uncopied tail
    // as zeros: its statics stand at their const initializers' addresses
    // holding none of the bytes those initializers wrote, which is an absence
    // answered as a number rather than refused.
    if image.len() > bytes {
        refuse!(
            OutOfMemory,
            "the linker placed {} bytes of guest data and this host reserves \
             {bytes}, so the data past the reservation would be read as zero \
             rather than as what the linker placed there",
            image.len(),
        )
    }
    // SAFETY: the reservation is committed for `bytes` at `base`, and the
    // image is no wider than that, which is what the refusal above settles.
    unsafe {
        ::core::ptr::copy_nonoverlapping(image.as_ptr(), base, image.len());
    }
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve protects read-only data"); }; }
    self::keep_read_only(base, bytes, artifact.read_only())?;
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT reserve ready"); }; }
    Ok(reserved)
}

/// Makes the object lane refuse the writes the image itself forbids.
///
/// The stepping lane asks the host to keep the linker's non-writable extent
/// and stops testing once it has it. This lane emits no test at all, so
/// without this the one store that lane refuses this lane performs, and one
/// body gets two answers depending on which lane retired it. A guest that
/// wrote where its own image says it may not would then be a measurement that
/// ran to exit zero while the other lane called the same run trapped.
///
/// Each extent is the linker's own and is narrowed inward to whole pages
/// here, because a page is the smallest thing a host can refuse and a page
/// reaching past the extent would refuse a byte the image allows. An extent
/// too short to hold one page therefore keeps nothing, and that is a guest
/// whose non-writable objects do not fill a page rather than a failure.
///
/// # Why every extent and never one hull
///
/// The extents arrive as a list and were folded into `[first.start ..
/// last.end]` before being kept. A linked image puts its writable heap
/// between two runs of non-writable objects as often as not, and that fold
/// put the heap inside the window: a guest with a writable heap window of one
/// page had its first allocation land thirteen thousand bytes past the end of
/// it, and the run died inside the allocator rather than at any store the
/// image forbids.
///
/// So each extent is kept on its own, which is the answer the list already
/// held. It costs one call per extent, before the guest is entered. What it
/// buys is enforced by the page table, so no step of the run pays for it.
fn keep_read_only(
    base: *mut u8,
    bytes: usize,
    read_only: &[::core::ops::Range<usize>],
) -> Result<()> {
    use ::polytime_machine_host::sys::linux::virtual_memory;

    for extent in read_only {
        if extent.end > bytes {
            refuse!(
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
            refused!(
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
        cfg!(feature = "runtime-interpreter")
    }

    /// The width of the machine this process runs on, which is the width a
    /// width-unfixed image takes when a caller names none.
    #[inline]
    const fn default_width() -> ::polyasm_format::syscall::PointerWidth {
        if cfg!(target_pointer_width = "64") {
            ::polyasm_format::syscall::PointerWidth::Bits64
        } else {
            ::polyasm_format::syscall::PointerWidth::Bits32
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
    /// A lane this build never compiled cannot be offered, and answering the
    /// request on the other lane is exactly the substitution these knobs
    /// exist to prevent. Which lanes exist is what the combination
    /// `polytime` names decides, and `cfg!` is the one place that
    /// knows whether the crate behind one is linked in at all.
    pub fn build(&self) -> Result<PolytimeEngine> {
        let &Self {
            emitter,
            interpreter,
            shape,
            width,
        } = self;
        if interpreter && !cfg!(feature = "runtime-interpreter") {
            refuse!(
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
    /// Declared and not discovered: a run that quietly drops to stepping
    /// reports interpreted time under a compiled lane's name, so what a
    /// measurement is taken on is read off the engine rather than off the
    /// guest that happened to be loaded.
    #[inline]
    pub const fn interpreter(&self) -> bool {
        self.interpreter
    }

    /// Returns what the shape passes decide about every body this engine
    /// reaches.
    ///
    /// Read off the engine by both lanes, so an artifact emitted under one
    /// policy and a stepped run asked for another cannot be reported as one
    /// measurement.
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
            refused!(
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
            refuse!(InvalidInput, "{} names a directory to port", poly.display())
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
        #[cfg(feature = "runtime-interpreter")]
        let module = self::work::load(bytes, self.shape);
        #[cfg(not(feature = "runtime-interpreter"))]
        let module = self::work::load(bytes);
        module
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
