//! The two lanes one PolyASM container answers, and the one door above them.
//!
//! A container is entered by emitting it into a shared object and loading the
//! image, or by decoding it in this process and entering it where it stands.
//! Which of the two a measurement was taken on is the whole of what the
//! measurement is *of*, so the lane is declared by [`PolytimeMode`], carried by
//! [`PolytimeLane`], and read off that one value by every host above.
//!
//! It stands here rather than in a host, because both lanes are this crate's:
//! the image is written by [`crate::compile_shared_object`] under this
//! engine's emitter and shape policy, the reservation an image runs against is
//! [`crate::reserve_aot_guest_memory`], and the in-process lane is
//! [`crate::work`]. A host that assembled the two would be writing this
//! crate's rules a second time, and the binary that did wrote them three times
//! and disagreed with itself: one command read the interpreter flag, one read
//! nothing at all, and a third offered a single lane. All three then loaded
//! whatever shared object happened to lie beside the container.
//!
//! # The emitted image is the run's own
//!
//! [`PolytimeLane::open`] emits into a directory the lane makes and removes,
//! and loads the image it just wrote. A lane that took a sibling `.so` answers
//! "did this run compile?" with whatever an earlier run, an earlier revision or
//! another engine's flags left in the directory, which is a measurement of a
//! stranger's artifact reported under this run's name. The container is the
//! input, the image is the output, and neither stands in for the other.

extern crate alloc;
extern crate std;

use alloc::{
    borrow::ToOwned,
    string::{String, ToString},
    vec::Vec,
};
use core::{
    ffi::c_void,
    sync::atomic::{AtomicUsize, Ordering},
};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    thread_local,
};

use wasm_direct_core::{
    dylib::{
        Symbol,
        abi::{GuestFutureLayout, GuestPoll},
        handle::GuestWorkHandle,
        native::{NativeWork, NativeWorkModule, NativeWorkTemplate},
    },
    result::Result,
};

use crate::{
    PolytimeEngine, PolytimeEngineBuilder,
    work::{JitModule, JitTemplate, JitWork},
};

/// Which lane a PolyASM container retires its instructions on.
///
/// Declared and never discovered. A run that reports one lane's name over the
/// other lane's time has recorded a falsehood, and the two lanes differ by far
/// more than a constant factor, so no reading of one recovers the other.
///
/// [`PolytimeMode::Aot`] emits the container into a shared object under this
/// engine's emitter and shape policy, into a directory the lane makes, and
/// enters the image it wrote. Every access an image forms is absolute, so a
/// work of it runs against the reservation the thread entering it made.
///
/// [`PolytimeMode::Jit`] writes nothing and loads nothing: the container is
/// decoded, linked and entered here, and each work carries a guest memory of
/// its own rather than a reservation its thread shares. Which backend retires
/// a step is what `--polytime-interpreter` admits, and a build that compiled
/// none answers this lane with a refusal rather than with the other lane.
///
/// Each variant carries one plain line of its own, because a `clap` value
/// enum prints those lines on a `--help` page: they render no markup and they
/// are read at a glance. What a lane *is* is stated above instead.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "clap", derive(::clap::ValueEnum))]
pub enum PolytimeMode {
    /// emit a shared object, then enter the emitted image
    #[default]
    Aot,
    /// enter the container in this process
    Jit,
}

impl PolytimeMode {
    /// Answers what this lane is called where a report names it.
    ///
    /// The same two words the flag takes, so a row carrying a lane and a
    /// command line declaring one are read against each other without a
    /// table between them.
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Aot => "aot",
            Self::Jit => "jit",
        }
    }
}

/// A PolyASM lane, as a host that enters a container asks for it.
#[derive(Clone, Debug)]
#[cfg_attr(feature = "clap", derive(::clap::Parser))]
#[cfg_attr(feature = "clap", group(skip))]
pub struct PolytimeLaneBuilder {
    #[cfg_attr(feature = "clap", command(flatten))]
    engine: PolytimeEngineBuilder,

    /// Which lane a PolyASM container is entered on
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-mode",
            env = "POLYTIME_MODE",
            value_enum,
            default_value_t = PolytimeMode::Aot,
        )
    )]
    mode: PolytimeMode,

    /// Where a stepped run writes its warm-up record: dynamic steps per
    /// program step, calls per record and the captured calls a lifted region
    /// is admitted against
    #[cfg(feature = "runtime-interpreter")]
    #[cfg_attr(
        feature = "clap",
        arg(long = "polytime-observe", value_name = "DIR")
    )]
    observe: Option<::std::path::PathBuf>,
}

impl Default for PolytimeLaneBuilder {
    #[inline]
    fn default() -> Self {
        Self {
            engine: PolytimeEngineBuilder::default(),
            mode: PolytimeMode::default(),
            #[cfg(feature = "runtime-interpreter")]
            observe: None,
        }
    }
}

impl PolytimeLaneBuilder {
    /// Creates a [`PolytimeLane`], and makes what the declared lane needs.
    ///
    /// A lane this build retires no step on is refused here rather than where
    /// a guest is entered, because the refusal is a property of the build and
    /// the flags and is knowable before a container is read. The directory the
    /// emitted lane writes into is made here for the same reason: a run that
    /// cannot hold its own images fails before it has measured anything.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polytime_lane_build",
        level = tracing::Level::INFO,
        skip(),
        err(Display),
    ))]
    pub fn build(&self) -> Result<PolytimeLane> {
        let mode = self.mode;
        let engine = self.engine.build()?;
        #[cfg(feature = "runtime-interpreter")]
        if let Some(directory) = &self.observe {
            ::polytime::observe(::polytime_machine_npu::lift::observe::recorder(
                directory.clone(),
            ));
        }

        let images = match mode {
            PolytimeMode::Aot => Some(::tempfile::TempDir::new()?),
            PolytimeMode::Jit => {
                self::steppable(&engine)?;
                None
            }
        };
        Ok(PolytimeLane {
            emitted: AtomicUsize::new(0),
            engine,
            images,
            mode,
        })
    }
}

/// The engine every container is emitted and entered through, and the lane it
/// is entered on.
pub struct PolytimeLane {
    /// How many images this lane has emitted, which is what parts their
    /// directories.
    ///
    /// Two containers of one request can carry the same file name from
    /// different directories, and a second emission sharing a directory would
    /// overwrite a file the loader has already mapped. Each image therefore
    /// gets a numbered directory of its own and keeps the container's name
    /// inside it, which is the name a profile report attributes samples to.
    emitted: AtomicUsize,

    /// The engine both lanes read their policy off.
    engine: PolytimeEngine,

    /// Where the emitted lane writes this run's images, made where the lane is
    /// declared and removed when the lane is dropped.
    ///
    /// Held for the whole run rather than per container: an image dropped
    /// early is a file `perf` reads no symbol out of afterwards, and a work
    /// lent by a template outlives the call that opened it.
    images: Option<::tempfile::TempDir>,

    /// The lane every container of this run is entered on.
    mode: PolytimeMode,
}

impl PolytimeLane {
    /// Creates the lane an embedded host serves a container on.
    ///
    /// The one place a lane is settled by what an image publishes rather than
    /// by a caller's preference. A served work is handed its request through a
    /// block allocated in the guest's own heap, and an image publishes one
    /// entry point per lifecycle role of a work and no door onto that heap:
    /// the allocator record its entry stubs reserve a work's state through is
    /// internal to the image. So a served container is entered where it
    /// stands.
    ///
    /// Nothing is refused here. A host that serves reaches this before it has
    /// been handed anything, and a refusal at that moment would stop a gateway
    /// that only ever serves guests of other engines. What the lane cannot do
    /// is answered when a container is opened on it.
    #[inline]
    #[must_use]
    pub const fn hosted(engine: PolytimeEngine) -> Self {
        Self {
            emitted: AtomicUsize::new(0),
            engine,
            images: None,
            mode: PolytimeMode::Jit,
        }
    }

    /// Returns the lane every container of this lane is entered on.
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> PolytimeMode {
        self.mode
    }

    /// Opens one container on the declared lane.
    ///
    /// The AOT lane reads work declarations from the container's sections.
    /// These declarations need no interpreted module or host placement; the
    /// emitter links and validates the executable before any work is entered.
    ///
    /// The emitted lane compiles here and loads what it just compiled, so the
    /// image a work is cut from is this process's own output and the question
    /// "did this run compile?" is answered by this call rather than by the
    /// contents of a directory.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polytime_lane_open",
        level = tracing::Level::INFO,
        skip(self),
        fields(mode = ?self.mode),
        err(Display),
    ))]
    pub fn open(&self, poly: &Path) -> Result<PolytimeModule> {
        let (held, mut works) = match self.mode {
            PolytimeMode::Aot => {
                // A width-unfixed image becomes the fixed-width image of this
                // engine's instance width here, and every stage below reads
                // that image by its path.
                let poly = &match self.images.as_ref() {
                    Some(images) => self.engine.port_file(
                        poly,
                        &images.path().join("ports").join(
                            self.emitted.fetch_add(1, Ordering::Relaxed).to_string(),
                        ),
                    )?,
                    None => poly.to_owned(),
                };
                let progress = ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some();
                if progress {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT reads work declarations");
                }
                let bytes = fs::read(poly)?;
                let works = self::aot_works(&bytes)?;
                if progress {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT found {} named works", works.len());
                }
                let (object, offloads) = self.emit(poly, &bytes)?;
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT opens shared object {}", object.display());
                }
                // SAFETY: the object is the one this call just emitted from
                // the container it was handed, so its initialization routines
                // are this crate's own emitter's output.
                let module = unsafe { self::open_object(&object) }?;
                #[cfg(feature = "llvm")]
                if let Some(resident) = &offloads
                    && matches!(self.engine.emitter(), crate::Emitter::Llvm)
                {
                    self::fill_offload_slots(&object, resident.bindings())?;
                }
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT opened shared object");
                }
                (Held::Aot {
                    module,
                    poly: poly.to_owned(),
                    offloads,
                }, works)
            }
            PolytimeMode::Jit => {
                let read = fs::read(poly)?;
                let bytes = self.engine.port(&read)?;
                self::refuse_unowned_bytes(bytes)?;
                let decoded = self.engine.load_bytes(bytes)?;
                let mut works = Vec::new();
                for id in decoded.ids() {
                    let template = decoded.get(id)?;
                    let Some((namespace, name)) = template.named() else {
                        continue;
                    };
                    works.push((
                        Symbol { namespace, name },
                        id,
                        template.manifest_bytes()?.to_vec(),
                    ));
                }
                self::steppable(&self.engine)?;
                (Held::Jit(decoded), works)
            }
        };
        works.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(PolytimeModule { held, works })
    }

    /// Emits one container into a directory this lane owns, and answers where.
    ///
    /// The initialization step of the emitted lane. Nothing here looks beside
    /// the container, so what is opened afterwards is the image these bytes
    /// produced under this engine's emitter and this engine's shape policy.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polytime_lane_emit",
        level = tracing::Level::INFO,
        skip(self, bytes),
        err(Display),
    ))]
    fn emit(&self, poly: &Path, bytes: &[u8]) -> Result<(PathBuf, Option<Arc<crate::offload::OffloadModule>>)> {
        let Some(images) = self.images.as_ref() else {
            refuse!(
                Unsupported,
                "this lane emits nothing, so {} is written nowhere",
                poly.display(),
            )
        };
        let nth = self.emitted.fetch_add(1, Ordering::Relaxed);
        let dir = images.path().join(nth.to_string());
        fs::create_dir_all(&dir)?;
        // NPU-hinted call sites bind to the offload module here; their device
        // stages compile from the calls the guest makes during warm-up, and a
        // container without one emits its plain image. Outputs stay on the
        // device until a guest access or a later call reads them;
        // `POLYTIME_LAZY=0` brings every output back as its call returns.
        // The linear class needs the LLVM lane's linear call protocol.
        let linear = matches!(self.engine.emitter(), crate::Emitter::Llvm);
        let lazy = std::env::var("POLYTIME_LAZY").map_or(true, |value| value != "0");
        let offloads = match crate::offload::open(bytes, lazy, linear) {
            Ok(module) => module.map(Arc::new),
            Err(error) => {
                #[cfg(feature = "tracing")]
                ::tracing::warn!("Polytime offload of {}: {error}; hinted calls use their source bodies",
                    poly.display());
                #[cfg(not(feature = "tracing"))] crate::unsaid(&error);
                None
            }
        };
        let object = if let Some(resident) = &offloads {
            let object = dir.join("module.so");
            match self.engine.emitter() {
                crate::Emitter::MachineHost => crate::emitter::compile_with_offloads(
                    poly, &object, self.engine.shape(), resident.bindings())?,
                crate::Emitter::Llvm => {
                    #[cfg(feature = "llvm")]
                    {
                        ::polytime_llvm_aot::compile_with_offloads(
                            poly, &object, self.engine.shape(), resident.bindings())?;
                    }
                    #[cfg(not(feature = "llvm"))]
                    { refuse!(Unsupported, "resident LLVM emission requires the llvm build feature") }
                }
            }
            #[cfg(feature = "tracing")]
            ::tracing::info!("Polytime prepared {} resident call sites", resident.call_count());
            object
        } else { self::emit_into(&self.engine, poly, &dir)? };

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Emitted a PolyASM image: {} -> {}",
            poly.display(),
            object.display(),
        );
        Ok((object, offloads))
    }
}

/// Discovers the work declarations needed by an emitted image.
/// The executable and lifecycle codecs validate their own wire formats here;
/// the AOT emitter subsequently links and checks the complete image.
fn aot_works(bytes: &[u8]) -> Result<Vec<(Symbol<String>, u32, Vec<u8>)>> {
    use ::polyasm_format::{SectionKind, executable, work};

    let container = crate::map_result(
        ::polytime_core::portable::container::decode(bytes),
    )?;
    let mut executable_section = None;
    for section in &container.sections {
        if section.standardized_kind() == SectionKind::PolytimeExecutable
            && executable_section.replace(section).is_some()
        {
            refuse!(InvalidData, "PolyASM container has multiple executable sections")
        }
    }
    let section = executable_section.ok_or_else(|| {
        refused!(InvalidData, "PolyASM container has no executable section")
    })?;
    let image = executable::decode(section).map_err(|error| {
        refused!(InvalidData, "PolyASM executable: {error}")
    })?;
    let function_count = u32::try_from(image.functions().len()).map_err(|_| {
        refused!(InvalidData, "PolyASM executable has too many functions")
    })?;
    if function_count != container.header.function_count
        || image.entry() != container.header.entry
    {
        refuse!(InvalidData, "PolyASM executable disagrees with its container header")
    }
    let lifecycle = work::decode_for_module(
        &container.sections,
        function_count,
    )
    .map_err(|error| refused!(InvalidData, "PolyASM work table: {error}"))?
    .ok_or_else(|| {
        refused!(InvalidData, "PolyASM container publishes no work table")
    })?;
    self::refuse_unowned(&image, Some(&lifecycle))?;
    let mut works = Vec::with_capacity(lifecycle.works.len());
    for work in &lifecycle.works {
        let Some(start) = usize::try_from(work.start)
            .ok()
            .and_then(|index| image.functions().get(index))
        else {
            refuse!(InvalidData, "PolyASM work start record is absent")
        };
        let Some((namespace, name)) = crate::symbol::work_label(
            start.name(),
            work::Role::Start,
        ) else {
            continue;
        };
        let manifest = ::core::ffi::CStr::from_bytes_with_nul(&work.manifest)
            .map_err(|_| {
                refused!(InvalidData, "PolyASM work publishes no valid manifest")
            })?;
        works.push((
            Symbol {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
            },
            work.id,
            manifest.to_bytes().to_vec(),
        ));
    }
    Ok(works)
}

/// Refuses an image that publishes a record its work table and
/// wasm-direct-core leave unowned, naming every such record.
///
/// [`::polytime_core::portable::link::unowned_records`] decides which records
/// those are and the linker refuses the image on the first of them. This is
/// the reader that holds the names, so the refusal a lane answers names each
/// symbol a guest published by hand rather than a record number.
fn refuse_unowned(
    image: &::polyasm_format::executable::Image,
    table: Option<&::polyasm_format::work::Table>,
) -> Result<()> {
    let unowned =
        ::polytime_core::portable::link::unowned_records(image, table);
    if unowned.is_empty() {
        return Ok(());
    }
    let named = unowned
        .iter()
        .map(|(record, name)| ::alloc::format!("`{name}` (record {record})"))
        .collect::<Vec<_>>()
        .join(", ");
    refuse!(
        PermissionDenied,
        "PolyASM image publishes {named} outside its work table and \
         wasm-direct-core; a guest publishes a function only through \
         #[export] or #[offload]"
    )
}

/// Reads one container far enough to name what it publishes, and refuses it
/// where [`refuse_unowned`] does.
fn refuse_unowned_bytes(bytes: &[u8]) -> Result<()> {
    use ::polyasm_format::{SectionKind, executable, work};

    let container = crate::map_result(
        ::polytime_core::portable::container::decode(bytes),
    )?;
    let Some(section) = container.sections.iter().find(|section| {
        section.standardized_kind() == SectionKind::PolytimeExecutable
    }) else {
        return Ok(());
    };
    let image = executable::decode(section).map_err(|error| {
        refused!(InvalidData, "PolyASM executable: {error}")
    })?;
    let function_count = u32::try_from(image.functions().len()).map_err(|_| {
        refused!(InvalidData, "PolyASM executable has too many functions")
    })?;
    let lifecycle = work::decode_for_module(&container.sections, function_count)
        .map_err(|error| refused!(InvalidData, "PolyASM work table: {error}"))?;
    self::refuse_unowned(&image, lifecycle.as_ref())
}

impl PolytimeEngine {
    /// Compiles one container into a caller-named shared object.
    ///
    /// Unlike [`Self::precompile`], the destination is exact. A multi-format
    /// build names each artifact itself so that a generated WebAssembly module
    /// can immediately become the input of the Wasmtime precompiler without
    /// rediscovering it from a directory.
    pub fn compile_shared_object(
        &self,
        source: &Path,
        destination: &Path,
    ) -> Result<()> {
        let ports = ::tempfile::TempDir::new()?;
        crate::compile_shared_object(
            &self.port_file(source, ports.path())?,
            destination,
            self.emitter(),
            self.shape(),
        )
    }

    /// Compiles one container into a standalone WebAssembly module.
    pub fn compile_wasm(
        &self,
        source: &Path,
        destination: &Path,
    ) -> Result<()> {
        let ports = ::tempfile::TempDir::new()?;
        crate::compile_wasm_module(
            &self.port_file(source, ports.path())?,
            destination,
            self.shape(),
        )
    }

    /// Leaves an emitted image for every container, in a directory a caller
    /// names.
    ///
    /// What a build command does and what no run does. An image left where a
    /// later process finds it is an artifact for a reader, a disassembler or a
    /// debugger, and never an input a measurement takes: [`PolytimeLane`]
    /// emits its own, so nothing written here is loaded by the lane.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polytime_precompile",
        level = tracing::Level::INFO,
        skip(self),
        err(Display),
    ))]
    pub fn precompile(&self, files: &[PathBuf], dir: &Path) -> Result<()> {
        let ports = ::tempfile::TempDir::new()?;
        for source in files {
            if source.extension().is_none_or(|ext| ext != "poly") {
                continue;
            }
            let destination = self::emit_into(
                self,
                &self.port_file(source, ports.path())?,
                dir,
            )?;

            #[cfg(feature = "tracing")]
            ::tracing::debug!(
                "Compiled a PolyASM shared object: {}",
                destination.display(),
            );
            #[cfg(not(feature = "tracing"))]
            drop(destination);
        }
        Ok(())
    }
}

/// Refuses an in-process lane this build retires no step on.
///
/// The lane that can be absent. What steps a body in this process is the
/// backend `--polytime-interpreter` admits, and a build that compiled none
/// answers every work with `LaneUnavailable` once the container has already
/// been decoded, the routes registered and the request accepted. Asked here,
/// the same fact is a refusal that names the two ways out.
fn steppable(engine: &PolytimeEngine) -> Result<()> {
    if engine.interpreter() {
        return Ok(());
    }
    refuse!(
        Unsupported,
        "the in-process lane retires no step in this build, so a container \
         cannot be entered on it: name `--polytime-mode aot` to enter the \
         image this run emits, or build with `runtime-interpreter` and pass \
         `--polytime-interpreter` to step one",
    )
}

/// Emits one container into `dir`, and answers where the image landed.
///
/// The one call that turns a container into an image, so the emitter and the
/// shape policy an image was written under are this engine's on every door
/// that writes one.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polytime_emit_into",
    level = tracing::Level::INFO,
    skip(engine),
    err(Display),
))]
fn emit_into(
    engine: &PolytimeEngine,
    poly: &Path,
    dir: &Path,
) -> Result<PathBuf> {
    let Some(name) =
        poly.with_extension("so").file_name().map(ToOwned::to_owned)
    else {
        refuse!(
            InvalidInput,
            "{} names no file to emit an image from",
            poly.display(),
        )
    };
    let object = dir.join(name);
    crate::compile_shared_object(poly, &object, engine.emitter(), engine.shape())?;
    Ok(object)
}

/// Opens one native module, and refuses what this process cannot enter.
///
/// The door every host opens a shared object through. An object that reaches
/// guest memory is an emitted PolyASM image: it forms every access against an
/// absolute address standing in a reservation its own thread made, so entering
/// one as a plain native guest takes the first access to memory nothing mapped
/// and the process dies of signal eleven before any work reports anything.
/// Every measuring script reads that status as the guest having failed, when
/// what failed is which lane the object was handed to.
///
/// The image is asked rather than the filesystem. An object that reaches guest
/// memory imports the base of it, and one that does not is a native guest that
/// genuinely needs no mapping, which is the one distinction a `.poly` lying
/// beside the object cannot draw: a container that was moved, renamed or never
/// copied looks exactly like a guest that never had one.
///
/// An image is entered through [`PolytimeLane`] and through nothing else, and
/// the lane emits its own, so the refusal names the container instead of the
/// image.
///
/// # Safety
///
/// The obligation is [`NativeWorkModule::new`]'s: opening a library runs its
/// initialization routines, which is conceptually a call of an unknown foreign
/// function, and unloading it runs its termination routines.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polytime_open_native",
    level = tracing::Level::INFO,
    skip(),
    err(Display, level = tracing::Level::WARN),
))]
pub unsafe fn open_native(object: &Path) -> Result<NativeWorkModule> {
    if crate::addresses_guest_memory(object)? {
        refuse!(
            InvalidInput,
            "{} addresses guest memory, so it is a PolyASM image emitted from \
             a container and not a native guest: hand this command the \
             container it was emitted from, which is the input the PolyASM \
             lane takes, and the image entered is the one that lane writes",
            object.display(),
        )
    }
    // SAFETY: the obligation is forwarded whole to this caller.
    unsafe { self::open_object(object) }
}

/// Opens one shared object a guest of it is entered through.
///
/// The half [`open_native`] shares with the lane that emits its own images. An
/// emitted image reaches guest memory and a native guest does not, which is
/// the whole of what parts the two doors; everything after that question is
/// this.
///
/// The library is linked with `-z now`, so every strong import of it resolves
/// at the moment it is opened, and the loader answers a library that cannot
/// with one name and a status. The boundary to
/// [`::wasm_direct_core::error::Error`] keeps the status alone, so a caller of
/// a measurement build is left holding the two words `invalid data` and
/// nothing about which file or which symbol. Asked here instead, every strong
/// import this process defines nothing for is named in the refusal: a process
/// missing thirty-six entry symbols that is told about one fixes nothing and
/// is told about the next.
///
/// # Safety
///
/// The obligation is [`open_native`]'s.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polytime_open_object",
    level = tracing::Level::INFO,
    skip(),
    err(Display, level = tracing::Level::WARN),
))]
unsafe fn open_object(object: &Path) -> Result<NativeWorkModule> {
    let progress = ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some();
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT inspects imports"); }; }
    let missing = crate::unresolved_imports(object)?;
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT inspected imports"); }; }
    if !missing.is_empty() {
        refuse!(
            InvalidInput,
            "{} strong imports of {} are defined by nothing in this process, \
             and its loader resolves every one of them at open: {missing:?}",
            missing.len(),
            object.display(),
        )
    }
    let path: ::wasm_direct_core::path::PathBuf =
        object.to_owned().try_into()?;
    if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT loads native module"); }; }
    // SAFETY: the obligation is forwarded whole to this caller.
    match unsafe { NativeWorkModule::new(&path) } {
        Ok(module) => {
            if progress { { #[cfg(feature = "tracing")] ::tracing::info!("Polytime AOT loaded native module"); }; }
            Ok(module)
        },
        Err(error) => refuse!(
            InvalidData,
            "this process opens no library at {}: {error}, and every strong \
             import of it resolves here, so what the loader refused is the \
             file itself",
            object.display(),
        ),
    }
}

/// Writes the resident call values of `bindings` into the slot table of
/// the image the LLVM emitter wrote for them, before any work of it runs.
///
/// That image reads every resident entry, context and access gate address
/// from the table ([`::polytime_llvm_aot::OFFLOAD_SLOTS_SYMBOL`]), so its
/// code stays the same from run to run and the emitter's cache serves it.
/// `RTLD_NOLOAD` answers the library [`open_object`] loaded from `object`
/// and takes one reference, which the `dlclose` below gives back.
#[cfg(feature = "llvm")]
fn fill_offload_slots(object: &Path, bindings: &[crate::object::OffloadBinding]) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let Ok(path) = alloc::ffi::CString::new(object.as_os_str().as_bytes()) else {
        refuse!(InvalidInput, "the image path {} holds a NUL byte", object.display())
    };
    let Ok(symbol) = alloc::ffi::CString::new(::polytime_llvm_aot::OFFLOAD_SLOTS_SYMBOL) else {
        refuse!(InvalidInput, "the slot table symbol holds a NUL byte")
    };
    // SAFETY: both strings are NUL-terminated and outlive the call, and
    // `RTLD_NOLOAD` runs no initialization routine.
    let handle = unsafe { ::libc::dlopen(path.as_ptr(), ::libc::RTLD_NOW | ::libc::RTLD_NOLOAD) };
    if handle.is_null() {
        refuse!(InvalidData, "this process holds no open image at {}", object.display())
    }
    // SAFETY: the handle is open and the name is NUL-terminated.
    let found = unsafe { ::libc::dlsym(handle, symbol.as_ptr()) };
    let filled = if found.is_null() {
        Err(refused!(
            InvalidData,
            "the image at {} exports no {}",
            object.display(),
            ::polytime_llvm_aot::OFFLOAD_SLOTS_SYMBOL,
        ))
    } else {
        // SAFETY: the emitter defines the symbol as `ptr ()` with the C
        // calling convention, answering a table of one `u64` per value of
        // `offload_slots` for these bindings.
        let slots: extern "C" fn() -> *mut u64 = unsafe { core::mem::transmute(found) };
        let table = slots();
        for (index, value) in ::polytime_llvm_aot::offload_slots(bindings).into_iter().enumerate() {
            // SAFETY: the table holds `SLOT_FIELDS` words per binding, and
            // no work of the image runs before this call returns.
            unsafe { table.add(index).write(value) };
        }
        Ok(())
    };
    // SAFETY: the handle came from the `dlopen` above.
    unsafe { ::libc::dlclose(handle) };
    filled
}

thread_local! {
    /// What one thread has reserved, one entry per container it has entered.
    ///
    /// A reservation is a mapping the kernel placed for the thread that asked,
    /// and an emitted body reads the base of its linear memory from a symbol
    /// standing in the calling thread's own block. So a reservation belongs to
    /// a thread and not to a run: one made on the thread that opened the image
    /// and lent to a worker would show its address to the first thread alone
    /// and leave every other thread's guest with no memory at all.
    ///
    /// Kept rather than remade, because the reservation is the guest's whole
    /// address space and the image's initialized data is copied into it.
    /// Entering one container twice on one thread against two mappings would
    /// give the second entry a fresh copy of the guest's statics and leave the
    /// first entry's guest addressing the older one.
    static RESERVED: RefCell<HashMap<PathBuf, Arc<AotMemory>>> =
        RefCell::new(HashMap::new());
}

type AotMemory =
    ::polytime_machine_host::sys::linux::virtual_memory::GuestMapping;

/// Answers what the calling thread runs one container's emitted works against,
/// reserving it the first time this thread asks.
///
/// The container and never the image, because the container's header carries
/// the whole of the guest's linear memory in bytes and the object does not.
/// That is why the emitted lane keeps the container's path beside the image it
/// wrote.
#[cfg_attr(feature = "tracing", ::tracing::instrument(
    name = "polytime_reserve",
    level = tracing::Level::INFO,
    skip(),
    err(Display),
))]
fn reserve(poly: &Path) -> Result<Arc<AotMemory>> {
    RESERVED.with(|held| {
        let mut held = held.borrow_mut();
        if let Some(reserved) = held.get(poly) {
            return Ok(reserved.clone());
        }

        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Reserving guest memory for this thread: {}",
            poly.display(),
        );

        let mapping = crate::reserve_aot_guest_memory(poly)?;
        let reserved = Arc::new(mapping);
        held.insert(poly.to_owned(), reserved.clone());
        Ok(reserved)
    })
}

/// Device placement observed at a completed guest work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResidentPhase {
    Cpu,
    Warming,
    Serving,
}

/// One container, opened on the lane a caller declared.
///
/// The two lanes are two ways of reaching the same published works, so what a
/// host does with one is what it does with the other: read the table, pick
/// works out of it by name, drive them. Nothing above this type names a lane.
pub struct PolytimeModule {
    /// What the declared lane left standing to cut works from.
    held: Held,

    /// Every named work of the container, ordered by the name it publishes.
    ///
    /// Read off the container, which is the one place a name survives the
    /// compiler: a work's numeric identity is a hash of the namespace and the
    /// name and cannot be read back. The emitted lane publishes a symbol per
    /// named work of this same table, so one reading serves both lanes.
    ///
    /// A work that answers no name is left out. That is a work no name
    /// selects rather than a container that cannot be read.
    works: Vec<(Symbol<String>, u32, Vec<u8>)>,
}

/// What one lane left standing to cut works from.
enum Held {
    /// The image this run emitted, and the container it was emitted from.
    Aot {
        /// The loaded image, which is what a work of this lane is cut from.
        module: NativeWorkModule,
        /// The container the image was emitted from, which is what every
        /// reservation this lane makes is sized from.
        poly: PathBuf,
        offloads: Option<Arc<crate::offload::OffloadModule>>,
    },
    /// The container itself, decoded onto this process's own runtime.
    Jit(JitModule),
}

impl PolytimeModule {
    /// Device placement behind this emitted module.
    pub fn resident_phase(&self) -> ResidentPhase {
        match &self.held {
            Held::Aot { offloads: Some(offloads), .. } => offloads.resident_phase(),
            _ => ResidentPhase::Cpu,
        }
    }

    /// Returns the numeric identities addressable on this lane.
    /// The emitted lane exposes works with published native entry points.
    #[must_use]
    pub fn ids(&self) -> Vec<u32> {
        match &self.held {
            Held::Aot { .. } => self.works.iter().map(|(_, id, _)| *id).collect(),
            Held::Jit(module) => module.ids(),
        }
    }

    /// Selects a work by its container identity without interpreting its
    /// application manifest as a symbol name.
    pub fn get_id(&self, id: u32) -> Result<PolytimeTemplate> {
        match &self.held {
            Held::Aot { .. } => {
                let Some((symbol, _, _)) =
                    self.works.iter().find(|(_, candidate, _)| *candidate == id)
                else {
                    refuse!(
                        NotFound,
                        "no emitted entry points for work {id:#010x}"
                    )
                };
                self.get(symbol)
            }
            Held::Jit(module) => Ok(PolytimeTemplate {
                held: TemplateHeld::Jit(module.get(id)?),
            }),
        }
    }

    /// Answers which lane this container was opened on.
    ///
    /// Read off what the open left standing rather than off a flag a caller
    /// still holds, so a report naming a lane names the lane the works it
    /// measured were cut on.
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> PolytimeMode {
        match &self.held {
            Held::Aot { .. } => PolytimeMode::Aot,
            Held::Jit(_) => PolytimeMode::Jit,
        }
    }

    /// Answers every work this container publishes, ordered by name.
    ///
    /// By name and never by position. An ordinal into this table reads as a
    /// source position and names a different work than a reader means: for the
    /// yield guest the seventh row is `epipe-stage-2` and the twenty-seventh
    /// is `yield-now-by-guest`, which is the order the names sort in rather
    /// than the order the guest's source declares them.
    #[must_use]
    pub fn symbols(&self) -> Vec<Symbol<String>> {
        self.works.iter().map(|(named, _, _)| named.clone()).collect()
    }

    /// Answers one work of this container by the name it publishes.
    #[cfg_attr(feature = "tracing", ::tracing::instrument(
        name = "polytime_module_get",
        level = tracing::Level::DEBUG,
        skip(self),
        err(Display),
    ))]
    pub fn get(&self, symbol: &Symbol<String>) -> Result<PolytimeTemplate> {
        let Some((_, id, manifest)) =
            self.works.iter().find(|(named, _, _)| named == symbol)
        else {
            refuse!(
                NotFound,
                "this container publishes no {}::{}",
                symbol.namespace,
                symbol.name,
            )
        };
        let held = match &self.held {
            Held::Aot { module, poly, offloads } => {
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT gets work {}::{}", symbol.namespace, symbol.name);
                }
                // SAFETY: the object is the one this lane emitted from the
                // container this table was read off, so a symbol it publishes
                // carries the work ABI this crate's own emitter writes.
                let template = unsafe {
                    module.get(symbol.namespace.clone(), symbol.name.clone())
                }?;
                TemplateHeld::Aot {
                    poly: poly.clone(),
                    template,
                    manifest: manifest.clone(),
                    offloads: offloads.clone(),
                }
            }
            Held::Jit(module) => TemplateHeld::Jit(module.get(*id)?),
        };
        Ok(PolytimeTemplate { held })
    }
}

/// One work of a container, on the lane the container was opened on.
pub struct PolytimeTemplate {
    held: TemplateHeld,
}

/// What one lane cuts a work from.
enum TemplateHeld {
    /// A work of the emitted image, and the container to reserve from.
    Aot {
        /// The container every work cut from this template is entered against
        /// a reservation of.
        poly: PathBuf,
        /// The published entry points of one work of the image.
        template: NativeWorkTemplate,
        /// The work's declaration read from its container before emission.
        manifest: Vec<u8>,
        offloads: Option<Arc<crate::offload::OffloadModule>>,
    },
    /// A work of the decoded container.
    Jit(JitTemplate),
}

impl PolytimeTemplate {
    /// Reads what this work publishes beside itself.
    ///
    /// The in-process lane reads it off the work's own manifest, because the
    /// manifest is a property of the work: allocating a guest memory for every
    /// candidate only to discard it is a cost a reader does not owe. An image
    /// publishes its manifest through the work state its allocator lends, so
    /// there one work is cut and dropped to read it.
    pub fn manifest<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        match &self.held {
            TemplateHeld::Aot { manifest, .. } =>
                ::serde_json::from_slice(manifest).map_err(|error| {
                    wasm_direct_core::error::error!(
                        InvalidData,
                        "invalid manifest: {error}"
                    )
                }),
            TemplateHeld::Jit(template) => template.manifest(),
        }
    }

    /// Creates one work of this template, on the calling thread.
    ///
    /// The reservation is taken here and not where the template was made,
    /// because the thread that enters a guest is the thread that has to have
    /// mapped its memory. It is bound to the template the work is cut from, so
    /// a template that holds it outlives no release of it and neither does the
    /// work, which closes the one order of operations that reaches a body
    /// whose memory is already gone.
    ///
    /// The in-process lane reserves nothing: each of its works carries a guest
    /// memory of its own.
    pub fn instantiate(&self) -> Result<PolytimeWork> {
        let mut held = match &self.held {
            TemplateHeld::Aot { poly, template, offloads, .. } => {
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT instantiates work");
                }
                let reserved = self::reserve(poly)?;
                crate::offload::reback::wait_settled(reserved.base() as usize);
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT reservation obtained");
                }
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT native work allocator enter");
                }
                let work = template.clone().holding(reserved.clone()).instantiate()?;
                if ::std::env::var_os("POLYTIME_AOT_PROGRESS").is_some() {
                    #[cfg(feature = "tracing")]
                    ::tracing::info!("Polytime AOT native work allocator returned");
                }
                WorkHeld::Aot { work, offloads: offloads.clone(), memory: reserved, poly: poly.clone() }
            }
            TemplateHeld::Jit(template) => {
                WorkHeld::Jit(template.instantiate()?)
            }
        };
        let (params, ret) = match &mut held {
            WorkHeld::Aot { work, .. } => (work.params(), work.ret()),
            WorkHeld::Jit(work) => (work.params(), work.ret()),
        };
        Ok(PolytimeWork { held, params, ret, allocations: Vec::new() })
    }
}

/// One instantiated work of a container, on either lane.
///
/// The one handle a host holds. A driver written once against
/// [`GuestWorkHandle`] reaches both lanes through it, which is what keeps the
/// lane out of every host above.
pub struct PolytimeWork {
    held: WorkHeld,
    /// The host address of the guest's parameter slot.
    ///
    /// Both lanes fix the state block when the work is cut: the image's
    /// allocator lends it once and the in-process lane maps it once. So the
    /// slot is resolved here, and every call reads one word instead of
    /// asking the lane to fold the layout again.
    params: *mut c_void,
    /// The host address of the guest's return slot, fixed for the reason
    /// [`Self::params`] is.
    ret: *const c_void,
    allocations: Vec<AotAllocation>,
}

impl Drop for PolytimeWork {
    fn drop(&mut self) {
        if let WorkHeld::Aot { memory, offloads: Some(offloads), .. } = &self.held {
            // The thread's reservation, this work (twice) and its allocations
            // hold the mapping; no other holder means the memory leaves.
            let last = Arc::strong_count(memory) <= 3 + self.allocations.len();
            if let Err(error) = offloads.release_guest_memory(memory.base(), memory.len(), last) {
                #[cfg(feature = "tracing")]
                ::tracing::warn!("resident guest release: {error}");
                #[cfg(not(feature = "tracing"))] crate::unsaid(&error);
            }
        }
        self.settle();
    }
}

impl PolytimeWork {
    /// Settles the guest memory of this finished work when no other work
    /// runs on it: the copies of the objects it read take the objects' pages.
    fn settle(&self) {
        // The thread's reservation, this work (twice: here and in its native
        // work) and its allocations hold the mapping; any other holder is
        // another work on it.
        if let WorkHeld::Aot { memory, poly, .. } = &self.held
            && Arc::strong_count(memory) <= 3 + self.allocations.len()
            && crate::offload::origin::is_loading(memory.base() as usize)
        {
            let module = poly.file_stem().and_then(|stem| stem.to_str()).unwrap_or("");
            crate::offload::reback::settle_later(memory.base(), memory.len(), module);
        }
    }
}

/// A work answer reaches the offload module: the first answer after traced
/// hinted calls ends the warm-up.
#[inline]
fn answered(polled: GuestPoll, offloads: Option<&crate::offload::OffloadModule>) -> GuestPoll {
    if let (GuestPoll::Ready, Some(offloads)) = (&polled, offloads) { offloads.answered(); }
    polled
}

type HeapEntry = unsafe extern "C" fn(*mut [u64; 3]) -> u32;

struct AotAllocation {
    words: [u64; 3],
    release: HeapEntry,
    _module: NativeWorkModule,
    _memory: Arc<AotMemory>,
}

impl Drop for AotAllocation {
    fn drop(&mut self) {
        // SAFETY: the retained module and mapping own this guest allocation.
        unsafe { (self.release)(&mut self.words); }
    }
}

/// What one lane hands a host to drive.
enum WorkHeld {
    /// A work of the emitted image.
    Aot {
        work: NativeWork,
        memory: Arc<AotMemory>,
        offloads: Option<Arc<crate::offload::OffloadModule>>,
        /// The container the work's module came from; its stem names the
        /// module in telemetry.
        poly: PathBuf,
    },
    /// A work of the decoded container.
    Jit(JitWork),
}

impl PolytimeWork {
    /// Allocates `V` through the image's heap record and returns both addresses.
    /// The work retains the allocation through its complete lifecycle.
    pub fn alloc_uninit<V>(&mut self) -> Result<(u64, *mut V)> {
        match &mut self.held {
            WorkHeld::Aot { work, memory, .. } => {
                // SAFETY: these entries are emitted with the three-word heap ABI.
                let (allocate, module) = unsafe { work.image_symbol::<HeapEntry>(b"polytime_heap_alloc") }?;
                let (release, _) = unsafe { work.image_symbol::<HeapEntry>(b"polytime_heap_dealloc") }?;
                let size = ::core::mem::size_of::<V>() as u64;
                let align = ::core::mem::align_of::<V>() as u64;
                let mut words = [size, align, 0];
                let status = unsafe { allocate(&mut words) };
                let address = words[0];
                if status != crate::global::machine_options().status_returned || address == 0 {
                    refuse!(OutOfMemory, "guest heap allocation status={status} address={address}")
                }
                let end = address.checked_add(size).ok_or_else(|| refused!(OutOfMemory, "guest allocation extent"))?;
                if end > memory.len() as u64 || address % align != 0 {
                    refuse!(InvalidData, "guest heap allocation extent or alignment")
                }
                let pointer = unsafe { memory.base().add(address as usize).cast::<V>() };
                self.allocations.push(AotAllocation {
                    words: [address, size, align], release, _module: module, _memory: memory.clone(),
                });
                Ok((address, pointer))
            }
            WorkHeld::Jit(work) => crate::map_result(work.alloc_uninit::<V>())
                .map(|(address, pointer)| (u64::from(address), pointer)),
        }
    }
}

impl GuestWorkHandle for PolytimeWork {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        match &self.held {
            WorkHeld::Aot { work, .. } => work.layout(),
            WorkHeld::Jit(work) => work.layout(),
        }
    }

    #[inline]
    fn params(&mut self) -> *mut c_void {
        self.params
    }

    #[inline]
    fn ret(&self) -> *const c_void {
        self.ret
    }

    #[inline]
    fn start(&mut self) -> GuestPoll {
        let polled = match &mut self.held {
            WorkHeld::Aot { work, offloads, .. } => self::answered(work.start(), offloads.as_deref()),
            WorkHeld::Jit(work) => work.start(),
        };
        if let GuestPoll::Ready = polled { self.settle(); }
        polled
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        let polled = match &mut self.held {
            WorkHeld::Aot { work, offloads, .. } => self::answered(work.poll(), offloads.as_deref()),
            WorkHeld::Jit(work) => work.poll(),
        };
        if let GuestPoll::Ready = polled { self.settle(); }
        polled
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        match &mut self.held {
            WorkHeld::Aot { work, .. } => work.manifest_ptr(),
            WorkHeld::Jit(work) => work.manifest_ptr(),
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        match &mut self.held {
            WorkHeld::Aot { work, .. } => work.manifest_len(),
            WorkHeld::Jit(work) => work.manifest_len(),
        }
    }
}
