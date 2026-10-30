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
//! engine's shape policy, the reservation an image runs against is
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
    boxed::Box,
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
        native::NativeWorkModule,
    },
    error::{bail, error},
    primitive::U64Primitive,
    result::Result,
};

use crate::{
    PolytimeEngine, PolytimeEngineBuilder,
    image::{Module, Template, Work},
    work::{JitModule, JitTemplate, JitWork},
};

/// Which lane a PolyASM container retires its instructions on.
///
/// Declared, ahead of every discovery. A run that reports one lane's name over
/// the other lane's time has recorded a falsehood, and the two lanes differ by
/// far more than a constant factor, so no reading of one recovers the other.
///
/// [`PolytimeMode::Aot`] emits the container into a shared object under this
/// engine's shape policy, into a directory the lane makes, and
/// enters the image it wrote. Every access an image forms is absolute, so a
/// work of it runs against the reservation the thread entering it made.
///
/// [`PolytimeMode::Jit`] writes zero files: the container is carried into
/// this host's code and loaded into this process's memory when the lane opens
/// it, and its works are entered there against the reservation the entering
/// thread made, exactly as an emitted image's are.
///
/// [`PolytimeMode::Interpret`] writes nothing and loads nothing: the container
/// is decoded, linked and stepped here, and each work carries a guest memory
/// of its own rather than a reservation its thread shares. Which backend
/// retires a step is what `--polytime-interpreter` admits, and a build that
/// compiled none answers this lane with a stop rather than with another lane.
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
    /// load the container's code into this process, then enter it
    Jit,
    /// step the container in this process
    Interpret,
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
            Self::Interpret => "interpret",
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

    #[cfg_attr(feature = "clap", command(flatten))]
    settings: crate::settings::PolytimeSettings,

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

    /// Guest work to start when each container opens, as namespace::name
    #[cfg_attr(
        feature = "clap",
        arg(long = "polytime-startup", env = "POLYTIME_STARTUP")
    )]
    startup: Option<String>,

    /// Whether a resident NPU deployment holds each work boundary until it
    /// serves
    #[cfg_attr(
        feature = "clap",
        arg(
            long = "polytime-npu-wait",
            env = "POLYTIME_NPU_WAIT",
            value_parser = ::clap::builder::FalseyValueParser::new(),
        )
    )]
    npu_wait: bool,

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
            settings: crate::settings::PolytimeSettings::default(),
            mode: PolytimeMode::default(),
            startup: None,
            npu_wait: false,
            #[cfg(feature = "runtime-interpreter")]
            observe: None,
        }
    }
}

impl PolytimeLaneBuilder {
    /// Returns the lane this builder declares.
    #[inline]
    #[must_use]
    pub const fn mode(&self) -> PolytimeMode {
        self.mode
    }

    /// Creates a [`PolytimeLane`], and makes what the declared lane needs.
    ///
    /// A lane this build retires no step on is stopped here rather than where
    /// a guest is entered, because the stop is a property of the build and
    /// the flags and is knowable before a container is read. The directory the
    /// emitted lane writes into is made here for the same reason: a run whose
    /// images find no home fails before it has measured anything.
    #[::wasm_direct_core::tracing::instrument(
        name = "polytime_lane_build",
        level = Level::INFO,
        err(Display),
    )]
    pub fn build(&self) -> Result<PolytimeLane> {
        crate::settings::publish(self.settings.clone());
        let mode = self.mode;
        let startup = self.startup.as_deref().map(|value| {
            let Some((namespace, name)) = value
                .split_once(crate::consts::STARTUP_SEPARATOR)
                .filter(|(namespace, name)| {
                    !namespace.is_empty() && !name.is_empty()
                })
            else {
                bail!(InvalidInput, "startup work requires namespace::name")
            };
            Ok(Symbol {
                namespace: namespace.to_owned(),
                name: name.to_owned(),
            })
        }).transpose()?;
        let engine = self.engine.build()?;
        #[cfg(feature = "runtime-interpreter")]
        if let Some(directory) = &self.observe {
            let mut machine = ::polytime_machine_npu::RngdMachine::default();
            machine.observe = Some(directory.clone());
            ::polytime::observe(::polytime_core::warm::ObserverFactory::from(
                machine,
            ));
        }

        let images = match mode {
            PolytimeMode::Aot | PolytimeMode::Jit => {
                Some(::tempfile::TempDir::new()?)
            }
            PolytimeMode::Interpret => {
                self::steppable(&engine)?;
                None
            }
        };
        Ok(PolytimeLane {
            emitted: AtomicUsize::new(0),
            engine,
            images,
            mode,
            startup,
            npu_wait: self.npu_wait,
        })
    }
}

/// The engine every container is emitted and entered through, and the lane it
/// is entered on.
pub struct PolytimeLane {
    /// How many images this lane has emitted, which is what parts their
    /// directories.
    ///
    /// Two containers of one request carry the same file name from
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

    /// The guest work the runtime retains alongside served requests.
    startup: Option<Symbol<String>>,

    /// Whether a resident NPU deployment of an emitted container holds each
    /// work boundary until it serves.
    npu_wait: bool,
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
    /// Nothing is stopped here. A host that serves reaches this before it has
    /// been handed anything, and a stop at that moment would stop a gateway
    /// that only ever serves guests of other engines. What the lane leaves
    /// open is answered when a container is opened on it.
    #[inline]
    #[must_use]
    pub const fn hosted(engine: PolytimeEngine) -> Self {
        Self {
            emitted: AtomicUsize::new(0),
            engine,
            images: None,
            mode: PolytimeMode::Interpret,
            startup: None,
            npu_wait: false,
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
    /// emitter links and checks the executable before any work is entered.
    ///
    /// The emitted lane compiles here and loads what it just compiled, so the
    /// image a work is cut from is this process's own output and the question
    /// "did this run compile?" is answered by this call rather than by the
    /// contents of a directory.
    #[::wasm_direct_core::tracing::instrument(
        name = "polytime_lane_open",
        level = Level::INFO,
        fields(mode = ?self.mode, poly = ?poly),
        err(Display),
    )]
    pub fn open(&self, poly: &Path) -> Result<PolytimeModule> {
        let (held, mut works, width) = match self.mode {
            PolytimeMode::Aot => {
                // A width-unfixed image becomes the fixed-width image of this
                // engine's instance width here, and every stage below reads
                // that image by its path.
                let poly = &match self.images.as_ref() {
                    Some(images) => self.engine.port_file(
                        poly,
                        &images.path().join("ports").join(
                            self.emitted
                                .fetch_add(1, Ordering::Relaxed)
                                .to_string(),
                        ),
                    )?,
                    None => poly.to_owned(),
                };
                let progress = crate::settings::settings().aot_progress;
                if progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT reads work declarations"
                    );
                }
                let bytes = fs::read(poly)?;
                let width = crate::emitter::pointer_width(&bytes)?;
                let works = self::aot_works(&bytes)?;
                if progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT found {} named works",
                        works.len()
                    );
                }
                let (object, offloads) = self.emit(poly, &bytes)?;
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT opens shared object {}",
                        object.display()
                    );
                }
                // SAFETY: the object is the one this call just emitted from
                // the container it was handed, so its initialization routines
                // are this crate's own emitter's output.
                let module = unsafe { self::open_object(&object) }?;
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT opened shared object"
                    );
                }
                (
                    Held::Image {
                        module: Module::Library(module),
                        poly: poly.to_owned(),
                        offloads,
                        lane: PolytimeMode::Aot,
                    },
                    works,
                    width,
                )
            }
            PolytimeMode::Jit => {
                // The width-unfixed container becomes the fixed-width one of
                // this engine's instance width; the reservation every work
                // runs against is read off it by its path.
                let poly = &match self.images.as_ref() {
                    Some(images) => self.engine.port_file(
                        poly,
                        &images.path().join("ports").join(
                            self.emitted
                                .fetch_add(1, Ordering::Relaxed)
                                .to_string(),
                        ),
                    )?,
                    None => poly.to_owned(),
                };
                let bytes = fs::read(poly)?;
                let width = crate::emitter::pointer_width(&bytes)?;
                let works = self::aot_works(&bytes)?;
                let memory = crate::emitter::load_through_llvm(&bytes)?;
                (
                    Held::Image {
                        module: Module::Memory(memory),
                        poly: poly.to_owned(),
                        offloads: None,
                        lane: PolytimeMode::Jit,
                    },
                    works,
                    width,
                )
            }
            PolytimeMode::Interpret => {
                let read = fs::read(poly)?;
                let bytes = self.engine.port(&read)?;
                self::check_unowned_bytes(bytes)?;
                let width = crate::emitter::pointer_width(bytes)?;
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
                (Held::Stepped(decoded), works, width)
            }
        };
        works.sort_by(|left, right| left.0.cmp(&right.0));
        let module = PolytimeModule { held, works, width };
        if let Some(symbol) = &self.startup {
            // 교시: "동기화나 lock 이 필요한 모든 작업은 lock 이 아니라 wasm-direct-core task spawn + pipe2 로 io_uring 이나 NVMe 와 같이 해당 작업담당자 task 를 전용으로 만들어 작업을 비동기 제출+대기하는 식으로 작업 큐를 구성해 처리해야 한다."
            crate::work::startup(&module, symbol)?;
        }
        Ok(module)
    }

    /// Emits one container into a directory this lane owns, and answers where.
    ///
    /// The initialization step of the emitted lane. Nothing here looks beside
    /// the container, so what is opened afterwards is the image these bytes
    /// produced under this engine's shape policy.
    #[::wasm_direct_core::tracing::instrument(
        name = "polytime_lane_emit",
        level = Level::INFO,
        fields(poly = ?poly),
        err(Display),
    )]
    fn emit(
        &self,
        poly: &Path,
        bytes: &[u8],
    ) -> Result<(PathBuf, Option<Arc<crate::offload::OffloadModule>>)> {
        let Some(images) = self.images.as_ref() else {
            bail!(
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
        // `--polytime-lazy=false` brings every output back as its call
        // returns.
        // The LLVM target hands every resident call site the linear call
        // protocol; the machine-host lane keeps the source call protocol.
        let linear = crate::emitter::linear_offloads();
        let lazy = crate::settings::settings().lazy;
        let offloads = match crate::offload::open(
            bytes,
            lazy,
            linear,
            self.npu_wait,
        ) {
            Ok(module) => module.map(Arc::new),
            Err(error) => {
                ::wasm_direct_core::tracing::warn!(
                    "Polytime offload of {}: {error}; hinted calls use their \
                     source bodies",
                    poly.display()
                );
                None
            }
        };
        let object = if let Some(resident) = &offloads {
            let object = dir.join("module.so");
            crate::emitter::compile_with_offloads(
                poly,
                &object,
                self.engine.shape(),
                resident.bindings(),
            )?;
            ::wasm_direct_core::tracing::info!(
                "Polytime prepared {} resident call sites",
                resident.bindings().len()
            );
            object
        } else {
            self::emit_into(&self.engine, poly, &dir)?
        };

        ::wasm_direct_core::tracing::debug!(
            "Emitted a PolyASM image: {} -> {}",
            poly.display(),
            object.display(),
        );
        Ok((object, offloads))
    }
}

/// One work an emitted image declares: its symbol, its identity and its
/// manifest bytes.
type AotWork = (Symbol<String>, u32, Vec<u8>);

/// Discovers the work declarations needed by an emitted image.
/// The executable and lifecycle codecs read their own wire formats here;
/// the AOT emitter subsequently links and checks the complete image.
fn aot_works(bytes: &[u8]) -> Result<Vec<AotWork>> {
    use ::polyasm_format::{SectionKind, executable, work};

    let container =
        crate::map_result(::polytime_core::portable::container::decode(bytes))?;
    let mut executable_section = None;
    for section in &container.sections {
        if section.standardized_kind() == SectionKind::PolytimeExecutable
            && executable_section.replace(section).is_some()
        {
            bail!(
                InvalidData,
                "PolyASM container has multiple executable sections"
            )
        }
    }
    let section = executable_section.ok_or_else(|| {
        error!(InvalidData, "PolyASM container has no executable section")
    })?;
    let image = executable::decode(section)
        .map_err(|error| error!(InvalidData, "PolyASM executable: {error}"))?;
    let function_count =
        u32::try_from(image.functions().len()).map_err(|_| {
            error!(InvalidData, "PolyASM executable has too many functions")
        })?;
    if function_count != container.header.function_count
        || image.entry() != container.header.entry
    {
        bail!(
            InvalidData,
            "PolyASM executable disagrees with its container header"
        )
    }
    let lifecycle =
        work::decode_for_module(&container.sections, function_count)
            .map_err(|error| {
                error!(InvalidData, "PolyASM work table: {error}")
            })?
            .ok_or_else(|| {
                error!(InvalidData, "PolyASM container publishes no work table")
            })?;
    self::check_unowned(&image, Some(&lifecycle))?;
    let mut works = Vec::with_capacity(lifecycle.works.len());
    for work in &lifecycle.works {
        let Some(start) = usize::try_from(work.start)
            .ok()
            .and_then(|index| image.functions().get(index))
        else {
            bail!(InvalidData, "PolyASM work start record is absent")
        };
        let Some((namespace, name)) =
            crate::symbol::work_label(start.name(), work::Role::Start)
        else {
            continue;
        };
        let manifest = ::core::ffi::CStr::from_bytes_with_nul(&work.manifest)
            .map_err(|_| {
            error!(InvalidData, "PolyASM work publishes no valid manifest")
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

/// Stops an image that publishes a record its work table and
/// wasm-direct-core leave unowned, naming every such record.
///
/// [`::polytime_core::portable::link::unowned_records`] decides which records
/// those are and the linker stops the image on the first of them. This is
/// the reader that holds the names, so the stop a lane answers names each
/// symbol a guest published by hand rather than a record number.
fn check_unowned(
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
    bail!(
        PermissionDenied,
        "PolyASM image publishes {named} outside its work table and \
         wasm-direct-core; a guest publishes a function only through \
         #[export] or #[offload]"
    )
}

/// Reads one container far enough to name what it publishes, and stops it
/// where [`check_unowned`] does.
fn check_unowned_bytes(bytes: &[u8]) -> Result<()> {
    use ::polyasm_format::{SectionKind, executable, work};

    let container =
        crate::map_result(::polytime_core::portable::container::decode(bytes))?;
    let Some(section) = container.sections.iter().find(|section| {
        section.standardized_kind() == SectionKind::PolytimeExecutable
    }) else {
        return Ok(());
    };
    let image = executable::decode(section)
        .map_err(|error| error!(InvalidData, "PolyASM executable: {error}"))?;
    let function_count =
        u32::try_from(image.functions().len()).map_err(|_| {
            error!(InvalidData, "PolyASM executable has too many functions")
        })?;
    let lifecycle =
        work::decode_for_module(&container.sections, function_count).map_err(
            |error| error!(InvalidData, "PolyASM work table: {error}"),
        )?;
    self::check_unowned(&image, lifecycle.as_ref())
}

impl PolytimeEngine {
    /// Compiles one container into a caller-named shared object.
    ///
    /// Unlike [`Self::precompile`], the destination is exact. A multi-format
    /// build names each artifact itself so that a generated WebAssembly module
    /// becomes the input of the Wasmtime precompiler at once, straight from
    /// its own path.
    pub fn compile_shared_object(
        &self,
        source: &Path,
        destination: &Path,
    ) -> Result<()> {
        let ports = ::tempfile::TempDir::new()?;
        crate::compile_shared_object(
            &self.port_file(source, ports.path())?,
            destination,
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
    /// debugger, apart from every input a measurement takes: [`PolytimeLane`]
    /// emits its own, so the lane loads none of what is written here.
    #[::wasm_direct_core::tracing::instrument(
        name = "polytime_precompile",
        level = Level::INFO,
        fields(files = ?files, dir = ?dir),
        err(Display),
    )]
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

            ::wasm_direct_core::tracing::debug!(
                "Compiled a PolyASM shared object: {}",
                destination.display(),
            );
        }
        Ok(())
    }
}

/// Stops an in-process lane this build retires no step on.
///
/// The lane a build leaves out at will. What steps a body in this process is
/// the backend `--polytime-interpreter` admits, and a build that compiled none
/// answers every work with `LaneUnavailable` once the container has already
/// been decoded, the routes registered and the request accepted. Asked here,
/// the same fact is a stop that names the two ways out.
fn steppable(engine: &PolytimeEngine) -> Result<()> {
    if engine.interpreter() {
        return Ok(());
    }
    bail!(
        Unsupported,
        "the in-process lane retires no step in this build, so a container \
         enters elsewhere: name `--polytime-mode aot` to enter the \
         image this run emits, or build with `runtime-interpreter` and pass \
         `--polytime-interpreter` to step one",
    )
}

/// Emits one container into `dir`, and answers where the image landed.
///
/// The one call that turns a container into an image, so the shape policy an
/// image was written under is this engine's on every door that writes one.
#[::wasm_direct_core::tracing::instrument(
    name = "polytime_emit_into",
    level = Level::INFO,
    fields(poly = ?poly, dir = ?dir),
    err(Display),
)]
fn emit_into(
    engine: &PolytimeEngine,
    poly: &Path,
    dir: &Path,
) -> Result<PathBuf> {
    let Some(name) =
        poly.with_extension("so").file_name().map(ToOwned::to_owned)
    else {
        bail!(
            InvalidInput,
            "{} names no file to emit an image from",
            poly.display(),
        )
    };
    let object = dir.join(name);
    crate::compile_shared_object(poly, &object, engine.shape())?;
    Ok(object)
}

/// Opens one native module, and stops what this process leaves unentered.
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
/// memory imports the base of it, and one free of that import is a native guest
/// that genuinely needs no mapping, which is the one distinction a `.poly`
/// lying beside the object leaves undrawn: a container that was moved, renamed
/// or left uncopied looks exactly like a guest that had none.
///
/// An image is entered through [`PolytimeLane`] and through nothing else, and
/// the lane emits its own, so the stop names the container instead of the
/// image.
///
/// # Safety
///
/// The obligation is [`NativeWorkModule::new`]'s: opening a library runs its
/// initialization routines, which is conceptually a call of an unknown foreign
/// function, and unloading it runs its termination routines.
#[::wasm_direct_core::tracing::instrument(
    name = "polytime_open_native",
    level = Level::INFO,
    fields(object = ?object),
    err(Display, level = Level::WARN),
)]
pub unsafe fn open_native(object: &Path) -> Result<NativeWorkModule> {
    if crate::addresses_guest_memory(object)? {
        bail!(
            InvalidInput,
            "{} addresses guest memory, so it is a PolyASM image emitted from \
             a container, apart from native guests: hand this command the \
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
/// emitted image reaches guest memory and a native guest stays clear of it,
/// which is the whole of what parts the two doors; everything after that
/// question is this.
///
/// The library is linked with `-z now`, so every strong import of it resolves
/// at the moment it is opened, and the loader answers a library with an
/// unresolved import with one name and a status. The boundary to
/// [`::wasm_direct_core::error::Error`] keeps the status alone, so a caller of
/// a measurement build is left holding the two words `invalid data` and
/// nothing about which file or which symbol. Asked here instead, every strong
/// import this process defines nothing for is named in the stop: a process
/// missing thirty-six entry symbols that is told about one fixes nothing and
/// is told about the next.
///
/// # Safety
///
/// The obligation is [`open_native`]'s.
#[::wasm_direct_core::tracing::instrument(
    name = "polytime_open_object",
    level = Level::INFO,
    fields(object = ?object),
    err(Display, level = Level::WARN),
)]
unsafe fn open_object(object: &Path) -> Result<NativeWorkModule> {
    let progress = crate::settings::settings().aot_progress;
    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT inspects imports");
    }
    let missing = crate::unresolved_imports(object)?;
    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT inspected imports");
    }
    if !missing.is_empty() {
        bail!(
            InvalidInput,
            "{} strong imports of {} are defined by nothing in this process, \
             and its loader resolves every one of them at open: {missing:?}",
            missing.len(),
            object.display(),
        )
    }
    let path: ::wasm_direct_core::path::PathBuf =
        object.to_owned().try_into()?;
    if progress {
        ::wasm_direct_core::tracing::info!("Polytime AOT loads native module");
    }
    // SAFETY: the obligation is forwarded whole to this caller.
    match unsafe { NativeWorkModule::new(&path) } {
        Ok(module) => {
            if progress {
                ::wasm_direct_core::tracing::info!(
                    "Polytime AOT loaded native module"
                );
            }
            Ok(module)
        }
        Err(error) => bail!(
            InvalidData,
            "this process opens no library at {}: {error}, and every strong \
             import of it resolves here, so what the loader stopped is the \
             file itself",
            object.display(),
        ),
    }
}

thread_local! {
    /// What one thread has reserved, one entry per container it has entered.
    ///
    /// A reservation is a mapping the kernel placed for the thread that asked,
    /// and an emitted body reads the base of its linear memory from a symbol
    /// standing in the calling thread's own block. So a reservation belongs to
    /// a thread, apart from any run: one made on the thread that opened the image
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

type AotMemory = crate::AotGuestMemory;

/// Answers what the calling thread runs one container's emitted works against,
/// reserving it the first time this thread asks.
///
/// The container, apart from the image, because the container's header
/// carries the whole of the guest's linear memory in bytes and the object
/// leaves it out.
/// That is why the emitted lane keeps the container's path beside the image it
/// wrote.
#[::wasm_direct_core::tracing::instrument(
    name = "polytime_reserve",
    level = Level::INFO,
    fields(poly = ?poly),
    err(Display),
)]
fn reserve(poly: &Path) -> Result<Arc<AotMemory>> {
    RESERVED.with(|held| {
        let mut held = held.borrow_mut();
        if let Some(reserved) = held.get(poly) {
            return Ok(reserved.clone());
        }

        ::wasm_direct_core::tracing::debug!(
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
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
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
    /// compiler: a work's numeric identity is folded one-way from the
    /// namespace and the name. The emitted lane publishes a symbol per
    /// named work of this same table, so one reading serves both lanes.
    ///
    /// A work that answers no name is left out. That is a work no name
    /// selects rather than an unreadable container.
    works: Vec<(Symbol<String>, u32, Vec<u8>)>,

    /// The pointer width of the fixed-width image the works are cut from.
    width: ::polyasm_format::syscall::PointerWidth,
}

/// What one lane left standing to cut works from.
enum Held {
    /// The image this run emitted, and the container it was emitted from.
    Image {
        /// The loaded image, which is what a work of this lane is cut from.
        module: Module,
        /// The container the image was emitted from, which is what every
        /// reservation this lane makes is sized from.
        poly: PathBuf,
        offloads: Option<Arc<crate::offload::OffloadModule>>,
        /// The compiled lane that made the image.
        lane: PolytimeMode,
    },
    /// The container itself, decoded onto this process's own runtime.
    Stepped(JitModule),
}

impl PolytimeModule {
    /// Returns the pointer width of the fixed-width image the works of this
    /// container are cut from, which is the width of every guest address a
    /// host hands a work.
    #[inline]
    #[must_use]
    pub const fn width(&self) -> ::polyasm_format::syscall::PointerWidth {
        self.width
    }

    /// Device placement behind this emitted module.
    pub fn resident_phase(&self) -> ResidentPhase {
        match &self.held {
            Held::Image {
                offloads: Some(offloads),
                ..
            } => offloads.resident_phase(),
            _ => ResidentPhase::Cpu,
        }
    }

    /// Returns the numeric identities addressable on this lane.
    /// The emitted lane exposes works with published native entry points.
    #[must_use]
    pub fn ids(&self) -> Vec<u32> {
        match &self.held {
            Held::Image { .. } => {
                self.works.iter().map(|(_, id, _)| *id).collect()
            }
            Held::Stepped(module) => module.ids(),
        }
    }

    /// Selects a work by its container identity without interpreting its
    /// application manifest as a symbol name.
    pub fn get_id(&self, id: u32) -> Result<PolytimeTemplate> {
        match &self.held {
            Held::Image { .. } => {
                let Some((symbol, _, _)) = self
                    .works
                    .iter()
                    .find(|(_, candidate, _)| *candidate == id)
                else {
                    bail!(
                        NotFound,
                        "no emitted entry points for work {id:#010x}"
                    )
                };
                self.get(symbol)
            }
            Held::Stepped(module) => Ok(PolytimeTemplate {
                held: TemplateHeld::Stepped(module.get(id)?),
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
            Held::Image { lane, .. } => *lane,
            Held::Stepped(_) => PolytimeMode::Interpret,
        }
    }

    /// Answers what this container's lane is called where a report names it.
    ///
    /// The mode's own name, and on a compiled lane the settings carry through
    /// the Cranelift frontend, that name with the frontend beside it, so a row
    /// of each frontend's code names the code it measured.
    #[inline]
    #[must_use]
    pub fn lane(&self) -> &'static str {
        match (self.mode(), crate::settings::settings().cranelift_target) {
            (PolytimeMode::Aot, true) => "aot-cranelift",
            (PolytimeMode::Jit, true) => "jit-cranelift",
            (mode, _) => mode.name(),
        }
    }

    /// Answers every work this container publishes, ordered by name.
    ///
    /// By name, apart from position. An ordinal into this table reads as a
    /// source position and names a different work than a reader means: for the
    /// yield guest the seventh row is `epipe-stage-2` and the twenty-seventh
    /// is `yield-now-by-guest`, which is the order the names sort in rather
    /// than the order the guest's source declares them.
    #[must_use]
    pub fn symbols(&self) -> Vec<Symbol<String>> {
        self.works
            .iter()
            .map(|(named, _, _)| named.clone())
            .collect()
    }

    /// Answers one work of this container by the name it publishes.
    #[::wasm_direct_core::tracing::instrument(
        name = "polytime_module_get",
        level = Level::DEBUG,
        fields(symbol = ?symbol),
        err(Display),
    )]
    pub fn get(&self, symbol: &Symbol<String>) -> Result<PolytimeTemplate> {
        let Some((_, id, manifest)) =
            self.works.iter().find(|(named, _, _)| named == symbol)
        else {
            bail!(
                NotFound,
                "this container publishes no {}::{}",
                symbol.namespace,
                symbol.name,
            )
        };
        let held = match &self.held {
            Held::Image {
                module,
                poly,
                offloads,
                ..
            } => {
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT gets work {}::{}",
                        symbol.namespace,
                        symbol.name
                    );
                }
                // SAFETY: the object is the one this lane emitted from the
                // container this table was read off, so a symbol it publishes
                // carries the work ABI this crate's own emitter writes.
                let template = unsafe {
                    module.get(symbol.namespace.clone(), symbol.name.clone())
                }?;
                TemplateHeld::Image {
                    poly: poly.clone(),
                    template,
                    manifest: manifest.clone(),
                    offloads: offloads.clone(),
                }
            }
            Held::Stepped(module) => TemplateHeld::Stepped(module.get(*id)?),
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
    Image {
        /// The container every work cut from this template is entered against
        /// a reservation of.
        poly: PathBuf,
        /// The published entry points of one work of the image.
        template: Template,
        /// The work's declaration read from its container before emission.
        manifest: Vec<u8>,
        offloads: Option<Arc<crate::offload::OffloadModule>>,
    },
    /// A work of the decoded container.
    Stepped(JitTemplate),
}

impl PolytimeTemplate {
    /// Reads what this work publishes beside itself.
    ///
    /// The in-process lane reads it off the work's own manifest, because the
    /// manifest is a property of the work: allocating a guest memory for every
    /// candidate only to discard it is a cost a reader stays clear of. An image
    /// publishes its manifest through the work state its allocator lends, so
    /// there one work is cut and dropped to read it.
    pub fn manifest<T>(&self) -> Result<T>
    where
        T: ::serde::de::DeserializeOwned,
    {
        match &self.held {
            TemplateHeld::Image { manifest, .. } => {
                ::serde_json::from_slice(manifest).map_err(|error| {
                    wasm_direct_core::error::error!(
                        InvalidData,
                        "invalid manifest: {error}"
                    )
                })
            }
            TemplateHeld::Stepped(template) => template.manifest(),
        }
    }

    /// Creates one work of this template, on the calling thread.
    ///
    /// The reservation is taken here, apart from where the template was made,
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
            TemplateHeld::Image {
                poly,
                template,
                offloads,
                ..
            } => {
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT instantiates work"
                    );
                }
                let reserved = self::reserve(poly)?;
                crate::offload::reback::wait_settled(reserved.base().addr());
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT reservation obtained"
                    );
                }
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT native work allocator enter"
                    );
                }
                let work =
                    template.clone().holding(reserved.clone()).instantiate()?;
                if crate::settings::settings().aot_progress {
                    ::wasm_direct_core::tracing::info!(
                        "Polytime AOT native work allocator returned"
                    );
                }
                WorkHeld::Image {
                    work,
                    offloads: offloads.clone(),
                    memory: reserved,
                    poly: poly.clone(),
                }
            }
            TemplateHeld::Stepped(template) => {
                WorkHeld::Stepped(Box::new(template.instantiate()?))
            }
        };
        let (params, ret) = match &mut held {
            WorkHeld::Image { work, .. } => (work.params(), work.ret()),
            WorkHeld::Stepped(work) => (work.params(), work.ret()),
        };
        Ok(PolytimeWork {
            held,
            params,
            ret,
            allocations: Vec::new(),
        })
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
        if let WorkHeld::Image {
            memory,
            offloads: Some(offloads),
            ..
        } = &self.held
        {
            // The thread's reservation, this work (twice) and its allocations
            // hold the mapping; no other holder means the memory leaves.
            let last = Arc::strong_count(memory) <= 3 + self.allocations.len();
            if let Err(error) =
                offloads.release_guest_memory(memory.base(), memory.len(), last)
            {
                ::wasm_direct_core::tracing::warn!(
                    "resident guest release: {error}"
                );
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
        if let WorkHeld::Image { memory, poly, .. } = &self.held
            && Arc::strong_count(memory) <= 3 + self.allocations.len()
            && crate::offload::origin::is_loading(memory.base().addr())
        {
            let module = poly
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("");
            crate::offload::reback::settle_later(
                memory.base(),
                memory.len(),
                module,
            );
        }
    }
}

/// A work answer reaches the offload module: the first answer after traced
/// hinted calls ends the warm-up.
#[inline]
fn answered(
    polled: GuestPoll,
    offloads: Option<&crate::offload::OffloadModule>,
) -> GuestPoll {
    if let (GuestPoll::Ready, Some(offloads)) = (&polled, offloads) {
        offloads.answered();
    }
    polled
}

type HeapEntry = unsafe extern "C" fn(*mut [u64; 3]) -> u32;

struct AotAllocation {
    words: [u64; 3],
    release: HeapEntry,
    _module: Module,
    _memory: Arc<AotMemory>,
}

impl Drop for AotAllocation {
    fn drop(&mut self) {
        // SAFETY: the retained module and mapping own this guest allocation.
        unsafe {
            (self.release)(&mut self.words);
        }
    }
}

/// What one lane hands a host to drive.
enum WorkHeld {
    /// A work of a compiled image.
    Image {
        work: Work,
        memory: Arc<AotMemory>,
        offloads: Option<Arc<crate::offload::OffloadModule>>,
        /// The container the work's module came from; its stem names the
        /// module in telemetry.
        poly: PathBuf,
    },
    /// A work of the decoded container.
    Stepped(Box<JitWork>),
}

impl PolytimeWork {
    /// Allocates `V` through the image's heap record and returns both
    /// addresses. The work retains the allocation through its complete
    /// lifecycle.
    pub fn alloc_uninit<V>(&mut self) -> Result<(u64, *mut V)> {
        self.alloc_layout(::core::alloc::Layout::new::<V>())
            .map(|(address, pointer)| (address, pointer.cast()))
    }

    /// Allocates a runtime-sized region through the guest heap.
    /// The work retains its allocation through completion and release.
    pub fn alloc_layout(&mut self, layout: ::core::alloc::Layout) -> Result<(u64, *mut u8)> {
        match &mut self.held {
            WorkHeld::Image { work, memory, .. } => {
                // SAFETY: these entries are emitted with the three-word heap
                // ABI.
                let (allocate, module) = unsafe {
                    work.image_symbol::<HeapEntry>(b"polytime_heap_alloc")
                }?;
                let (release, _) = unsafe {
                    work.image_symbol::<HeapEntry>(b"polytime_heap_dealloc")
                }?;
                let size = layout.size().to_u64();
                let align = layout.align().to_u64();
                let mut words = [size, align, 0];
                let status = unsafe { allocate(&mut words) };
                let address = words[0];
                if status != crate::global::machine_statuses().status_returned
                    || address == 0
                {
                    bail!(
                        OutOfMemory,
                        "guest heap allocation status={status} \
                         address={address}"
                    )
                }
                let end = address.checked_add(size).ok_or_else(|| {
                    error!(OutOfMemory, "guest allocation extent")
                })?;
                if end > memory.len().to_u64() || !address.is_multiple_of(align)
                {
                    bail!(
                        InvalidData,
                        "guest heap allocation extent or alignment"
                    )
                }
                let offset = usize::try_from(address).map_err(|_| {
                    error!(OutOfMemory, "guest allocation address")
                })?;
                let pointer = unsafe { memory.base().add(offset) };
                self.allocations.push(AotAllocation {
                    words: [address, size, align],
                    release,
                    _module: module,
                    _memory: memory.clone(),
                });
                Ok((address, pointer))
            }
            WorkHeld::Stepped(work) => {
                let size = u32::try_from(layout.size()).map_err(|_| error!(OutOfMemory, "guest allocation size"))?;
                let align = u32::try_from(layout.align()).map_err(|_| error!(OutOfMemory, "guest allocation alignment"))?;
                crate::map_result(work.alloc_raw(size, align))
                    .map(|(address, pointer)| (u64::from(address), pointer.cast()))
            }
        }
    }
}

impl GuestWorkHandle for PolytimeWork {
    #[inline]
    fn layout(&self) -> &GuestFutureLayout {
        match &self.held {
            WorkHeld::Image { work, .. } => work.layout(),
            WorkHeld::Stepped(work) => work.layout(),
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
            WorkHeld::Image { work, offloads, .. } => {
                self::answered(work.start(), offloads.as_deref())
            }
            WorkHeld::Stepped(work) => work.start(),
        };
        if let GuestPoll::Ready = polled {
            self.settle();
        }
        polled
    }

    #[inline]
    fn poll(&mut self) -> GuestPoll {
        let polled = match &mut self.held {
            WorkHeld::Image { work, offloads, .. } => {
                self::answered(work.poll(), offloads.as_deref())
            }
            WorkHeld::Stepped(work) => work.poll(),
        };
        if let GuestPoll::Ready = polled {
            self.settle();
        }
        polled
    }

    #[inline]
    fn manifest_ptr(&mut self) -> *const u8 {
        match &mut self.held {
            WorkHeld::Image { work, .. } => work.manifest_ptr(),
            WorkHeld::Stepped(work) => work.manifest_ptr(),
        }
    }

    #[inline]
    fn manifest_len(&mut self) -> usize {
        match &mut self.held {
            WorkHeld::Image { work, .. } => work.manifest_len(),
            WorkHeld::Stepped(work) => work.manifest_len(),
        }
    }
}
