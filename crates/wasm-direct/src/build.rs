use clap::Parser;
use wasm_direct_core::{dylib, result::Result};
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

/// Compiles every requested package and leaves an artifact for each engine.
///
/// The pass that is allowed to compile. A measured run reads an artifact by
/// name and never invokes a compiler, so every compile a measurement would
/// otherwise pay for happens here: `cargo` for the guest source, Wasmtime's
/// precompiler for a `.wasm`, and the PolyASM lowering for a `.poly`. A
/// measurement that shares a process with any of those is measuring the
/// compiler beside the guest.
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    /// Directory the compiled guest artifact is left in
    ///
    /// Without one the artifacts land in a directory that is removed when
    /// this command ends, which leaves a build with nothing to hand a later
    /// run. A build asked for by name is asked for because something else
    /// will read it, so this is where that something looks.
    #[arg(long, value_name = "DIR")]
    artifact_dir: Option<::std::path::PathBuf>,

    /// Target module package features
    #[arg(long, value_name = "FEATURE")]
    features: Option<String>,

    /// Target module path
    #[arg(value_name = "PATH")]
    files: Vec<::std::path::PathBuf>,

    /// Target module package
    #[arg(long, value_name = "PACKAGE")]
    package: Vec<String>,

    #[cfg(feature = "dylib-polytime")]
    #[command(flatten)]
    polytime: polytime::PolytimeEngineBuilder,

    /// Target module profile
    #[arg(long, value_name = "PROFILE", default_value = "dev")]
    profile: String,

    /// Target triple
    #[arg(long, value_name = "TARGET")]
    target: Vec<String>,

    /// Target toolchain
    #[arg(long, value_name = "TOOLCHAIN")]
    toolchain: Option<String>,

    #[cfg(feature = "dylib-wasm-wasmtime")]
    #[command(flatten)]
    wasmtime: dylib::wasmtime::WasmtimeEngineBuilder,
}

/// What a build is asked to produce, and where.
///
/// Held by reference rather than owned so the same values serve the build
/// command and the build half of a run, and the two cannot drift into asking
/// `cargo` for different things.
pub(super) struct Request<'a> {
    /// The directory artifacts are left in, or `None` for a disposable one.
    pub(super) artifact_dir: Option<&'a ::std::path::Path>,
    /// The package feature list, where one is selected.
    pub(super) features: Option<&'a str>,
    /// Every package to compile.
    pub(super) package: &'a [String],
    /// The cargo profile the guest is compiled under.
    pub(super) profile: &'a str,
    /// Every target triple to compile for.
    pub(super) target: &'a [String],
    /// The toolchain that carries the requested target, where one is named.
    pub(super) toolchain: Option<&'a str>,
}

impl Request<'_> {
    /// Compiles every requested package into `files`.
    ///
    /// The returned guard owns the disposable directory where no explicit one
    /// is asked for, so the caller keeps the artifacts alive by holding it.
    /// Files handed in directly are left alone: a path names an artifact on
    /// its own, so compiling would answer a question nobody asked.
    pub(super) fn compile(
        &self,
        files: &mut Vec<::std::path::PathBuf>,
    ) -> Result<Option<::tempfile::TempDir>> {
        if files.is_empty() {
            crate::guest::Build {
                artifact_dir: self.artifact_dir,
                features: self.features,
                package: self.package,
                profile: self.profile,
                target: self.target,
                toolchain: self.toolchain,
            }
            .run(files)
        } else {
            Ok(None)
        }
    }
}

/// Leaves a precompiled Wasmtime artifact beside every `.wasm`.
///
/// Wasmtime's `Module::new` compiles, so a measured pass handed a `.wasm`
/// compiles inside the measurement. The compile belongs to whatever runs
/// `cargo`, and the measured pass is handed the `.cwasm` by name. Without
/// an artifact directory there is nowhere to leave one, so nothing is written.
#[cfg(feature = "dylib-wasm-wasmtime")]
pub(super) fn precompile_wasm(
    engine: &dylib::wasmtime::WasmtimeEngine,
    files: &[::std::path::PathBuf],
    dir: &::std::path::Path,
) -> Result<()> {
    for source in files {
        if source.extension().is_none_or(|ext| ext != "wasm") {
            continue;
        }
        let destination = dir.join(
            source.with_extension("cwasm").file_name().ok_or_else(|| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?,
        );
        engine.precompile_module_file(source, &destination)?;
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Precompiled a Wasmtime artifact: {}",
            destination.display(),
        );
    }
    Ok(())
}

/// Leaves a lowered shared object beside every `.poly`.
///
/// The PolyASM lowering is the same kind of compile as Wasmtime's, and it is
/// kept out of a measured pass for the same reason.
#[cfg(feature = "dylib-polytime")]
pub(super) fn precompile_polytime(
    engine: &polytime::PolytimeEngine,
    files: &[::std::path::PathBuf],
    dir: &::std::path::Path,
) -> Result<()> {
    for source in files {
        if source.extension().is_none_or(|ext| ext != "poly") {
            continue;
        }
        let destination = dir.join(
            source.with_extension("so").file_name().ok_or_else(|| {
                ::wasm_direct_core::error::Error::from_kind(
                    ::wasm_direct_core::error::ErrorKind::InvalidData,
                )
            })?,
        );
        polytime::compile_shared_object(
            source,
            &destination,
            engine.emitter(),
            engine.shape(),
        )?;
        #[cfg(feature = "tracing")]
        ::tracing::debug!(
            "Compiled a PolyASM shared object: {}",
            destination.display(),
        );
    }
    Ok(())
}

impl Builder {
    /// Compiles and precompiles, and stops there.
    ///
    /// The log destination is installed here rather than left to a runtime
    /// this command stands none of. What a build records is what a later
    /// comparison reads back: which artifact it wrote, what it refused, and
    /// the fingerprint that says whether two artifacts are the same bytes.
    /// Without the installation every one of those events reaches a
    /// subscriber no one made, and the build answers a status and nothing
    /// else. It is the same function the runtime path takes, so the two doors
    /// agree on what a level means.
    pub(super) fn handle(
        self,
        rt: ::wasm_direct_core::RuntimeBuilder,
    ) -> Result<()> {
        #[cfg(feature = "tracing")]
        ::wasm_direct_core::edma::EDMABuilder::observe(rt.edma.openark);
        #[cfg(not(feature = "tracing"))]
        drop(rt);

        let Self {
            artifact_dir,
            features,
            mut files,
            package,
            #[cfg(feature = "dylib-polytime")]
            polytime,
            profile,
            target,
            toolchain,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
        } = self;

        let temp = Request {
            artifact_dir: artifact_dir.as_deref(),
            features: features.as_deref(),
            package: &package,
            profile: &profile,
            target: &target,
            toolchain: toolchain.as_deref(),
        }
        .compile(&mut files)?;

        if let Some(dir) = artifact_dir.as_deref() {
            #[cfg(feature = "dylib-wasm-wasmtime")]
            self::precompile_wasm(&wasmtime.build()?, &files, dir)?;
            #[cfg(feature = "dylib-polytime")]
            self::precompile_polytime(&polytime.build()?, &files, dir)?;
        }

        drop(temp);
        Ok(())
    }
}

cfg_select! {
    feature = "dylib-polytime" => {
        /// Reserves the guest memory an emitted image runs against.
        ///
        /// The reservation is handed to the template so it outlives every work
        /// cut from it. A `.poly` beside the object is what the reservation is
        /// sized from, because the container carries the whole of the guest's
        /// linear memory in bytes and the object does not.
        ///
        /// The absence of that file is an absence and not an answer. It used
        /// to be read as one: no `.poly` found meant the native guest which
        /// addresses no guest memory, so an emitted image whose container was
        /// moved, renamed or never copied was entered with no mapping under
        /// it. Its accesses are absolute constants, so the first one reaches
        /// an address nothing mapped and the process dies of signal eleven
        /// before a single work reports anything. Every measuring script here
        /// reads that status as the guest having failed, when what failed is
        /// the path it was handed.
        ///
        /// So the image is asked instead of the filesystem. An object that
        /// reaches guest memory imports the base of it, and one that does not
        /// is the native guest that genuinely needs nothing, which is the one
        /// distinction the absence of a file cannot draw on its own.
        pub(super) fn reserve_guest(
            object: &::std::path::Path,
            poly: Option<&::std::path::Path>,
        ) -> Result<Option<dylib::native::Reserved>> {
            let Some(poly) = poly else {
                if !polytime::addresses_guest_memory(object)? {
                    return Ok(None);
                }
                let sought = object.with_extension("poly");
                ::wasm_direct_core::error::bail!(
                    NotFound,
                    "{} addresses guest memory and no container stands beside \
                     it to size the reservation from, so entering it would \
                     take every access to an address nothing mapped: the \
                     container this object was emitted from belongs at {}",
                    object.display(),
                    sought.display(),
                )
            };
            let mapping = polytime::reserve_aot_guest_memory(poly)?;
            let held: dylib::native::Reserved = ::std::sync::Arc::new(mapping);
            Ok(Some(held))
        }
    },
    _ => {
        /// Answers no reservation, because this build emits no PolyASM image.
        ///
        /// The paths are taken and dropped so the two arms agree on what they
        /// are handed. A build with no PolyASM engine opens no emitted image,
        /// so there is no image here to ask what it addresses.
        pub(super) fn reserve_guest(
            _object: &::std::path::Path,
            _poly: Option<&::std::path::Path>,
        ) -> Result<Option<dylib::native::Reserved>> {
            Ok(None)
        }
    }
}
