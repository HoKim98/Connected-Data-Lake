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
    emitter: polytime::Emitter,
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
        polytime::compile_shared_object(source, &destination, emitter)?;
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
        let _ = rt;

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
            self::precompile_polytime(
                polytime.build()?.emitter(),
                &files,
                dir,
            )?;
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
        /// cut from it. A `.poly` beside the object is what says an emitted
        /// image is there to reserve for.
        pub(super) fn reserve_guest(
            poly: Option<&::std::path::Path>,
        ) -> Result<Option<dylib::native::Reserved>> {
            match poly {
                Some(poly) => {
                    let mapping = polytime::reserve_aot_guest_memory(poly)?;
                    let held: dylib::native::Reserved =
                        ::std::sync::Arc::new(mapping);
                    Ok(Some(held))
                }
                None => Ok(None),
            }
        }
    },
    _ => {
        /// Answers no reservation, because this build emits no PolyASM image.
        ///
        /// The path is taken and dropped so the two arms agree on what they
        /// are handed.
        pub(super) fn reserve_guest(
            _poly: Option<&::std::path::Path>,
        ) -> Result<Option<dylib::native::Reserved>> {
            Ok(None)
        }
    }
}
