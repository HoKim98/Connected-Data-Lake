use clap::{Parser, ValueEnum};
#[cfg(feature = "dylib-wasm-wasmtime")]
use wasm_direct_core::dylib;
use wasm_direct_core::result::Result;
#[cfg(feature = "dylib-polytime")]
use wasm_direct_dylib_polytime as polytime;

/// One artifact kind the build command leaves behind.
///
/// These are extensions rather than engine names. A caller asks for the file
/// another tool consumes, and `cwasm` is deliberately distinct from `wasm`:
/// the former is tied to this Wasmtime build while the latter is the portable
/// module `wasm-direct run` and `wasm-direct bench` compile themselves on
/// demand.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Emit {
    /// every artifact compatible with the input
    All,
    /// a Wasmtime-precompiled WebAssembly module
    Cwasm,
    /// a native PolyASM shared object
    So,
    /// a portable WebAssembly module
    Wasm,
}

impl Emit {
    /// Answers whether a requested set contains one concrete artifact kind.
    #[inline]
    fn requested(requested: &[Self], kind: Self) -> bool {
        requested.contains(&Self::All) || requested.contains(&kind)
    }
}

/// Compile every requested package and leave an artifact for each engine
#[derive(Debug, Parser)]
#[group(skip)]
pub(super) struct Builder {
    /// Directory the compiled guest artifact is left in
    #[arg(long, value_name = "DIR")]
    artifact_dir: Option<::std::path::PathBuf>,

    /// Artifact extension to emit, repeatable or comma-delimited
    #[arg(long, value_enum, value_delimiter = ',', value_name = "KIND")]
    emit: Vec<Emit>,

    /// Target module package features
    #[arg(short = 'F', long, value_name = "FEATURE")]
    features: Option<String>,

    /// Target module path
    #[arg(value_name = "PATH")]
    files: Vec<::std::path::PathBuf>,

    #[cfg(feature = "machine-targets")]
    #[command(flatten)]
    machine: crate::machine::Selection,

    /// Target module package
    #[arg(short = 'p', long, value_name = "PACKAGE")]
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
        ::wasm_direct_core::tracing::debug!(
            "Precompiled a Wasmtime artifact: {}",
            destination.display(),
        );
    }
    Ok(())
}

/// Names one emitted artifact beside its input or inside an explicit output
/// directory.
fn destination(
    source: &::std::path::Path,
    dir: Option<&::std::path::Path>,
    extension: &str,
) -> Result<::std::path::PathBuf> {
    let named = source.with_extension(extension);
    match dir {
        None => Ok(named),
        Some(dir) => {
            let Some(name) = named.file_name() else {
                ::wasm_direct_core::error::bail!(
                    InvalidInput,
                    "{} names no file to compile",
                    source.display(),
                )
            };
            Ok(dir.join(name))
        }
    }
}

impl Builder {
    /// Compiles and precompiles, and stops there.
    ///
    /// The log destination is installed here rather than left to a runtime
    /// this command stands none of. What a build records is what a later
    /// comparison reads back: which artifact it wrote, what it stopped at, and
    /// the fingerprint that says whether two artifacts are the same bytes.
    /// Without the installation every one of those events reaches a
    /// subscriber no one made, and the build answers a status and nothing
    /// else. It is the same function the runtime path takes, so the two doors
    /// agree on what a level means.
    pub(super) fn handle(
        self,
        #[cfg_attr(
            not(feature = "tracing"),
            expect(
                unused_variables,
                reason = "the runtime options carry the log destination, which \
                          the tracing build installs"
            )
        )]
        rt: ::wasm_direct_core::RuntimeBuilder,
    ) -> Result<()> {
        cfg_select! {
            feature = "tracing" => {
                ::wasm_direct_core::edma::EDMABuilder::observe(rt.edma.openark);
            }
            _ => {}
        }

        let Self {
            artifact_dir,
            emit,
            features,
            mut files,
            #[cfg(feature = "machine-targets")]
            machine,
            package,
            #[cfg(feature = "dylib-polytime")]
            polytime,
            profile,
            target,
            toolchain,
            #[cfg(feature = "dylib-wasm-wasmtime")]
            wasmtime,
        } = self;

        let temp = crate::guest::Build {
            artifact_dir: artifact_dir.as_deref(),
            features: features.as_deref(),
            package: &package,
            profile: &profile,
            target: &target,
            toolchain: toolchain.as_deref(),
        }
        .compile(&mut files)?;

        #[cfg(feature = "machine-targets")]
        if machine.selected() {
            if !emit.is_empty() {
                ::wasm_direct_core::error::bail!(
                    InvalidInput,
                    "--machine selects its artifact; --emit selects host and \
                     Wasm artifacts"
                )
            }
            let result = machine.build(crate::machine::Building {
                files: &files,
                directory: artifact_dir.as_deref(),
            });
            drop(temp);
            return result;
        }

        if let Some(dir) = artifact_dir.as_deref() {
            ::std::fs::create_dir_all(dir)?;
        }

        let explicit = !emit.is_empty();
        let mut emitted = 0_usize;
        let mut intermediates: Option<::tempfile::TempDir> = None;
        #[cfg(feature = "dylib-polytime")]
        let mut polytime_engine = None;
        #[cfg(feature = "dylib-wasm-wasmtime")]
        let mut wasmtime_engine = None;

        for source in &files {
            let extension = source.extension().and_then(|value| value.to_str());
            if extension == Some("poly") {
                let shared = if explicit {
                    Emit::requested(&emit, Emit::So)
                } else {
                    true
                };
                let module = explicit
                    && (Emit::requested(&emit, Emit::Wasm)
                        || Emit::requested(&emit, Emit::Cwasm));
                let precompiled =
                    explicit && Emit::requested(&emit, Emit::Cwasm);

                if shared {
                    cfg_select! {
                        feature = "dylib-polytime" => {
                            let engine = polytime_engine
                                .get_or_try_insert_with(|| polytime.build())?;
                            let output = self::destination(
                                source,
                                artifact_dir.as_deref(),
                                "so",
                            )?;
                            engine.compile_shared_object(source, &output)?;
                            emitted += 1;
                        }
                        _ => ::wasm_direct_core::error::bail!(
                            Unsupported,
                            "this build has no PolyASM shared-object emitter",
                        ),
                    }
                }

                if module {
                    cfg_select! {
                        feature = "dylib-polytime" => {
                            let engine = polytime_engine
                                .get_or_try_insert_with(|| polytime.build())?;
                            let keep = Emit::requested(&emit, Emit::Wasm);
                            let output = if keep {
                                self::destination(
                                    source,
                                    artifact_dir.as_deref(),
                                    "wasm",
                                )?
                            } else {
                                let dir = intermediates
                                    .get_or_try_insert_with(
                                        ::tempfile::TempDir::new,
                                    )?;
                                self::destination(
                                    source,
                                    Some(dir.path()),
                                    "wasm",
                                )?
                            };
                            engine.compile_wasm(source, &output)?;
                            if keep {
                                emitted += 1;
                            }

                            if precompiled {
                                cfg_select! {
                                    feature = "dylib-wasm-wasmtime" => {
                                        let engine = wasmtime_engine
                                            .get_or_try_insert_with(|| {
                                                wasmtime.build()
                                            })?;
                                        let destination = self::destination(
                                            source,
                                            artifact_dir.as_deref(),
                                            "cwasm",
                                        )?;
                                        engine.precompile_module_file(
                                            &output,
                                            &destination,
                                        )?;
                                        emitted += 1;
                                    }
                                    _ => ::wasm_direct_core::error::bail!(
                                        Unsupported,
                                        "this build has no Wasmtime \
                                         precompiler",
                                    ),
                                }
                            }
                        }
                        _ => ::wasm_direct_core::error::bail!(
                            Unsupported,
                            "this build has no PolyASM WebAssembly emitter",
                        ),
                    }
                }
                continue;
            }

            if extension == Some("wasm")
                && (!explicit || Emit::requested(&emit, Emit::Cwasm))
            {
                cfg_select! {
                    feature = "dylib-wasm-wasmtime" => {
                        let engine = wasmtime_engine
                            .get_or_try_insert_with(|| wasmtime.build())?;
                        let output = self::destination(
                            source,
                            artifact_dir.as_deref(),
                            "cwasm",
                        )?;
                        engine.precompile_module_file(source, &output)?;
                        emitted += 1;
                    }
                    _ => ::wasm_direct_core::error::bail!(
                        Unsupported,
                        "this build has no Wasmtime precompiler",
                    ),
                }
            }
        }

        if explicit && emitted == 0 {
            ::wasm_direct_core::error::bail!(
                InvalidInput,
                "none of the requested artifact kinds is compatible with the \
                 input",
            )
        }

        drop(intermediates);
        drop(temp);
        Ok(())
    }
}
