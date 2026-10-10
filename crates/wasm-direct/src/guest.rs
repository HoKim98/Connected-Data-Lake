use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio, exit},
};

use tempfile::TempDir;
use wasm_direct_core::{dylib, result::Result};

use crate::watcher::module_type;

/// Dispatches one module kind to the engine that runs it.
///
/// Every subcommand that loads a guest reaches the same three engines, so a
/// fourth engine means one edit here. The arms are expressions, so an
/// asynchronous caller and a blocking one share this one table.
pub(crate) macro dispatch(
    $ty:expr,
    $native:expr,
    $polyasm:expr,
    $wasm:expr $(,)?
) {
    match $ty {
        $crate::watcher::ModuleType::Native => $native,
        $crate::watcher::ModuleType::Polyasm => {
            cfg_select! {
                feature = "dylib-polytime" => $polyasm,
                _ => ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "this build has no engine for the module: {}",
                    "polyasm",
                ),
            }
        }
        $crate::watcher::ModuleType::Wasm => {
            cfg_select! {
                feature = "dylib-wasm-wasmtime" => $wasm,
                _ => ::wasm_direct_core::error::bail!(
                    Unsupported,
                    "this build has no engine for the module: {}",
                    "wasm",
                ),
            }
        }
    }
}

cfg_select! {
    feature = "dylib-polytime" => {
        /// Opens one native module that this process enters.
        ///
        /// A build that links the PolyASM engine asks it, because an object
        /// that reaches guest memory is an image that engine emitted and a
        /// guest of one is entered through its lane alone. What is asked is
        /// what the object imports, and the loader's own error comes back with
        /// every name behind it.
        ///
        /// # Safety
        ///
        /// The obligation is
        /// [`dylib::native::NativeWorkModule::new`]'s: opening a library runs
        /// its initialization routines, which is conceptually a call of an
        /// unknown foreign function, and unloading it runs its termination
        /// routines.
        pub(crate) unsafe fn open_native(
            object: &Path,
        ) -> Result<dylib::native::NativeWorkModule> {
            // SAFETY: the obligation is forwarded whole to this caller.
            unsafe { ::wasm_direct_dylib_polytime::open_native(object) }
        }
    }
    _ => {
        /// Opens one native module, because this build emits no image to
        /// mistake for one.
        ///
        /// The question above is asked through the PolyASM engine, which is
        /// what reads what an object addresses and what it imports. A build
        /// that links none leaves the loader as the only answer.
        ///
        /// # Safety
        ///
        /// The obligation is the other arm's.
        pub(crate) unsafe fn open_native(
            object: &Path,
        ) -> Result<dylib::native::NativeWorkModule> {
            let path: ::wasm_direct_core::path::PathBuf =
                object.to_path_buf().try_into()?;
            // SAFETY: the obligation is forwarded whole to this caller.
            unsafe { dylib::native::NativeWorkModule::new(&path) }
        }
    }
}

/// Answers whether one path is an image emitted beside a container this
/// request already names.
///
/// A request that names both a container and the image an earlier `build`
/// left beside it names one guest twice, and the image is a copy another run
/// wrote. It is passed over rather than entered, so the container is what the
/// lane emits from and every number comes from the image this run emits.
///
/// An image handed on its own is a different thing and is passed to the
/// engine: nothing here would then be run at all, and a caller that meant the
/// container has to be told. [`open_native`] answers that one.
pub(crate) fn is_emitted_image(files: &[PathBuf], path: &Path) -> bool {
    path.extension().is_some_and(|ext| ext == "so")
        && files
            .iter()
            .any(|file| *file == path.with_extension("poly"))
}

/// One guest package build, as every subcommand that compiles a guest asks
/// for it.
///
/// A guest is compiled by `wasm-direct` and by nothing else, so the toolchain,
/// the profile and the target triple are assembled once here rather than once
/// per subcommand: a subcommand that assembled its own would silently produce
/// a different guest from the one beside it.
pub(crate) struct Build<'a> {
    /// The directory the artifacts are left in, or a disposable one.
    pub(crate) artifact_dir: Option<&'a Path>,
    /// The package feature list, if any is selected.
    pub(crate) features: Option<&'a str>,
    /// Every package to compile.
    pub(crate) package: &'a [String],
    /// The cargo profile the guest is compiled under.
    pub(crate) profile: &'a str,
    /// Every target triple to compile for.
    pub(crate) target: &'a [String],
    /// The toolchain that carries the requested target, if one is named.
    pub(crate) toolchain: Option<&'a str>,
}

impl Build<'_> {
    /// Compiles every requested package into `files` when the request names
    /// no file, and collects each artifact produced.
    ///
    /// The returned guard owns the disposable directory when no explicit one
    /// is asked for, so the caller keeps the artifacts alive by holding it.
    /// Files handed in directly name their artifacts, so a request with files
    /// returns at once.
    pub(crate) fn compile(
        &self,
        files: &mut Vec<PathBuf>,
    ) -> Result<Option<TempDir>> {
        if !files.is_empty() {
            return Ok(None);
        }

        // create an artifact directory
        let mut temp = None;
        let dir = match self.artifact_dir {
            Some(dir) => {
                fs::create_dir_all(dir)?;
                dir
            }
            None => temp.get_or_try_insert_with(TempDir::new)?.path(),
        };

        // build a command
        let mut command = Command::new("cargo");
        if let Some(toolchain) = self.toolchain {
            command.arg(format!("+{toolchain}"));
        }
        command
            .arg("-Z")
            .arg("unstable-options")
            .arg("build")
            .arg("--artifact-dir")
            .arg(dir)
            .arg("--profile")
            .arg(self.profile)
            .stdout(Stdio::null());

        if let Some(features) = self.features {
            command.arg("--features");
            command.arg(features);
        }

        for package in self.package {
            command.arg("--package");
            command.arg(package);
        }
        for target in self.target {
            command.arg("--target");
            command.arg(target);
        }

        // execute
        let status = command.status()?;
        if !status.success() {
            exit(status.code().unwrap_or_default())
        }

        // apply
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if module_type(&path).is_some() {
                files.push(path)
            }
        }
        Ok(temp)
    }
}
