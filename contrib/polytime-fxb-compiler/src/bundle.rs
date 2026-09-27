//! Package generated EDF programs into an FXB archive.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{SystemTime, UNIX_EPOCH},
};

use polytime_machine_npu::model_binary::{
    EdfArchiveSource, FxbManifest, JsonValue, write_fxb_file_streaming,
};


#[derive(Clone, Debug)]
pub struct CompiledStage {
    pub role: String,
    pub bucket: JsonValue,
    pub edf_path: String,
    pub edf: EdfArchiveSource,
}

#[derive(Clone, Debug)]
pub struct FxbBundle {
    manifest: FxbManifest,
    edfs: Vec<EdfArchiveSource>,
}

impl FxbBundle {
    pub fn assemble(manifest: FxbManifest, stages: Vec<CompiledStage>)
        -> Result<Self, String> {
        Ok(Self { manifest, edfs: stages.into_iter().map(|stage| stage.edf).collect() })
    }

    pub fn manifest(&self) -> &FxbManifest { &self.manifest }
    pub fn edfs(&self) -> &[EdfArchiveSource] { &self.edfs }

    /// Stream the archive to a sibling file and publish it only
    /// after the writer has completed every EDF and the manifest.
    pub fn write_file(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let path = path.as_ref();
        let name = path.file_name().and_then(|name| name.to_str())
            .ok_or("FXB output needs a UTF-8 file name")?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|error| format!("FXB output clock: {error}"))?.as_nanos();
        let staged = parent.join(format!(".{name}.{}.{nonce}.partial", std::process::id()));
        if let Err(error) = write_fxb_file_streaming(&staged, &self.manifest, &self.edfs) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("FXB writer: {error}"));
        }
        if let Err(error) = std::fs::rename(&staged, path) {
            let _ = std::fs::remove_file(&staged);
            return Err(format!("FXB publication: {error}"));
        }
        Ok(())
    }

    /// Publish this generated FXB and prepare the external serving loader's
    /// model/FXB input pair for [`ServeInput::spawn`].
    pub fn publish_for_serving(
        &self, model_directory: impl AsRef<Path>, output: impl AsRef<Path>,
    ) -> Result<ServeInput, String> {
        self.write_file(output.as_ref())?;
        ServeInput::new(model_directory, output)
    }
}

/// Inputs passed to the installed `furiosa-llm serve` loader. The FXB is
/// supplied explicitly and loader-side JIT compilation is disabled, so an
/// external server launch consumes this archive's EDF programs.
#[derive(Clone, Debug)]
pub struct ServeInput {
    model_directory: PathBuf,
    fxb_path: PathBuf,
}

impl ServeInput {
    pub fn new(
        model_directory: impl AsRef<Path>, fxb_path: impl AsRef<Path>,
    ) -> Result<Self, String> {
        let model_directory = model_directory.as_ref();
        let fxb_path = fxb_path.as_ref();
        if !model_directory.join("config.json").is_file() {
            return Err(format!("model {} lacks config.json", model_directory.display()));
        }
        let mut safetensors = false;
        for entry in std::fs::read_dir(model_directory)
            .map_err(|error| format!("model {}: {error}", model_directory.display()))?
        {
            let entry = entry.map_err(|error| format!("model entry: {error}"))?;
            if entry.path().extension().is_some_and(|extension| extension == "safetensors")
                && entry.path().is_file()
            {
                safetensors = true;
                break;
            }
        }
        if !safetensors {
            return Err(format!("model {} lacks a top-level safetensors file",
                model_directory.display()));
        }
        let metadata = std::fs::metadata(fxb_path)
            .map_err(|error| format!("FXB {}: {error}", fxb_path.display()))?;
        if fxb_path.extension().is_none_or(|extension| extension != "fxb")
            || !metadata.is_file() || metadata.len() == 0
        {
            return Err(format!("FXB {} needs a nonempty .fxb archive",
                fxb_path.display()));
        }
        Ok(Self {
            model_directory: model_directory.to_path_buf(),
            fxb_path: fxb_path.to_path_buf(),
        })
    }

    pub fn model_directory(&self) -> &Path { &self.model_directory }
    pub fn fxb_path(&self) -> &Path { &self.fxb_path }

    /// Build the installed 2026.4 loader command. `extra_args` carries host,
    /// port, parallelism, and device selection chosen by the serving caller.
    pub fn command(
        &self, furiosa_llm: impl AsRef<Path>, extra_args: &[OsString],
    ) -> Command {
        let mut command = Command::new(furiosa_llm.as_ref());
        command.arg("serve").arg(&self.model_directory)
            .arg("--fxb").arg(&self.fxb_path)
            .arg("--no-enable-jit-compilation")
            .args(extra_args);
        command
    }

    /// Start the external server with the exact command built above.
    pub fn spawn(
        &self, furiosa_llm: impl AsRef<Path>, extra_args: &[OsString],
    ) -> Result<Child, String> {
        self.command(furiosa_llm, extra_args).spawn()
            .map_err(|error| format!("furiosa-llm serve: {error}"))
    }
}

