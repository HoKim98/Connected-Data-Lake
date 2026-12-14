//! Tools and launches through the core `process` operations.
//!
//! A tool name resolves to an absolute path by `statx` over the configured
//! tool directories. A run spawns the tool with its output in
//! `<state>/proc/<id>.{out,err}`, polls `process::status` with
//! `time::sleep` between polls, and reads both files back.

use alloc::{borrow::Cow, format, string::String, vec::Vec};
use core::{fmt::Write, time::Duration};

use serde::{Deserialize, Serialize};
use wasm_direct_core::builtins;

use crate::{
    attr,
    config::Config,
    consts::process::RUNNING,
    fault::{Result, bail},
};

/// The finished run of one tool.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exit {
    /// The absolute program path.
    pub program: String,
    /// The arguments.
    pub args: Vec<String>,
    /// The exit code, `-2` after a signal.
    pub code: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
    /// Wall time of the run.
    pub millis: u64,
}

impl Exit {
    /// The run as an error when the exit code is nonzero.
    pub fn success(self) -> Result<Self> {
        if self.code == 0 {
            Ok(self)
        } else {
            bail!(
                Other,
                "{} {:?} exits {}: {}",
                self.program,
                self.args,
                self.code,
                self.stderr.trim()
            )
        }
    }
}

/// A spawned process and its output files.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Spawned {
    /// The core process handle, valid inside the spawning runtime.
    pub handle: u64,
    /// The output file stem under `<state>/proc`.
    pub id: String,
    /// Standard output file.
    pub stdout: String,
    /// Standard error file.
    pub stderr: String,
}

/// Milliseconds of the wall clock.
pub async fn now_ms() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_millisecond())
}

/// Sixteen random bytes from the runtime.
pub async fn random() -> Result<[u8; 16]> {
    let mut bytes = [0u8; 16];
    builtins::clock::fill_random(&mut bytes).await?;
    Ok(bytes)
}

/// A random RFC 4122 version-4 UUID in its text form.
pub async fn uuid() -> Result<String> {
    let mut bytes = random().await?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        if let Err(error) = write!(text, "{byte:02x}") {
            ::wasm_direct_core::tracing::warn!(
                "failed to format a byte: {error}"
            );
        }
    }
    Ok(text)
}

/// Answers whether a path names an executable file or a link to one.
async fn executable(path: &str) -> bool {
    attr::metadata(path).await.is_ok_and(|meta| {
        (meta.is_file() || meta.is_symlink()) && meta.mode & 0o111 != 0
    })
}

/// Returns configured tool directories or the host's absolute PATH entries.
pub async fn tool_dirs(config: &Config) -> Result<Cow<'_, [String]>> {
    if let Some(dirs) = config.tool_dirs.as_deref() {
        return Ok(Cow::Borrowed(dirs));
    }

    let environment = attr::read(&config.proc_path("environ")).await?;
    let dirs = environment
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(b"PATH="))
        .into_iter()
        .flat_map(|path| path.split(|byte| *byte == b':'))
        .filter_map(|dir| core::str::from_utf8(dir).ok())
        .filter(|dir| dir.starts_with('/'))
        .map(String::from)
        .collect();
    Ok(Cow::Owned(dirs))
}

/// Resolves a tool name to an absolute path over the tool directories.
pub async fn resolve(config: &Config, tool: &str) -> Result<String> {
    if tool.starts_with('/') {
        if executable(tool).await {
            return Ok(String::from(tool));
        }
        bail!(NotFound, "tool {tool} is absent or lacks an execute bit");
    }
    let dirs = tool_dirs(config).await?;
    for dir in dirs.iter() {
        let candidate = format!("{}/{tool}", dir.trim_end_matches('/'));
        if executable(&candidate).await {
            return Ok(candidate);
        }
    }
    bail!(NotFound, "tool {tool} in {dirs:?}")
}

/// Spawns an absolute program in the host process's working directory.
/// Its output goes under `<state>/proc`.
pub async fn spawn(
    config: &Config,
    program: &str,
    args: &[&str],
) -> Result<Spawned> {
    spawn_in(config, program, args, &config.proc_path("cwd")).await
}

/// Spawns an absolute program in the working directory `cwd` with its
/// output under `<state>/proc`.
pub async fn spawn_in(
    config: &Config,
    program: &str,
    args: &[&str],
    cwd: &str,
) -> Result<Spawned> {
    let dir = config.state_path("proc");
    attr::mkdir(&dir).await?;
    let tag = random().await?;
    let id = format!(
        "{}-{:02x}{:02x}{:02x}{:02x}",
        program.rsplit('/').next().unwrap_or("tool"),
        tag[0],
        tag[1],
        tag[2],
        tag[3]
    );
    let stdout = format!("{dir}/{id}.out");
    let stderr = format!("{dir}/{id}.err");
    let handle =
        builtins::process::spawn(program, args, cwd, &stdout, &stderr).await?;
    Ok(Spawned {
        handle,
        id,
        stdout,
        stderr,
    })
}

/// Polls a spawned process until it ends or the deadline passes; `None`
/// leaves it running.
pub async fn wait(
    config: &Config,
    handle: u64,
    deadline: Duration,
) -> Result<Option<i32>> {
    let start = now_ms().await?;
    let limit = i64::try_from(deadline.as_millis()).unwrap_or(i64::MAX);
    let poll = Duration::from_millis(config.poll_ms);
    loop {
        let code = builtins::process::status(handle).await?;
        if code != RUNNING {
            builtins::process::release(handle).await?;
            return Ok(Some(code));
        }
        if now_ms().await?.saturating_sub(start) >= limit {
            return Ok(None);
        }
        builtins::time::sleep(poll).await?;
    }
}

/// Runs a tool to its end and answers its exit and output.
pub async fn run(config: &Config, tool: &str, args: &[&str]) -> Result<Exit> {
    let program = resolve(config, tool).await?;
    let start = now_ms().await?;
    let spawned = spawn(config, &program, args).await?;
    let deadline = Duration::from_secs(config.tool_secs);
    let code = match wait(config, spawned.handle, deadline).await? {
        Some(code) => code,
        None => {
            builtins::process::terminate(spawned.handle).await?;
            let code = builtins::process::status(spawned.handle).await?;
            builtins::process::release(spawned.handle).await?;
            code
        }
    };
    let millis =
        u64::try_from(now_ms().await?.saturating_sub(start)).unwrap_or(0);
    let stdout = attr::read(&spawned.stdout).await.unwrap_or_default();
    let stderr = attr::read(&spawned.stderr).await.unwrap_or_default();
    if let Err(error) = attr::unlink(&spawned.stdout).await {
        ::wasm_direct_core::tracing::warn!(
            "failed to remove the standard output file: {error}"
        );
    }
    if let Err(error) = attr::unlink(&spawned.stderr).await {
        ::wasm_direct_core::tracing::warn!(
            "failed to remove the standard error file: {error}"
        );
    }
    Ok(Exit {
        program,
        args: args.iter().map(|arg| String::from(*arg)).collect(),
        code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        millis,
    })
}
