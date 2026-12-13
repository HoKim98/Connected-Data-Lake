//! Tools through the core `process` operations.
//!
//! A tool name resolves to an absolute path over the configured tool
//! directories. [`run_all`] spawns a batch of runs, a bounded number at a
//! time, each with its output in `<state>/proc/<tool>-<tag>.{out,err}`,
//! polls `process::status` with `time::sleep` between polls, terminates a
//! run past its deadline and reads both files back.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;

use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, path::PathBuf};

use crate::{consts::tool::RUNNING, sysfs};

/// The host process's absolute PATH entries, in search order.
pub async fn default_dirs() -> Vec<String> {
    let Ok(environment) = sysfs::environment().await else {
        return Vec::new();
    };
    environment
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(b"PATH="))
        .into_iter()
        .flat_map(|path| path.split(|byte| *byte == b':'))
        .filter_map(|dir| core::str::from_utf8(dir).ok())
        .filter(|dir| dir.starts_with('/'))
        .map(String::from)
        .collect()
}

/// Where tools resolve and how their runs go.
#[derive(Clone, Debug)]
pub struct Tools {
    pub dirs: Vec<String>,
    /// The directory the output files go to.
    pub scratch: String,
    pub poll_ms: u64,
}

/// One run to make.
#[derive(Clone, Debug)]
pub struct Job {
    pub tool: String,
    pub args: Vec<String>,
}

impl Job {
    pub fn new(tool: &str, args: &[&str]) -> Self {
        Self {
            tool: tool.to_string(),
            args: args.iter().map(ToString::to_string).collect(),
        }
    }
}

/// The finished run of one tool.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Exit {
    pub program: String,
    pub args: Vec<String>,
    /// The exit code; `-2` after a signal or a terminated run, `-3` when the
    /// tool resolves nowhere or the spawn fails.
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    pub millis: u64,
}

impl Exit {
    /// Standard error, or the exit code when standard error stays empty.
    pub fn reason(&self) -> String {
        let text = self.stderr.trim();
        if text.is_empty() {
            format!("{} exits {}", self.program, self.code)
        } else {
            text.to_string()
        }
    }

    pub const fn ok(&self) -> bool {
        self.code == 0
    }
}

/// The wall clock in milliseconds; a clock failure reads `0`.
pub(crate) async fn now_ms() -> u64 {
    builtins::clock::wall_clock_now()
        .await
        .map(|now| u64::try_from(now.as_millisecond()).unwrap_or(0))
        .unwrap_or(0)
}

async fn unlink(path: &str) {
    if let Ok(path) = PathBuf::try_from(path) {
        if let Err(error) = builtins::fs::unlink(&path).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to remove a scratch file: {error}"
            );
        }
    }
}

impl Tools {
    /// Resolves a tool name to an absolute path.
    pub async fn resolve(&self, tool: &str) -> Option<String> {
        if tool.starts_with('/') {
            return sysfs::exists(tool).await.then(|| tool.to_string());
        }
        for dir in &self.dirs {
            let candidate = sysfs::join(dir, tool);
            if sysfs::exists(&candidate).await {
                return Some(candidate);
            }
        }
        None
    }

    async fn scratch_dir(&self) {
        if let Ok(path) = PathBuf::try_from(self.scratch.as_str()) {
            if let Err(error) = builtins::fs::mkdir(&path, 0o755, true).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to create the scratch directory: {error}"
                );
            }
        }
    }

    /// Runs one tool to its end.
    pub async fn run(&self, job: Job, deadline: Duration) -> Exit {
        self.run_all(vec![job], 1, deadline)
            .await
            .pop()
            .unwrap_or_default()
    }

    /// Runs every job, at most `concurrency` at a time, each within its
    /// deadline; the exits come back in the order of the jobs.
    pub async fn run_all(
        &self,
        jobs: Vec<Job>,
        concurrency: usize,
        deadline: Duration,
    ) -> Vec<Exit> {
        self.scratch_dir().await;
        let limit = u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX);
        let poll = Duration::from_millis(self.poll_ms.max(1));
        let mut exits: Vec<Option<Exit>> = jobs.iter().map(|_| None).collect();
        // (job index, handle, stdout path, stderr path, start ms)
        let mut running: Vec<(usize, u64, String, String, u64)> = Vec::new();
        let mut next = 0usize;
        let mut tag = 0u32;
        let mut random = [0u8; 4];
        if let Err(error) = builtins::clock::fill_random(&mut random).await {
            ::wasm_direct_core::tracing::warn!(
                "failed to draw a random tag: {error}"
            );
        }
        let stem = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            random[0], random[1], random[2], random[3]
        );
        while next < jobs.len() || !running.is_empty() {
            while next < jobs.len() && running.len() < concurrency.max(1) {
                let job = &jobs[next];
                let args: Vec<&str> =
                    job.args.iter().map(String::as_str).collect();
                let Some(program) = self.resolve(&job.tool).await else {
                    exits[next] = Some(Exit {
                        program: job.tool.clone(),
                        args: job.args.clone(),
                        code: -3,
                        stderr: format!(
                            "tool {} resolves in none of {:?}",
                            job.tool, self.dirs
                        ),
                        ..Exit::default()
                    });
                    next += 1;
                    continue;
                };
                tag += 1;
                let name = program.rsplit('/').next().unwrap_or("tool");
                let stdout =
                    format!("{}/{name}-{stem}-{tag}.out", self.scratch);
                let stderr =
                    format!("{}/{name}-{stem}-{tag}.err", self.scratch);
                let start = now_ms().await;
                match builtins::process::spawn(
                    &program, &args, "/", &stdout, &stderr,
                )
                .await
                {
                    Ok(handle) => {
                        running.push((next, handle, stdout, stderr, start))
                    }
                    Err(error) => {
                        exits[next] = Some(Exit {
                            program,
                            args: job.args.clone(),
                            code: -3,
                            stderr: format!("spawn: {error}"),
                            ..Exit::default()
                        });
                    }
                }
                next += 1;
            }
            let mut index = 0;
            let mut finished = false;
            while index < running.len() {
                let (job, handle, _, _, start) = running[index];
                let mut code =
                    builtins::process::status(handle).await.unwrap_or(-2);
                if code == RUNNING
                    && now_ms().await.saturating_sub(start) >= limit
                {
                    if let Err(error) =
                        builtins::process::terminate(handle).await
                    {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to terminate a tool process: {error}"
                        );
                    }
                    code =
                        builtins::process::status(handle).await.unwrap_or(-2);
                    if code == RUNNING {
                        code = -2;
                    }
                }
                if code == RUNNING {
                    index += 1;
                    continue;
                }
                if let Err(error) = builtins::process::release(handle).await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to release a tool process: {error}"
                    );
                }
                let (_, _, out, err, _) = running.swap_remove(index);
                let millis = now_ms().await.saturating_sub(start);
                let stdout = sysfs::read_bytes(&out).await.unwrap_or_default();
                let stderr = sysfs::read_bytes(&err).await.unwrap_or_default();
                unlink(&out).await;
                unlink(&err).await;
                exits[job] = Some(Exit {
                    program: jobs[job].tool.clone(),
                    args: jobs[job].args.clone(),
                    code,
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                    millis,
                });
                finished = true;
            }
            if !finished && !running.is_empty() {
                if let Err(error) = builtins::time::sleep(poll).await {
                    ::wasm_direct_core::tracing::warn!(
                        "failed to sleep between polls: {error}"
                    );
                }
            }
        }
        exits.into_iter().map(Option::unwrap_or_default).collect()
    }
}

/// Runs one job and answers its standard output, or its reason.
pub async fn output(
    tools: &Tools,
    job: Job,
    deadline: Duration,
) -> core::result::Result<String, String> {
    let exit = tools.run(job, deadline).await;
    if exit.ok() {
        Ok(exit.stdout)
    } else {
        Err(exit.reason())
    }
}
