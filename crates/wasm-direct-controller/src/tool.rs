//! Tools through the core `process` operations.
//!
//! A tool name resolves to an absolute path over the configured tool
//! directories. [`run_all`] spawns a batch of runs, a bounded number at a
//! time, each with its output under `<state>/proc`,
//! polls `process::status` with `time::sleep` between polls, terminates a
//! run past its deadline and reads both files back. Windows uses the existing
//! modec Host adapter so tools inherit no visible console window. The
//! controller's own volume and inventory probes already have a GUI subsystem.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;

use serde::{Deserialize, Serialize};
use wasm_direct_core::{builtins, path::PathBuf};

mod consts;
use consts::RUNNING;
use polylogy_probe::sysfs;

// 교시: "원격 데스크톱을 눌렀더니 터미널 창이 켜지는 형편없는 일이
// 없도록 하라. 마운트를 했더니 터미널 창이 켜지는 형편없는 일이
// 없도록 하라."
pub(crate) async fn spawn(
    program: &str,
    args: &[&str],
    directory: &str,
    stdout: &str,
    stderr: &str,
) -> wasm_direct_core::result::Result<u64> {
    #[cfg(windows)]
    {
        // 교시: "Windows/Linux 에서의 마운트 빨리 구현해라."
        // A reused mount keeps its UUID while its driver command can shrink.
        // Replace the launch record so the next command has no old suffix.
        let launch =
            PathBuf::try_from(format!("{stdout}.process/launch").as_str())?;
        match builtins::fs::unlink(&launch).await {
            Ok(()) => (),
            Err(error)
                if *error.kind()
                    == wasm_direct_core::error::ErrorKind::NotFound =>
            {
                ()
            }
            Err(error) => return Err(error),
        }
        modec::process::windows::resident(
            &modec::process::Command {
                program: program.into(),
                arguments: args.iter().map(|arg| (*arg).into()).collect(),
                directory: directory.into(),
                input: Vec::new(),
            },
            &PathBuf::try_from(stdout)?,
            &PathBuf::try_from(stderr)?,
            Duration::from_millis(crate::consts::TOOL_POLL_MILLISECONDS),
        )
        .await
        .map_err(|error| {
            // 교시: "모든 검증은 실행을 통해 확인환다."
            // Core errors retain their original kind. Adapter binding errors
            // retain their diagnostic before the invalid launch is returned.
            match error.downcast::<wasm_direct_core::error::Error>() {
                Ok(error) => error,
                Err(error) => {
                    wasm_direct_core::error::error!(InvalidInput, "{error}")
                }
            }
        })
    }
    #[cfg(not(windows))]
    {
        builtins::process::spawn(program, args, directory, stdout, stderr).await
    }
}

/// Fixed one-shot commands in the running controller executable.
#[cfg(windows)]
pub(crate) enum Probe {
    Disks,
    Inventory,
}

/// The directories a tool name resolves in, first match first.
pub fn default_dirs(value: Option<&str>) -> Vec<String> {
    let mut dirs = directories(value.unwrap_or_default());
    dirs.extend(vec![
        String::from("/opt/homebrew/bin"),
        String::from("/opt/homebrew/sbin"),
        String::from("/usr/local/sbin"),
        String::from("/usr/local/bin"),
        String::from("/usr/sbin"),
        String::from("/usr/bin"),
        String::from("/sbin"),
        String::from("/bin"),
    ]);
    dirs
}

fn directories(value: &str) -> Vec<String> {
    #[cfg(windows)]
    {
        let mut dirs = Vec::new();
        let mut directory = Vec::new();
        let mut quoted = false;
        for character in value.encode_utf16() {
            match character {
                34 => quoted = !quoted,
                59 if !quoted => {
                    if let Ok(directory) = String::from_utf16(&directory) {
                        dirs.push(directory);
                    }
                    directory.clear();
                }
                _ => directory.push(character),
            }
        }
        if let Ok(directory) = String::from_utf16(&directory) {
            dirs.push(directory);
        }
        dirs
    }
    #[cfg(not(windows))]
    {
        value.split(':').map(String::from).collect()
    }
}

fn absolute(value: &str) -> bool {
    #[cfg(windows)]
    {
        let bytes = value.as_bytes();
        (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'))
            || value.starts_with("\\\\")
            || value.starts_with("//")
    }
    #[cfg(not(windows))]
    {
        value.starts_with('/')
    }
}

pub(crate) async fn file(path: &str) -> bool {
    match PathBuf::try_from(path) {
        Ok(path) => builtins::fs::statx(&path)
            .await
            .is_ok_and(|metadata| metadata.is_file()),
        Err(_) => false,
    }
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
        let _ = builtins::fs::unlink(&path).await;
    }
}

impl Tools {
    #[cfg(windows)]
    pub(crate) async fn probe(
        &self,
        probe: Probe,
    ) -> wasm_direct_core::result::Result<Exit> {
        let program = crate::platform::executable().await?;
        let argument = match probe {
            Probe::Disks => "disk-snapshot",
            Probe::Inventory => "inventory-snapshot",
        };
        let tools = self.clone();
        // These fixed GUI-subsystem commands create no console or descendants.
        // Own their process and output through completion even if the caller
        // drops its result, as the modec Manager owns an admitted command.
        Ok(wasm_direct_core::future::spawn_local(async move {
            tools
                .run_native(
                    vec![Job::new(&program, &[argument])],
                    1,
                    Duration::from_secs(10),
                )
                .await
                .pop()
                .unwrap_or_default()
        })
        .await)
    }

    /// Resolves a tool name to an absolute path before the child changes
    /// directory.
    pub async fn resolve(&self, tool: &str) -> Option<String> {
        if tool.is_empty() || tool.contains('\0') {
            return None;
        }
        if absolute(tool) {
            return file(tool).await.then(|| tool.to_string());
        }
        if tool.contains('/') || cfg!(windows) && tool.contains(['\\', ':']) {
            let path = crate::platform::absolute_path(tool).await.ok()?;
            return file(&path).await.then(|| path.to_string());
        }
        let name = if cfg!(windows)
            && !tool
                .get(tool.len().saturating_sub(4)..)
                .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe"))
        {
            format!("{tool}.exe")
        } else {
            tool.to_string()
        };
        for dir in &self.dirs {
            let candidate = if dir.is_empty() {
                PathBuf::try_from(name.as_str())
            } else if cfg!(windows) && dir.len() == 2 && dir.ends_with(':') {
                PathBuf::try_from(format!("{dir}{name}"))
            } else {
                PathBuf::try_from(dir.as_str())
                    .map(|directory| directory.join(&name))
            };
            let Ok(candidate) = candidate else {
                continue;
            };
            let candidate = if absolute(&candidate) {
                candidate
            } else {
                let Ok(candidate) =
                    crate::platform::absolute_path(&candidate).await
                else {
                    continue;
                };
                candidate
            };
            if file(&candidate).await {
                return Some(candidate.to_string());
            }
        }
        None
    }

    async fn scratch_dir(&self) {
        if let Ok(path) = PathBuf::try_from(self.scratch.as_str()) {
            let _ = builtins::fs::mkdir(&path, 0o755, true).await;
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
        #[cfg(not(windows))]
        return self.run_native(jobs, concurrency, deadline).await;
        #[cfg(windows)]
        {
            use wasm_direct_core::futures::{StreamExt, stream};
            self.scratch_dir().await;
            let mut exits = stream::iter(jobs.into_iter().enumerate())
                .map(|(index, job)| async move {
                    (index, self.run_windowless(job, deadline).await)
                })
                .buffer_unordered(concurrency.max(1))
                .collect::<Vec<_>>()
                .await;
            exits.sort_by_key(|(index, _)| *index);
            exits.into_iter().map(|(_, exit)| exit).collect()
        }
    }

    async fn run_native(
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
        let _ = builtins::clock::fill_random(&mut random).await;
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
                let name = program.rsplit(['/', '\\']).next().unwrap_or("tool");
                let stdout =
                    format!("{}/{name}-{stem}-{tag}.out", self.scratch);
                let stderr =
                    format!("{}/{name}-{stem}-{tag}.err", self.scratch);
                let start = now_ms().await;
                match builtins::process::spawn(
                    &program,
                    &args,
                    &self.scratch,
                    &stdout,
                    &stderr,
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
                    let _ = builtins::process::terminate(handle).await;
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
                let _ = builtins::process::release(handle).await;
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
                let _ = builtins::time::sleep(poll).await;
            }
        }
        exits.into_iter().map(Option::unwrap_or_default).collect()
    }

    #[cfg(windows)]
    async fn run_windowless(&self, job: Job, deadline: Duration) -> Exit {
        use modec::{
            model::Budget,
            process::{Command, Manager},
        };
        let tools = self;
        let start = crate::tool::now_ms().await;
        let program = tools.resolve(&job.tool).await;
        let result: anyhow::Result<modec::process::Output> = async {
            let program = program.as_ref().ok_or_else(|| {
                wasm_direct_core::error::error!(
                    NotFound,
                    "tool executable is missing"
                )
            })?;
            let budget =
                Budget::after(deadline.as_millis().try_into()?).await?;
            let (manager, client) = Manager::new(
                format!("{}/tools", tools.scratch),
                1,
                Duration::from_millis(tools.poll_ms.max(1)),
            )?;
            // The same eDMA-owned, windowless process path as desktop probes.
            // Each admitted tool retains its deadline and check interval.
            let (result, cleanup) = wasm_direct_core::futures::future::join(
                async {
                    let result = client
                        .run(
                            Command {
                                program: program.clone(),
                                arguments: job.args.clone(),
                                directory: tools.scratch.clone(),
                                input: Vec::new(),
                            },
                            budget,
                        )
                        .await;
                    client.close();
                    result
                },
                manager.serve(),
            )
            .await;
            cleanup?;
            result
        }
        .await;
        let (code, stdout, stderr) = match result {
            Ok(output) => (
                output.code,
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            ),
            Err(error) => (
                if now_ms().await.saturating_sub(start)
                    >= u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX)
                {
                    -2
                } else {
                    -3
                },
                String::new(),
                error.to_string(),
            ),
        };
        crate::tool::Exit {
            program: program.unwrap_or(job.tool),
            args: job.args,
            code,
            stdout,
            stderr,
            millis: crate::tool::now_ms().await.saturating_sub(start),
        }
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
