//! Tools through the core `process` operations.
//!
//! A tool name resolves to an absolute path over the configured tool
//! directories. [`run_all`] spawns a batch of runs, a bounded number at a
//! time. Each batch retains its selected controller DLL over the resident's
//! windowless eDMA process owner and collects output after each child exits.
//! Volume and inventory observations use their own worker task.

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;

pub use wasm_direct_controller_engine::process::{Exit, Job};
use wasm_direct_core::{builtins, path::PathBuf};

#[cfg(not(windows))]
mod consts;
#[cfg(any(
    feature = "inventory",
    all(target_os = "linux", any(feature = "filesystem", feature = "desktop"))
))]
mod probes;
#[cfg(not(windows))]
use consts::RUNNING;
#[cfg(not(windows))]
use polylogy_probe::sysfs;
#[cfg(any(
    feature = "inventory",
    all(target_os = "linux", any(feature = "filesystem", feature = "desktop"))
))]
pub use probes::Probes;

/// Native observations owned by the running controller.
#[cfg(any(
    feature = "inventory",
    all(target_os = "linux", any(feature = "filesystem", feature = "desktop"))
))]
#[derive(Debug)]
pub(crate) enum Probe {
    #[cfg(all(feature = "inventory", not(target_os = "linux")))]
    Counters(
        alloc::boxed::Box<crate::telemetry::Counters>,
        wasm_direct_core::pipe::TypedTx<
            alloc::boxed::Box<crate::telemetry::Counters>,
        >,
    ),
    #[cfg(all(feature = "inventory", not(windows)))]
    Disks {
        #[cfg(target_os = "linux")]
        tools: Tools,
    },
    #[cfg(all(windows, feature = "inventory"))]
    Inventory,
    #[cfg(all(
        target_os = "linux",
        any(feature = "filesystem", feature = "desktop")
    ))]
    Unmount(String),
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
    cfg_select! {
        windows => {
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
        not(windows) => {
            value.split(':').map(String::from).collect()
        }
    }
}

fn absolute(value: &str) -> bool {
    cfg_select! {
        windows => {
            let bytes = value.as_bytes();
            (bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && matches!(bytes[2], b'/' | b'\\'))
                || value.starts_with("\\\\")
                || value.starts_with("//")
        }
        not(windows) => {
            value.starts_with('/')
        }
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
    #[cfg(windows)]
    pub(crate) processes: crate::process::Processes,
    #[cfg(any(
        feature = "inventory",
        all(
            target_os = "linux",
            any(feature = "filesystem", feature = "desktop")
        )
    ))]
    pub(crate) probes: Option<Probes>,
    pub dirs: Vec<String>,
    /// The directory the output files go to.
    pub scratch: String,
    pub poll_ms: u64,
}

/// The wall clock in milliseconds; a clock failure reads `0`.
pub(crate) async fn now_ms() -> u64 {
    builtins::clock::wall_clock_now()
        .await
        .map(|now| u64::try_from(now.as_millisecond()).unwrap_or(0))
        .unwrap_or(0)
}

#[cfg(not(windows))]
async fn unlink(path: &str) {
    if let Ok(path) = PathBuf::try_from(path) {
        let _ = builtins::fs::unlink(&path).await;
    }
}

impl Tools {
    #[cfg(any(
        feature = "inventory",
        all(
            target_os = "linux",
            any(feature = "filesystem", feature = "desktop")
        )
    ))]
    pub(crate) async fn probe(
        &self,
        probe: Probe,
    ) -> wasm_direct_core::result::Result<Exit> {
        // 교시: "컨트롤러 프로세스는 반드시 하나여야만 하고, 데스크톱
        // 환경에서는 트레이 아이콘을 가져야 한다."
        self.probes
            .as_ref()
            .ok_or(wasm_direct_core::error::ErrorKind::NotConnected)?
            .read(probe)
            .await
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

    #[cfg(not(windows))]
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

    cfg_select! {
        windows => {
            /// Runs every job, at most `concurrency` at a time, each within its
            /// deadline; the exits come back in the order of the jobs.
            pub async fn run_all(
                &self,
                jobs: Vec<Job>,
                concurrency: usize,
                deadline: Duration,
            ) -> Vec<Exit> {
                use wasm_direct_controller_engine::process::{Batch, FAILED, Run};

                // 교시: "자동 업데이트 기능으로 컨트롤러를 무중단 배포하라."
                // A batch retains its selected module through completion. The eDMA
                // process table remains owned by the resident runtime.
                let mut runs = Vec::with_capacity(jobs.len());
                for job in &jobs {
                    runs.push(Run {
                        program: self.resolve(&job.tool).await,
                        job: job.clone(),
                    });
                }
                let batch = Batch {
                    jobs: runs,
                    directory: self.scratch.clone(),
                    concurrency,
                    deadline_ms: u64::try_from(deadline.as_millis())
                        .unwrap_or(u64::MAX),
                    poll_ms: self.poll_ms,
                };
                match self.processes.batch(batch).await {
                    Ok(exits) => exits,
                    Err(error) => jobs
                        .into_iter()
                        .map(|job| Exit {
                            program: job.tool,
                            args: job.args,
                            code: FAILED,
                            stderr: error.to_string(),
                            ..Exit::default()
                        })
                        .collect(),
                }
            }
        }
        _ => {
            pub async fn run_all(
                &self,
                jobs: Vec<Job>,
                concurrency: usize,
                deadline: Duration,
            ) -> Vec<Exit> {
                // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며,
                // OS 의존성이 극도로 높은 경우 외엔 예외는 없다."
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
                        let _ = crate::time::delay(poll).await;
                    }
                }
                exits.into_iter().map(Option::unwrap_or_default).collect()
            }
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
