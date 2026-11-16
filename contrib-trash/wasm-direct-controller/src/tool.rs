//! Tools through the core `process` operations.
//!
//! A tool name resolves to an absolute path over the configured tool
//! directories. [`run_all`] spawns a batch of runs, a bounded number at a
//! time. Each batch retains its selected controller DLL over the resident's
//! windowless eDMA process owner and collects output through eDMA pipes
//! while each child runs.
//! Volume and inventory observations use their own worker task.

#[cfg(not(windows))]
use alloc::boxed::Box;
use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::time::Duration;
#[cfg(not(windows))]
use core::{future::poll_fn, pin::Pin, task::Poll};

#[cfg(not(windows))]
use wasm_direct_controller_engine::process::FAILED;
pub use wasm_direct_controller_engine::process::{Exit, Job};
use wasm_direct_core::{builtins, path::PathBuf};
#[cfg(not(windows))]
use wasm_direct_core::{fd::RawFd, result::Result};

#[cfg(not(windows))]
mod consts;
#[cfg(any(
    feature = "inventory",
    all(target_os = "linux", any(feature = "filesystem", feature = "desktop"))
))]
mod probes;
#[cfg(not(windows))]
use consts::{DESCRIPTOR, PIPE_BYTES, READ_BYTES, RUNNING, TIMED_OUT};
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

pub(crate) fn absolute(value: &str) -> bool {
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

// 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
// 파일밖에 없어야 한다."
// The read end of one output pipe collects every byte through eDMA until
// the child and its descendants close the write end.
#[cfg(not(windows))]
async fn collect(fd: RawFd) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let result = async {
        while builtins::pipe::read(fd, &mut bytes, READ_BYTES, false).await?
            != 0
        {}
        Ok(())
    }
    .await;
    let closed = builtins::pipe::close(fd).await;
    result.and(closed).map(|()| bytes)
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
                let mut exits: Vec<Option<Exit>> = jobs.iter().map(|_| None).collect();
                let mut running: Vec<(usize, Pin<Box<dyn Future<Output = Exit> + '_>>)> =
                    Vec::new();
                let mut next = 0;
                while next < jobs.len() || !running.is_empty() {
                    while next < jobs.len() && running.len() < concurrency.max(1) {
                        running.push((next, Box::pin(self.run_one(&jobs[next], limit))));
                        next += 1;
                    }
                    // 교시: "작업이 없으면 스케줄러가 CPU를 할당하지 않고"
                    // Every child uses this owner's native waker, as in the
                    // Windows engine batch.
                    let (index, exit) = poll_fn(|cx| {
                        for (index, (_, child)) in running.iter_mut().enumerate() {
                            if let Poll::Ready(exit) = child.as_mut().poll(cx) {
                                return Poll::Ready((index, exit));
                            }
                        }
                        Poll::Pending
                    })
                    .await;
                    let (index, _) = running.swap_remove(index);
                    exits[index] = Some(exit);
                }
                exits.into_iter().map(Option::unwrap_or_default).collect()
            }
        }
    }

    // 교시: "컨트롤러가 생성하는 파일은 단일 JSON 설정 파일과 작은 로그
    // 파일밖에 없어야 한다."
    // eDMA pipes own child output, as in the Windows engine. The child opens
    // each write end by its descriptor name, as the VS Code installer does,
    // so a run leaves zero files.
    #[cfg(not(windows))]
    async fn run_one(&self, job: &Job, limit: u64) -> Exit {
        let mut exit = Exit {
            program: job.tool.clone(),
            args: job.args.clone(),
            code: FAILED,
            ..Exit::default()
        };
        let Some(program) = self.resolve(&job.tool).await else {
            exit.stderr = format!(
                "tool {} resolves in none of {:?}",
                job.tool, self.dirs
            );
            return exit;
        };
        let arguments = job.args.iter().map(String::as_str).collect::<Vec<_>>();
        let start = now_ms().await;
        let stdout = match builtins::pipe::pipe2_raw(PIPE_BYTES).await {
            Ok(pair) => pair,
            Err(error) => {
                exit.stderr = format!("process output: {error}");
                return exit;
            }
        };
        let stderr = match builtins::pipe::pipe2_raw(PIPE_BYTES).await {
            Ok(pair) => pair,
            Err(error) => {
                let _ = builtins::pipe::close(stdout.tx).await;
                let _ = builtins::pipe::close(stdout.rx).await;
                exit.stderr = format!("process output: {error}");
                return exit;
            }
        };
        // 교시: "특히, 프로세스를 eDMA 없이 직접 생성하는 행위는 부정행위로
        // 간주한다."
        let spawned = builtins::process::spawn(
            &program,
            &arguments,
            &self.scratch,
            &format!("{DESCRIPTOR}{}", stdout.tx),
            &format!("{DESCRIPTOR}{}", stderr.tx),
        )
        .await;
        let _ = builtins::pipe::close(stdout.tx).await;
        let _ = builtins::pipe::close(stderr.tx).await;
        let process = match spawned {
            Ok(child) => child,
            Err(error) => {
                let _ = builtins::pipe::close(stdout.rx).await;
                let _ = builtins::pipe::close(stderr.rx).await;
                exit.stderr = format!("spawn: {error}");
                return exit;
            }
        };
        // 교시: "모든 I/O 와 프로세스 관리는 eDMA 를 통해서만 가능하며"
        // Drain both streams while the process runs, using the same native
        // task waker as its completion wait. Pipe capacity never delays
        // process exit.
        let mut status = core::pin::pin!(self.wait(process, start, limit));
        let mut out = core::pin::pin!(collect(stdout.rx));
        let mut err = core::pin::pin!(collect(stderr.rx));
        let (mut code, mut output, mut error) = (None, None, None);
        poll_fn(|cx| {
            if code.is_none()
                && let Poll::Ready(value) = status.as_mut().poll(cx)
            {
                code = Some(value);
            }
            if output.is_none()
                && let Poll::Ready(value) = out.as_mut().poll(cx)
            {
                output = Some(value);
            }
            if error.is_none()
                && let Poll::Ready(value) = err.as_mut().poll(cx)
            {
                error = Some(value);
            }
            if code.is_some() && output.is_some() && error.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let (status, out, err) =
            (code.unwrap(), output.unwrap(), error.unwrap());
        if let Ok(out) = &out {
            exit.stdout = String::from_utf8_lossy(out).into_owned();
        }
        if let Ok(err) = &err {
            exit.stderr = String::from_utf8_lossy(err).into_owned();
        }
        exit.code = match status {
            Ok(code) => code,
            Err(error) => {
                let _ = builtins::process::terminate(process).await;
                exit.stderr.push_str(&format!("\nprocess: {error}"));
                FAILED
            }
        };
        let release = builtins::process::release(process).await;
        for (stream, result) in [
            ("stdout", out.map(drop)),
            ("stderr", err.map(drop)),
            ("release", release),
        ] {
            if let Err(error) = result {
                exit.code = FAILED;
                exit.stderr.push_str(&format!("\n{stream}: {error}"));
            }
        }
        exit.millis = now_ms().await.saturating_sub(start);
        exit
    }

    // A child past its deadline ends; one that outlives its termination
    // answers TIMED_OUT.
    #[cfg(not(windows))]
    async fn wait(&self, process: u64, start: u64, limit: u64) -> Result<i32> {
        let poll = Duration::from_millis(self.poll_ms.max(1));
        loop {
            let code = builtins::process::status(process).await?;
            if code != RUNNING {
                return Ok(code);
            }
            if now_ms().await.saturating_sub(start) >= limit {
                builtins::process::terminate(process).await?;
                let code = builtins::process::status(process).await?;
                return Ok(if code == RUNNING { TIMED_OUT } else { code });
            }
            crate::time::delay(poll).await?;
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
