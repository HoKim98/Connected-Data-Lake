//! Process ownership over the existing eDMA process, file and timer operations.
//!
//! The controller's tool::run_all supplies the spawn/status/terminate/release
//! sequence. A service retains that sequence when its requesting future is
//! dropped, using the same local completion signal as the TLS writer lock.
//! Close the client and await Manager::serve before ending the Guest work.

use alloc::{
    borrow::Cow,
    boxed::Box,
    collections::VecDeque,
    format,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use core::{
    cell::{Cell, RefCell},
    pin::pin,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fs::{File, FileOptions},
    future::DynFuture,
    futures::{
        StreamExt,
        future::{Either, select},
        stream::FuturesUnordered,
    },
    path::PathBuf,
};

use crate::{model::Budget, sync::Signal};

mod execution;
mod stream;
mod target;
#[cfg(windows)]
pub mod windows;

pub use self::execution::{
    CommercialResult, ExecutionResult, commercial_wire_schema,
};
pub use self::stream::Receiver;

const RUNNING: i32 = -1;
const FRAME_LIMIT: u64 = 16 * 1024 * 1024;

/// Trusted adapter invocation. Tool requests enter through
/// execute/safe_process, which resolve the registry and directory grants
/// immediately before queuing.
#[derive(Clone)]
pub struct Command {
    pub program: String,
    pub arguments: Vec<String>,
    pub directory: String,
    pub input: Vec<u8>,
}

enum Plan {
    Command(Command),
    Execution(execution::Invocation),
    #[cfg(windows)]
    Sandbox(Command, windows::sandbox::Scope),
}

impl Plan {
    async fn prepare(&self, scratch: &Scratch) -> Result<Cow<'_, Command>> {
        match self {
            Self::Command(command) => Ok(Cow::Borrowed(command)),
            Self::Execution(invocation) => {
                Ok(Cow::Owned(invocation.prepare(scratch).await?))
            }
            #[cfg(windows)]
            Self::Sandbox(command, scope) => Ok(Cow::Owned(
                windows::sandbox::prepare(command, scope, scratch).await?,
            )),
        }
    }
}

pub struct Output {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

struct Job {
    command: Plan,
    authorization: Option<crate::policy::Invocation>,
    stream: Option<stream::Delivery>,
    budget: Budget,
    cancelled: Cell<bool>,
    expired: Cell<bool>,
    result: RefCell<Option<Result<Output>>>,
    signal: Signal,
}

impl Job {
    fn cancel(&self) {
        self.cancelled.set(true);
        self.signal.notify();
    }

    async fn check(&self) -> Result<Duration> {
        ensure!(!self.expired.get(), "Stage deadline exhausted");
        ensure!(!self.cancelled.get(), "Process request cancelled");
        Ok(self.budget.remaining().await?)
    }
}

#[derive(Default)]
struct Shared {
    closed: Cell<bool>,
    pending: RefCell<VecDeque<Rc<Job>>>,
    active: RefCell<Vec<Rc<Job>>>,
    cleanup_errors: RefCell<Vec<String>>,
    signal: Signal,
}

#[derive(Clone)]
pub struct Client(Rc<Shared>);

/// Dropping a request only signals cancellation. The manager retains the child
/// and performs the eDMA termination and release, including after shutdown.
struct Pending(Rc<Job>, Rc<Shared>);
impl Drop for Pending {
    fn drop(&mut self) {
        self.0.cancel();
        self.1.signal.notify();
    }
}

impl Client {
    pub async fn run(
        &self,
        command: Command,
        budget: Budget,
    ) -> Result<Output> {
        self.submit(command, budget, None).await
    }

    async fn submit(
        &self,
        command: Command,
        budget: Budget,
        authorization: Option<crate::policy::Invocation>,
    ) -> Result<Output> {
        self.request(
            Plan::Command(command),
            budget,
            authorization,
            None,
            &mut stream::Ignore,
        )
        .await
    }

    /// Deliver stdout while the process runs. Each chunk is acknowledged only
    /// after the receiver returns; stderr closes at the caller's byte limit.
    pub async fn stream(
        &self,
        command: Command,
        budget: Budget,
        stderr_limit: usize,
        receiver: &mut impl Receiver,
    ) -> Result<Output> {
        ensure!(
            stderr_limit > 0,
            "Process diagnostics limit must be positive"
        );
        self.request(
            Plan::Command(command),
            budget,
            None,
            Some(stderr_limit),
            receiver,
        )
        .await
    }

    async fn request(
        &self,
        command: Plan,
        budget: Budget,
        authorization: Option<crate::policy::Invocation>,
        stderr_limit: Option<usize>,
        receiver: &mut impl Receiver,
    ) -> Result<Output> {
        ensure!(!self.0.closed.get(), "Process manager is closed");
        let remaining = budget.remaining().await?;
        ensure!(!self.0.closed.get(), "Process manager is closed");
        let job = Rc::new(Job {
            command,
            authorization,
            stream: stderr_limit.map(stream::Delivery::new),
            budget,
            cancelled: Cell::new(false),
            expired: Cell::new(false),
            result: RefCell::new(None),
            signal: Signal::default(),
        });
        let _pending = Pending(job.clone(), self.0.clone());
        self.0.active.borrow_mut().push(job.clone());
        self.0.pending.borrow_mut().push_back(job.clone());
        self.0.signal.notify();
        let delivered = {
            let completed = pin!(async {
                let receive = pin!(stream::receive(&job, receiver));
                let cancelled = pin!(stream::interrupted(&job));
                match select(receive, cancelled).await {
                    Either::Left((result, _)) | Either::Right((result, _)) => {
                        result
                    }
                }
            });
            let timer = pin!(builtins::time::sleep(remaining));
            match select(completed, timer).await {
                Either::Left((result, _)) => result,
                Either::Right((timer, _)) => {
                    job.expired.set(true);
                    timer.map_err(anyhow::Error::from).and_then(|()| {
                        Err(anyhow::anyhow!("Stage deadline exhausted"))
                    })
                }
            }
        };
        if delivered.is_err() {
            job.cancel();
            self.0.signal.notify();
        }
        // Retire the receiver before waiting for cleanup. A stalled journal
        // write must not prevent the manager from reaping an expired child.
        let result = loop {
            let generation = job.signal.generation();
            if let Some(result) = job.result.borrow_mut().take() {
                break result;
            }
            job.signal.changed(generation).await;
        };
        delivered?;
        result
    }

    /// Stop admitting work and cancel outstanding requests. Await the manager's
    /// serve future afterwards; completion acknowledges all child/file cleanup.
    pub fn close(&self) {
        self.0.closed.set(true);
        for job in self.0.active.borrow().iter() {
            job.cancel();
        }
        self.0.signal.notify();
    }
}

pub struct Manager {
    shared: Rc<Shared>,
    scratch: String,
    concurrency: usize,
    poll: Duration,
}

impl Manager {
    pub fn new(
        scratch: String,
        concurrency: usize,
        poll: Duration,
    ) -> Result<(Self, Client)> {
        cfg_select! {
            windows => {
                ensure!(
                    windows::absolute(&scratch),
                    "Process scratch must be an absolute Windows path"
                );
            }
            _ => {
                ensure!(
                    scratch.starts_with('/') && !scratch.contains('\0'),
                    "Process scratch must be an absolute Unix path"
                );
            }
        }
        ensure!(
            concurrency > 0 && !poll.is_zero(),
            "Process limits must be positive"
        );
        let shared = Rc::new(Shared::default());
        let client = Client(shared.clone());
        Ok((
            Self {
                shared,
                scratch,
                concurrency,
                poll,
            },
            client,
        ))
    }

    pub async fn serve(self) -> Result<()> {
        let mut running = FuturesUnordered::<DynFuture<'static, ()>>::new();
        #[cfg(windows)]
        {
            let shared = self.shared.clone();
            let scratch = self.scratch.clone();
            running.push(Box::pin(wasm_direct_core::future::spawn_local(
                async move {
                    if let Err(error) =
                        windows::sandbox::recover(&scratch).await
                    {
                        shared
                            .cleanup_errors
                            .borrow_mut()
                            .push(error.to_string());
                    }
                },
            )));
        }
        loop {
            let generation = self.shared.signal.generation();
            // Retire abandoned/expired queued requests without waiting for a
            // running process to relinquish its concurrency slot.
            let queued = self.shared.pending.borrow().len();
            for _ in 0..queued {
                let job = self.shared.pending.borrow_mut().pop_front().unwrap();
                if job.cancelled.get() {
                    *job.result.borrow_mut() =
                        Some(Err(anyhow::anyhow!(if job.expired.get() {
                            "Stage deadline exhausted"
                        } else {
                            "Process request cancelled"
                        })));
                    self.shared
                        .active
                        .borrow_mut()
                        .retain(|other| !Rc::ptr_eq(other, &job));
                    job.signal.notify();
                } else {
                    self.shared.pending.borrow_mut().push_back(job);
                }
            }
            while running.len() < self.concurrency {
                let Some(job) = self.shared.pending.borrow_mut().pop_front()
                else {
                    break;
                };
                let shared = self.shared.clone();
                let scratch = self.scratch.clone();
                let poll = self.poll;
                let work = async move {
                    let result = run(&shared, &job, &scratch, poll).await;
                    *job.result.borrow_mut() = Some(result);
                    shared
                        .active
                        .borrow_mut()
                        .retain(|other| !Rc::ptr_eq(other, &job));
                    job.signal.notify();
                };
                // controller/filesystem.rs: native eDMA operations belong to
                // their own core work, including cancellation and cleanup.
                running.push(Box::pin(cfg_select! {
                    windows => wasm_direct_core::future::spawn_local(work),
                    _ => work,
                }));
            }
            if running.is_empty() {
                if self.shared.closed.get() {
                    break;
                }
                self.shared.signal.changed(generation).await;
            } else {
                let changed = pin!(self.shared.signal.changed(generation));
                let next = pin!(running.next());
                select(next, changed).await;
            }
        }
        let errors = self.shared.cleanup_errors.borrow();
        ensure!(
            errors.is_empty(),
            "Process cleanup failed: {}",
            errors.join("; ")
        );
        Ok(())
    }
}

struct Scratch {
    directory: PathBuf,
    input: PathBuf,
    stdout: PathBuf,
    stderr: PathBuf,
    #[cfg(windows)]
    sandbox: RefCell<Option<windows::sandbox::Scope>>,
    #[cfg(windows)]
    sandbox_job: RefCell<Option<windows::Handle>>,
    #[cfg(windows)]
    owner: RefCell<Option<File>>,
}

impl Scratch {
    fn at(directory: PathBuf) -> Result<Self> {
        let input = directory.join("stdin");
        let stdout = directory.join("stdout");
        let stderr = directory.join("stderr");
        Ok(Self {
            directory,
            input,
            stdout,
            stderr,
            #[cfg(windows)]
            sandbox: RefCell::new(None),
            #[cfg(windows)]
            sandbox_job: RefCell::new(None),
            #[cfg(windows)]
            owner: RefCell::new(None),
        })
    }

    fn file(&self, name: &str) -> Result<PathBuf> {
        Ok(PathBuf::try_from(
            format!("{}/{name}", self.directory.to_string()).as_str(),
        )?)
    }

    async fn write(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let file = File::create(&self.file(name)?, false).await?;
        let written = file.write_all(bytes).await;
        let closed = file.close().await;
        ensure!(written? == bytes.len() as u64, "Short process input write");
        closed?;
        Ok(())
    }

    async fn create(base: &str) -> Result<Self> {
        // Private parent and an unpredictable directory owned by this request.
        let parent = PathBuf::try_from(base)?;
        let create = cfg_select! {
            windows => {
                match builtins::fs::statx(&parent).await {
                    Ok(metadata) => {
                        // A sandbox can expose its temporary directory without
                        // its ancestors. Reuse that existing directory through
                        // eDMA.
                        let directory = if metadata.is_symlink() {
                            let file = File::open(
                                &parent,
                                FileOptions::default().read_only(),
                            )
                            .await?;
                            let directory = file.metadata.is_dir();
                            file.close().await?;
                            directory
                        } else {
                            metadata.is_dir()
                        };
                        ensure!(
                            directory,
                            "Process scratch root is not a directory"
                        );
                        false
                    }
                    Err(error) if *error.kind() == ErrorKind::NotFound => true,
                    Err(error) => return Err(error.into()),
                }
            }
            _ => true,
        };
        if create {
            builtins::fs::mkdir(&parent, 0o700, true).await?;
        }
        loop {
            let mut random = [0; 16];
            builtins::clock::fill_random(&mut random).await?;
            let tag: String =
                random.iter().map(|byte| format!("{byte:02x}")).collect();
            let directory = format!("{base}/{tag}");
            let path = PathBuf::try_from(directory.as_str())?;
            match builtins::fs::mkdir(&path, 0o700, false).await {
                Err(error) if *error.kind() == ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(error) => return Err(error.into()),
                Ok(()) => return Self::at(path),
            }
        }
    }

    async fn remove(&self) -> Result<()> {
        let removed = self.remove_files().await;
        #[cfg(windows)]
        let owner = self.owner.borrow_mut().take();
        #[cfg(windows)]
        let closed = match owner {
            Some(owner) => owner.close().await,
            None => Ok(()),
        };
        removed?;
        #[cfg(windows)]
        closed?;
        Ok(())
    }

    async fn remove_files(&self) -> Result<()> {
        // Try every entry even if one removal fails. Never hide a cleanup
        // error.
        #[cfg(windows)]
        let sandbox_cleanup = if self.sandbox.borrow().is_some() {
            windows::sandbox::cleanup(self).await
        } else {
            Ok(())
        };
        // Retain the launch record if OS policy/profile cleanup fails.
        #[cfg(windows)]
        sandbox_cleanup?;
        let mut failed = None;
        for name in [
            "stdout",
            "stderr",
            "wire-schema",
            "safe-context",
            "setup.stdout",
            "setup.stderr",
            "cleanup.stdout",
            "cleanup.stderr",
        ] {
            if let Err(error) = builtins::fs::unlink(&self.file(name)?).await
                && *error.kind() != ErrorKind::NotFound
            {
                failed.get_or_insert(error);
            }
        }
        if let Some(error) = failed {
            return Err(error.into());
        }
        // Keep the launch, input and recovery lease until the output files
        // are gone. A transient sharing violation must remain recoverable.
        for name in [
            "launch",
            "stdin",
            #[cfg(windows)]
            ".modec-ready",
            #[cfg(windows)]
            ".modec-owner",
        ] {
            if let Err(error) = builtins::fs::unlink(&self.file(name)?).await
                && *error.kind() != ErrorKind::NotFound
            {
                return Err(error.into());
            }
        }
        Ok(builtins::fs::rmdir(&self.directory).await?)
    }
}

async fn run(
    shared: &Shared,
    job: &Job,
    base: &str,
    poll: Duration,
) -> Result<Output> {
    job.check().await?;
    let scratch = Scratch::create(base).await?;
    let result = async {
        let command = job.command.prepare(&scratch).await?;
        execute(shared, job, &command, &scratch, poll).await
    }
    .await;
    if let Err(error) = scratch.remove().await {
        shared.cleanup_errors.borrow_mut().push(error.to_string());
        return Err(error.context("Process scratch cleanup"));
    }
    result
}

async fn execute(
    shared: &Shared,
    job: &Job,
    command: &Command,
    scratch: &Scratch,
    poll: Duration,
) -> Result<Output> {
    // File::write_all and explicit close mirror the core's copy_to sequence.
    scratch.write("stdin", command.input.as_slice()).await?;
    if let Some(authorization) = &job.authorization {
        authorization.check().await?;
    }
    job.check().await?;

    if job.stream.is_some() {
        return stream::execute(shared, job, command, scratch, poll).await;
    }
    let handle =
        spawn(command, scratch, &scratch.stdout, &scratch.stderr, poll).await?;
    let result = monitor(job, handle, scratch, poll).await;
    release(shared, handle).await?;
    let code = result?;
    let stdout = frame(&scratch.stdout).await?;
    let stderr = cfg_select! {
        windows => match frame(&scratch.stderr).await? {
            stderr if stderr.is_empty() && code != 0 => {
                frame(&scratch.file("setup.stderr")?).await?
            }
            stderr => stderr,
        },
        _ => frame(&scratch.stderr).await?,
    };
    job.check().await?;
    Ok(Output {
        code,
        stdout,
        stderr,
    })
}

async fn spawn(
    command: &Command,
    scratch: &Scratch,
    stdout: &wasm_direct_core::path::Path,
    stderr: &wasm_direct_core::path::Path,
    _poll: Duration,
) -> Result<u64> {
    cfg_select! {
        windows => {
            windows::spawn(command, scratch, stdout, stderr, _poll).await
        }
        _ => {
            // Process Spawn has null stdin. The fixed bridge only redirects its
            // first argument and execs the remaining argv. Input/arguments are
            // never code.
            let mut arguments = vec![
                "-c".to_string(),
                "input=$1; shift; exec \"$@\" < \"$input\"".to_string(),
                "modec-stdin".to_string(),
                scratch.input.to_string(),
                command.program.clone(),
            ];
            arguments.extend(command.arguments.iter().cloned());
            let arguments: Vec<_> =
                arguments.iter().map(String::as_str).collect();
            // Preserve /bin/sh on hosts that provide it, including macOS. An
            // /usr-only sandbox can omit /bin; resolve its shell inside the
            // existing grant.
            let shell =
                match builtins::fs::statx(&PathBuf::try_from("/bin/sh")?).await
                {
                    Ok(_) => "/bin/sh",
                    Err(error) if *error.kind() == ErrorKind::NotFound => {
                        "/usr/bin/sh"
                    }
                    Err(error) => return Err(error.into()),
                };
            Ok(builtins::process::spawn(
                shell,
                &arguments,
                &command.directory,
                stdout,
                stderr,
            )
            .await?)
        }
    }
}

async fn release(shared: &Shared, handle: u64) -> Result<()> {
    let terminated = builtins::process::terminate(handle).await;
    let released = builtins::process::release(handle).await;
    for result in [&terminated, &released] {
        if let Err(error) = result {
            shared.cleanup_errors.borrow_mut().push(error.to_string());
        }
    }
    terminated.context("Process termination")?;
    released.context("Process handle release")?;
    Ok(())
}

async fn monitor(
    job: &Job,
    handle: u64,
    scratch: &Scratch,
    poll: Duration,
) -> Result<i32> {
    loop {
        let generation = job.signal.generation();
        let remaining = job.check().await?;
        let code = builtins::process::status(handle).await?;
        for path in [&scratch.stdout, &scratch.stderr] {
            ensure!(
                builtins::fs::statx(path).await?.size <= FRAME_LIMIT,
                "Protocol output exceeds the frame limit"
            );
        }
        if code != RUNNING {
            return Ok(code);
        }
        let timer = pin!(builtins::time::sleep(poll.min(remaining)));
        let cancelled = pin!(job.signal.changed(generation));
        if let Either::Left((result, _)) = select(timer, cancelled).await {
            result?;
        }
    }
}

async fn frame(path: &wasm_direct_core::path::Path) -> Result<Vec<u8>> {
    let file = File::open(path, FileOptions::default().read_only()).await?;
    let result = if file.metadata.size <= FRAME_LIMIT {
        file.read().await.map_err(anyhow::Error::from)
    } else {
        Err(anyhow::anyhow!("Protocol output exceeds the frame limit"))
    };
    let closed = file.close().await;
    let bytes = result?;
    closed?;
    Ok(bytes)
}
