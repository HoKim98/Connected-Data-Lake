//! Incremental process output through the core's File Open/Pipe Read/Close.
//!
//! Process Spawn opens the two named pipes as the child's writers. Read/write
//! anchors let these opens complete before dedicated readers assume ownership
//! of EOF. The process service explicitly closes every descriptor.

#[cfg(not(windows))]
use wasm_direct_core::fd::IntoRawFd;
use wasm_direct_core::fd::RawFd;

use crate::consts::process::stream::CHUNK;

use super::*;

/// Returning acknowledges consumption, including any durable trace write.
#[allow(async_fn_in_trait)]
pub trait Receiver {
    async fn receive(&mut self, bytes: &[u8]) -> Result<()>;

    /// EOF is acknowledged independently of process exit. A final record may
    /// itself provide the acknowledgement that permits the process to exit.
    async fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}

pub(super) struct Ignore;
impl Receiver for Ignore {
    async fn receive(&mut self, _: &[u8]) -> Result<()> {
        anyhow::bail!("Unexpected streamed process output")
    }
}

pub(super) struct Delivery {
    limit: usize,
    bytes: RefCell<Option<Message>>,
    acknowledged: Cell<bool>,
}

enum Message {
    Bytes(Vec<u8>),
    End,
}

impl Delivery {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: RefCell::new(None),
            acknowledged: Cell::new(true),
        }
    }
}

pub(super) async fn receive(
    job: &Job,
    receiver: &mut impl Receiver,
) -> Result<()> {
    loop {
        let generation = job.signal.generation();
        if let Some(delivery) = &job.stream {
            let bytes = delivery.bytes.borrow_mut().take();
            if let Some(message) = bytes {
                match message {
                    Message::Bytes(bytes) => receiver.receive(&bytes).await?,
                    Message::End => receiver.finish().await?,
                }
                delivery.acknowledged.set(true);
                job.signal.notify();
                continue;
            }
        }
        if job.result.borrow().is_some() {
            return Ok(());
        }
        job.signal.changed(generation).await;
    }
}

pub(super) async fn interrupted(job: &Job) -> Result<()> {
    loop {
        let generation = job.signal.generation();
        ensure!(!job.cancelled.get(), "Process request cancelled");
        job.signal.changed(generation).await;
    }
}

#[derive(Default)]
struct Pipes {
    readers: [Option<RawFd>; 2],
    writers: [Option<RawFd>; 2],
}

impl Pipes {
    #[cfg(not(windows))]
    async fn open(
        &mut self,
        shared: &Shared,
        job: &Job,
        scratch: &Scratch,
        poll: Duration,
    ) -> Result<()> {
        let stdout = scratch.stdout.to_string();
        let stderr = scratch.stderr.to_string();
        let mkfifo = programs::system_program("mkfifo")
            .context("No mkfifo on the system executable search path")?;
        let handle = builtins::process::spawn(
            &mkfifo,
            &["-m", "600", "--", &stdout, &stderr],
            "/",
            &scratch.file("setup.stdout")?,
            &scratch.file("setup.stderr")?,
        )
        .await?;
        let result = status(job, handle, poll).await;
        release(shared, handle).await?;
        ensure!(
            result? == 0,
            "Process pipe creation failed: {}",
            String::from_utf8_lossy(
                &frame(&scratch.file("setup.stderr")?).await?
            )
        );
        for (index, path) in
            [&scratch.stdout, &scratch.stderr].into_iter().enumerate()
        {
            let file =
                File::open(path, FileOptions::default().read_write()).await?;
            self.writers[index] = Some(file.fd.into_raw_fd());
        }
        Ok(())
    }

    #[cfg(not(windows))]
    async fn readers(&mut self, scratch: &Scratch) -> Result<()> {
        for (index, path) in
            [&scratch.stdout, &scratch.stderr].into_iter().enumerate()
        {
            let file =
                File::open(path, FileOptions::default().read_only()).await?;
            self.readers[index] = Some(file.fd.into_raw_fd());
        }
        Ok(())
    }

    async fn close(shared: &Shared, fd: &mut Option<RawFd>) -> Result<()> {
        if let Some(fd) = fd.take()
            && let Err(error) = builtins::pipe::close(fd).await
        {
            shared.cleanup_errors.borrow_mut().push(error.to_string());
            return Err(error.into());
        }
        Ok(())
    }

    async fn close_writers(&mut self, shared: &Shared) -> Result<()> {
        let mut failed = None;
        for fd in &mut self.writers {
            if let Err(error) = Self::close(shared, fd).await {
                failed.get_or_insert(error);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    async fn close_all(&mut self, shared: &Shared) -> Result<()> {
        let mut failed = self.close_writers(shared).await.err();
        for fd in &mut self.readers {
            if let Err(error) = Self::close(shared, fd).await {
                failed.get_or_insert(error);
            }
        }
        failed.map_or(Ok(()), Err)
    }
}

pub(super) async fn execute(
    shared: &Shared,
    job: &Job,
    command: &Command,
    scratch: &Scratch,
    poll: Duration,
) -> Result<Output> {
    let mut pipes = Pipes::default();
    let mut child = None;
    let result = async {
        #[cfg(not(windows))]
        pipes.open(shared, job, scratch, poll).await?;
        job.check().await?;
        let handle = cfg_select! {
            windows => {
                spawn(
                    command,
                    scratch,
                    &windows::pipe(scratch, "stdout")?,
                    &windows::pipe(scratch, "stderr")?,
                    poll,
                )
                .await?
            }
            _ => {
                spawn(command, scratch, &scratch.stdout, &scratch.stderr, poll)
                    .await?
            }
        };
        child = Some(handle);
        cfg_select! {
            windows => {
                for (index, name) in
                    ["stdout", "stderr"].into_iter().enumerate()
                {
                    pipes.readers[index] = Some(
                        windows::reader(scratch, name, job, handle, poll)
                            .await?,
                    );
                }
            }
            _ => {
                pipes.readers(scratch).await?;
            }
        }
        // The child's duplicated writers now own EOF. Close operations are
        // never raced against cancellation, so each descriptor closes once.
        pipes.close_writers(shared).await?;
        monitor(shared, job, handle, &mut pipes, poll).await
    }
    .await;

    // Reads and callbacks have retired before these ownership releases.
    let released = if let Some(handle) = child {
        release(shared, handle).await
    } else {
        Ok(())
    };
    let closed = pipes.close_all(shared).await;
    released?;
    closed?;
    result
}

enum Event {
    Output(Result<()>),
    Diagnostics(Result<Vec<u8>>),
    Status(Result<i32>),
    Cancelled(Result<()>),
}

async fn monitor(
    shared: &Shared,
    job: &Job,
    handle: u64,
    pipes: &mut Pipes,
    poll: Duration,
) -> Result<Output> {
    let stdout = pipes.readers[0].unwrap();
    let stderr = pipes.readers[1].unwrap();
    let mut pending = FuturesUnordered::<DynFuture<'_, Event>>::new();
    pending.push(Box::pin(async { Event::Output(output(job, stdout).await) }));
    pending.push(Box::pin(async {
        Event::Diagnostics(
            diagnostics(stderr, job.stream.as_ref().unwrap().limit).await,
        )
    }));
    pending.push(Box::pin(async {
        Event::Status(status(job, handle, poll).await)
    }));
    pending.push(Box::pin(async { Event::Cancelled(cancelled(job).await) }));
    let mut code = None;
    let mut stderr = None;
    let mut output_done = false;
    loop {
        match pending
            .next()
            .await
            .expect("Cancellation remains registered")
        {
            Event::Output(result) => {
                result?;
                Pipes::close(shared, &mut pipes.readers[0]).await?;
                output_done = true;
            }
            Event::Diagnostics(result) => {
                // Match the original take(1 MiB): close the pipe at its bound,
                // including when the child continues writing diagnostics.
                Pipes::close(shared, &mut pipes.readers[1]).await?;
                stderr = Some(result?);
            }
            Event::Status(result) => code = Some(result?),
            Event::Cancelled(result) => {
                result?;
                unreachable!();
            }
        }
        if output_done && code.is_some() && stderr.is_some() {
            job.check().await?;
            return Ok(Output {
                code: code.unwrap(),
                stdout: Vec::new(),
                stderr: stderr.unwrap(),
            });
        }
    }
}

async fn output(job: &Job, fd: RawFd) -> Result<()> {
    let delivery = job.stream.as_ref().unwrap();
    loop {
        let mut bytes = Vec::new();
        let ended =
            builtins::pipe::read(fd, &mut bytes, CHUNK, true).await? == 0;
        delivery.acknowledged.set(false);
        *delivery.bytes.borrow_mut() = Some(if ended {
            Message::End
        } else {
            Message::Bytes(bytes)
        });
        job.signal.notify();
        loop {
            let generation = job.signal.generation();
            job.check().await?;
            if delivery.acknowledged.get() {
                break;
            }
            job.signal.changed(generation).await;
        }
        if ended {
            return Ok(());
        }
    }
}

async fn diagnostics(fd: RawFd, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while bytes.len() < limit {
        let count = CHUNK.min((limit - bytes.len()) as u64);
        if builtins::pipe::read(fd, &mut bytes, count, true).await? == 0 {
            break;
        }
    }
    Ok(bytes)
}

async fn status(job: &Job, handle: u64, poll: Duration) -> Result<i32> {
    loop {
        let remaining = job.check().await?;
        let code = builtins::process::status(handle).await?;
        if code != RUNNING {
            return Ok(code);
        }
        builtins::time::sleep(poll.min(remaining)).await?;
    }
}

async fn cancelled(job: &Job) -> Result<()> {
    loop {
        let generation = job.signal.generation();
        let remaining = job.check().await?;
        let timer = pin!(builtins::time::sleep(remaining));
        let changed = pin!(job.signal.changed(generation));
        if let Either::Left((result, _)) = select(timer, changed).await {
            result?;
            anyhow::bail!("Stage deadline exhausted");
        }
    }
}
