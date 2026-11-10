//! Staged files: written in full under a `.<stem>.tmp` name, made durable
//! by the barrier of their batch ([`settle`]) or right after their write,
//! then published with one rename each. One batch draws one random token,
//! and each of its files takes the stem `<token><kind><index>`.

use alloc::{format, string::String, vec::Vec};

use wasm_direct_core::{
    builtins,
    error::{Error, ErrorKind, bail},
    fd::{IntoRawFd, RawFd},
    fs::FileOptions,
    futures::{StreamExt, future::join},
    result::Result,
};

use crate::consts::stage::BARRIER;
use crate::{layout, side::Ordered};

/// The stem of file `index` of kind `kind` (`o` for an object, `r` for a
/// row) in the batch of `token`.
pub(crate) fn stem(token: &str, kind: char, index: usize) -> String {
    format!("{token}{kind}{index}")
}

/// What a staged file does with its descriptor once its bytes stand.
#[derive(Copy, Clone, PartialEq, Eq)]
pub(crate) enum Hold {
    /// Keeps it open for the barrier of its batch.
    Open,
    /// Makes the bytes durable at once and closes it, so a large batch
    /// holds a bounded count of descriptors.
    Synced,
    /// Closes it: the file publishes by its rename alone.
    Closed,
}

/// One staged file. A file the batch keeps open carries its descriptor up
/// to the barrier; a synced one reaches the barrier durable already.
pub(crate) struct Staged {
    pub(crate) path: String,
    fd: Option<RawFd>,
    synced: bool,
}

impl Staged {
    /// Creates `<directory>/.<stem>.tmp` for writing; a missing directory
    /// comes into being first.
    pub(crate) async fn create(directory: &str, stem: &str) -> Result<Self> {
        let path = format!("{directory}/.{stem}.tmp");
        let target = layout::path(&path)?;
        let options = FileOptions::default().create().write_only();
        let fd = match builtins::fs::open_file(&target, options).await {
            Err(error) if layout::missing(&error) => {
                layout::mkdir(directory).await?;
                builtins::fs::open_file(&target, options).await?
            }
            opened => opened?,
        };
        Ok(Self {
            path,
            fd: Some(fd.into_raw_fd()),
            synced: false,
        })
    }

    /// Creates a staged file holding `bytes` and treats its descriptor as
    /// `hold` says.
    pub(crate) async fn write(
        directory: &str,
        stem: &str,
        bytes: &[u8],
        hold: Hold,
    ) -> Result<Self> {
        let mut staged = Self::create(directory, stem).await?;
        let written = async {
            staged.write_at(0, bytes).await?;
            match hold {
                Hold::Open => {}
                Hold::Synced => {
                    staged.sync().await?;
                    staged.synced = true;
                    staged.close().await?;
                }
                Hold::Closed => staged.close().await?,
            }
            Ok::<_, Error>(())
        }
        .await;
        if let Err(error) = written {
            staged.discard().await;
            return Err(error);
        }
        Ok(staged)
    }

    /// Writes all of `bytes` at `offset`.
    pub(crate) async fn write_at(
        &self,
        offset: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let Some(fd) = self.fd else {
            bail!(InvalidInput, "staged file closed");
        };
        let mut rest = bytes;
        let mut position = offset;
        while !rest.is_empty() {
            let at =
                i64::try_from(position).map_err(|_| ErrorKind::InvalidInput)?;
            let count = u64::try_from(rest.len()).unwrap_or(u64::MAX);
            let written =
                builtins::pipe::pwrite(rest, fd, at, count, false).await?;
            let Some(next) = usize::try_from(written)
                .ok()
                .filter(|written| *written > 0)
                .and_then(|written| rest.get(written..))
            else {
                bail!(WriteZero, "incomplete file write");
            };
            rest = next;
            position += written;
        }
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        match self.fd.take() {
            Some(fd) => builtins::pipe::close(fd).await,
            None => Ok(()),
        }
    }

    /// Makes the staged bytes durable through the kept descriptor; a synced
    /// file stands durable already.
    async fn sync(&self) -> Result<()> {
        match self.fd {
            _ if self.synced => Ok(()),
            Some(fd) => builtins::fs::fsync(fd).await,
            None => {
                bail!(InvalidInput, "staged file closed before its barrier")
            }
        }
    }

    /// Closes and removes the staged file.
    pub(crate) async fn discard(mut self) {
        if let Err(error) = self.close().await {
            ::wasm_direct_core::tracing::warn!(
                "failed to close a staged file: {error}"
            );
        }
        if let Ok(path) = layout::path(&self.path) {
            if let Err(error) = builtins::fs::unlink(&path).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to remove a staged file: {error}"
                );
            }
        }
    }

    /// Moves the durable file over `destination` with one rename, its
    /// descriptor closing side by side; a missing destination directory
    /// comes into being first. A failed publish removes the staged file.
    pub(crate) async fn publish(mut self, destination: &str) -> Result<()> {
        let fd = self.fd.take();
        let closing = async move {
            match fd {
                Some(fd) => builtins::pipe::close(fd).await,
                None => Ok(()),
            }
        };
        let moving = async {
            match layout::relocate(&self.path, destination).await {
                Err(error) if layout::missing(&error) => {
                    layout::mkdir(
                        destination
                            .rsplit_once('/')
                            .map_or(destination, |(parent, _)| parent),
                    )
                    .await?;
                    layout::relocate(&self.path, destination).await
                }
                moved => moved,
            }
        };
        let (closed, moved) = join(closing, moving).await;
        let result = moved.and(closed);
        if result.is_err() {
            self.discard().await;
        }
        result
    }
}

/// The barrier of one batch: the fsyncs of every staged file it kept open
/// go out side by side, at most [`BARRIER`] at once, so the journal commits
/// the batch together. Answers the first error.
pub(crate) async fn settle<'a, I>(files: I) -> Result<()>
where
    I: Iterator<Item = &'a Staged> + Unpin,
{
    let outcomes: Vec<Result<()>> = Ordered::new(
        files.filter(|staged| !staged.synced).map(Staged::sync),
        BARRIER,
    )
    .collect()
    .await;
    outcomes.into_iter().collect()
}

/// The values of `outcomes` in order beside the first error among them.
pub(crate) fn split<T>(
    outcomes: impl IntoIterator<Item = Result<T>>,
) -> (Vec<T>, Option<Error>) {
    let mut values = Vec::new();
    let mut failure = None;
    for outcome in outcomes {
        match outcome {
            Ok(value) => values.push(value),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    (values, failure)
}

/// Awaits `futures` side by side, at most `width` at once, and answers
/// every output in order.
pub(crate) async fn side<I>(
    futures: I,
    width: usize,
) -> Vec<<I::Item as core::future::Future>::Output>
where
    I: Iterator + Unpin,
    I::Item: core::future::Future,
{
    Ordered::new(futures, width).collect().await
}
