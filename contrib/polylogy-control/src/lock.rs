//! The ledger lock and the external locks an accelerator class names.
//!
//! The ledger lock is an exclusive `flock` on `<state>/lock`. A class lists
//! the locks other tools on the node already take: a `flock` file, or a
//! directory taken by `mkdir` with an owner file inside. polylogy takes the
//! class locks for the span of each hardware change and drops them after.

use alloc::{format, string::String, vec::Vec};

use polylogy_graph::{ExternalLock, LockProtocol};
use wasm_direct_core::{
    builtins,
    error::ErrorKind,
    fd::{AsRawFd, IntoRawFd, OwnedFd},
    fs::FileOptions,
    path::PathBuf,
};

pub use crate::consts::lock::OWNER_FILE;
use crate::{
    attr,
    config::Config,
    consts::lock::{LOCK_EX, LOCK_NB},
    fault::{Result, bail},
};

/// A held lock; [`Held::release`] drops it.
#[derive(Debug)]
pub enum Held {
    Flock {
        path: String,
        fd: OwnedFd,
    },
    Mkdir {
        path: String,
    },
    /// A mkdir-protocol lock this owner already holds outside the ledger;
    /// its outer holder gives it back.
    Owned {
        path: String,
    },
}

impl Held {
    /// The path the lock sits on.
    pub fn path(&self) -> &str {
        match self {
            Self::Flock { path, .. }
            | Self::Mkdir { path, .. }
            | Self::Owned { path } => path,
        }
    }

    /// Drops the lock.
    pub async fn release(self) -> Result<()> {
        match self {
            Self::Flock { fd, .. } => {
                Ok(builtins::pipe::close(fd.into_raw_fd()).await?)
            }
            Self::Mkdir { path } => {
                for name in attr::names(&path).await.unwrap_or_default() {
                    if let Err(error) =
                        attr::unlink(&format!("{path}/{name}")).await
                    {
                        ::wasm_direct_core::tracing::warn!(
                            "failed to remove a lock entry: {error}"
                        );
                    }
                }
                attr::rmdir(&path).await
            }
            Self::Owned { .. } => Ok(()),
        }
    }
}

/// Takes an exclusive `flock`, waiting while another holder keeps it.
pub async fn flock(path: &str) -> Result<Held> {
    take_flock(path, LOCK_EX).await
}

/// Takes an exclusive `flock`, or answers `ResourceBusy` at once.
pub async fn try_flock(path: &str) -> Result<Held> {
    take_flock(path, LOCK_EX | LOCK_NB).await
}

async fn take_flock(path: &str, operation: i32) -> Result<Held> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        attr::mkdir(parent).await?;
    }
    let file = PathBuf::try_new(path)?;
    let options = FileOptions::default().create().read_write();
    let fd = builtins::fs::open_file(&file, options).await?;
    match builtins::fs::flock(fd.as_raw_fd(), operation).await {
        Ok(()) => Ok(Held::Flock {
            path: String::from(path),
            fd,
        }),
        Err(error) => {
            if let Err(error) = builtins::pipe::close(fd.into_raw_fd()).await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a lock descriptor: {error}"
                );
            }
            match error.kind() {
                ErrorKind::WouldBlock => {
                    bail!(ResourceBusy, "{path} is locked")
                }
                _ => Err(error.into()),
            }
        }
    }
}

/// Takes a mkdir-protocol lock and writes `owner` into it; an existing lock
/// of the same owner stays with its outer holder, and an existing lock of
/// another owner answers `ResourceBusy` with that owner's name.
pub async fn mkdir_lock(
    path: &str,
    owner_file: &str,
    owner: &str,
) -> Result<Held> {
    let dir = PathBuf::try_new(path)?;
    let owner_path = format!("{path}/{owner_file}");
    match builtins::fs::mkdir(&dir, 0o755, false).await {
        Ok(()) => {}
        Err(error) if *error.kind() == ErrorKind::AlreadyExists => {
            let holder = attr::text_opt(&owner_path).await?.unwrap_or_default();
            if holder == owner {
                return Ok(Held::Owned {
                    path: String::from(path),
                });
            }
            bail!(ResourceBusy, "{path} is held by {holder:?}");
        }
        Err(error) => return Err(error.into()),
    }
    attr::replace(&owner_path, owner.as_bytes()).await?;
    Ok(Held::Mkdir {
        path: String::from(path),
    })
}

/// Reads who holds a mkdir-protocol lock.
pub async fn mkdir_holder(
    path: &str,
    owner_file: &str,
) -> Result<Option<String>> {
    if !attr::exists(path).await {
        return Ok(None);
    }
    Ok(Some(
        attr::text_opt(&format!("{path}/{owner_file}"))
            .await?
            .unwrap_or_default(),
    ))
}

/// Takes one external lock at once, or answers `ResourceBusy`.
pub async fn take(lock: &ExternalLock, config: &Config) -> Result<Held> {
    match &lock.protocol {
        LockProtocol::Flock => try_flock(&lock.path).await,
        LockProtocol::Mkdir { owner_file } => {
            let owner_file = owner_file.as_deref().unwrap_or(OWNER_FILE);
            let owner = config.lock_owner().await?;
            mkdir_lock(&lock.path, owner_file, &owner).await
        }
    }
}

/// Takes every external lock, or none of them.
pub async fn take_all(
    locks: &[ExternalLock],
    config: &Config,
) -> Result<Vec<Held>> {
    let mut held = Vec::with_capacity(locks.len());
    for lock in locks {
        match take(lock, config).await {
            Ok(lock) => held.push(lock),
            Err(error) => {
                release_all(held).await;
                return Err(error);
            }
        }
    }
    Ok(held)
}

/// Drops every held lock in reverse order.
pub async fn release_all(held: Vec<Held>) {
    for lock in held.into_iter().rev() {
        if let Err(error) = lock.release().await {
            ::wasm_direct_core::tracing::warn!(
                "failed to release a lock: {error}"
            );
        }
    }
}

/// The ledger lock of one state directory.
pub async fn ledger(config: &Config) -> Result<Held> {
    flock(&config.state_path("lock")).await
}
