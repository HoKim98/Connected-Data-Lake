//! Type-preserving ownership of files produced by device compilers.

use ::core::marker::PhantomData;
use ::std::{
    fs,
    path::{Path, PathBuf},
};

use crate::{
    ProcessOutput,
    error::{Error, Result},
};

/// A nonempty artifact of compile-time kind `K`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact<K> {
    path: PathBuf,
    bytes: u64,
    kind: PhantomData<K>,
}

impl<K> Artifact<K> {
    /// Validates a pre-existing artifact before it reaches a runner.
    pub fn existing(path: &Path) -> Result<Self> {
        let metadata =
            fs::metadata(path).map_err(|error| Error::InputUnavailable {
                path: path.into(),
                kind: error.kind(),
            })?;
        if !metadata.is_file() {
            return Err(Error::InvalidRequest {
                detail: "an artifact must be a regular file",
            });
        }
        if metadata.len() == 0 {
            return Err(Error::EmptyOutput { path: path.into() });
        }
        Ok(Self {
            path: path.into(),
            bytes: metadata.len(),
            kind: PhantomData,
        })
    }

    /// The path whose contents were validated.
    #[inline]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The size observed when the artifact entered this type.
    #[inline]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

/// A produced artifact and the exact compiler process that made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildOutput<K> {
    pub artifact: Artifact<K>,
    pub process: ProcessOutput,
}

pub(crate) fn input(path: &Path) -> Result<()> {
    let metadata =
        fs::metadata(path).map_err(|error| Error::InputUnavailable {
            path: path.into(),
            kind: error.kind(),
        })?;
    if !metadata.is_file() {
        return Err(Error::InvalidRequest {
            detail: "a compiler input must be a regular file",
        });
    }
    Ok(())
}

pub(crate) fn destination(path: &Path) -> Result<()> {
    match fs::metadata(path) {
        Ok(_) => Err(Error::OutputAlreadyExists { path: path.into() }),
        Err(error) if error.kind() == ::std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::OutputUnavailable {
            path: path.into(),
            kind: error.kind(),
        }),
    }
}
