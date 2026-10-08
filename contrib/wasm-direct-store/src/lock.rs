//! Leases stored as Filesystem files under `locks/`. A lease names its owner
//! and an expiry; the lease of an owner that stops lapses after [`LEASE`].

use alloc::{format, string::String};
use core::time::Duration;

use serde_json::Value;
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    result::Result,
};

use wasm_direct_fs::Filesystem;

use crate::Volume;
use crate::consts::lock::LEASE;

async fn now() -> Result<i64> {
    Ok(builtins::clock::wall_clock_now().await?.as_millisecond())
}

async fn token() -> Result<String> {
    let mut random = [0u8; 32];
    builtins::clock::fill_random(&mut random).await?;
    Ok(crate::hex(&random))
}

fn missing(error: &wasm_direct_core::error::Error) -> bool {
    *error.kind() == ErrorKind::NotFound
}

enum Holder {
    Free(Option<String>),
    Held,
    Owned(String),
}

async fn holder(
    fs: Filesystem,
    name: &str,
    token: &str,
    now: i64,
) -> Result<Holder> {
    let (lease, object): (Value, String) = match fs.read_keyed(name).await {
        Ok((bytes, object)) => (
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            object,
        ),
        Err(error) if missing(&error) => return Ok(Holder::Free(None)),
        Err(error) => return Err(error),
    };
    if lease["token"].as_str() == Some(token) {
        return Ok(Holder::Owned(object));
    }
    if lease["expires"].as_i64().unwrap_or_default() > now {
        Ok(Holder::Held)
    } else {
        Ok(Holder::Free(Some(object)))
    }
}

/// Serializes one read, compare and publish sequence across instances.
pub struct Lock {
    fs: Filesystem,
    name: String,
    token: String,
}

impl Lock {
    /// Takes the lease of `path` on `volume`, retrying while another owner
    /// holds it.
    pub async fn acquire(volume: &Volume, path: &str) -> Result<Self> {
        Self::acquire_with_retries(volume, path, 64).await
    }

    /// Takes the lease of `path` on `volume` once, or answers `ResourceBusy`.
    pub async fn try_acquire(volume: &Volume, path: &str) -> Result<Self> {
        Self::acquire_with_retries(volume, path, 0).await
    }

    async fn acquire_with_retries(
        volume: &Volume,
        path: &str,
        maximum: usize,
    ) -> Result<Self> {
        let lock = Self {
            fs: volume.filesystem(),
            name: format!("locks/{}", volume.name(path)),
            token: token().await?,
        };
        let mut retries = 0;
        loop {
            let now = now().await?;
            if let Holder::Free(expected) =
                holder(lock.fs, &lock.name, &lock.token, now).await?
            {
                let body = format!(
                    "{{\"token\":\"{}\",\"expires\":{}}}",
                    lock.token,
                    now + LEASE
                );
                match lock
                    .fs
                    .write_if(&lock.name, body.as_bytes(), expected.as_deref())
                    .await
                {
                    Ok(_) => return Ok(lock),
                    Err(error) if *error.kind() == ErrorKind::ResourceBusy => {}
                    Err(error) => return Err(error),
                }
            }
            if retries == maximum {
                bail!(ResourceBusy, "lock admission retry limit");
            }
            retries += 1;
            builtins::time::sleep(Duration::from_millis(2)).await?;
        }
    }

    /// Removes the lease while this owner still holds it.
    pub async fn release(self) -> Result<()> {
        let now = now().await?;
        match holder(self.fs, &self.name, &self.token, now).await? {
            Holder::Owned(object) => {
                match self.fs.delete_if(&self.name, &object).await {
                    Err(error)
                        if missing(&error)
                            || *error.kind() == ErrorKind::ResourceBusy =>
                    {
                        Ok(())
                    }
                    other => other,
                }
            }
            Holder::Free(_) | Holder::Held => Ok(()),
        }
    }
}
