//! Original serialport setup; PCM transfers use the existing eDMA pipe work.

use alloc::{ffi::CString, vec::Vec};

use anyhow::{Result, ensure};
use wasm_direct_core::{
    builtins,
    error::{ErrorKind, bail},
    fd::{AsRawFd, FromRawFd, OwnedFd},
    result::Result as IoResult,
};

use crate::consts::audio::serial;

use super::{Binding, Port};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

pub struct Serial {
    fd: Option<OwnedFd>,
    exclusive: bool,
}

impl Serial {
    pub async fn open(binding: &Binding) -> Result<Self> {
        // Validate
        binding.validate()?;
        Self::open_device(&binding.port, binding.baud).await
    }

    /// AT and PCM endpoints use the original serialport 8N1 configuration.
    pub async fn open_device(path: &str, baud: u32) -> Result<Self> {
        ensure!(
            path.starts_with("/dev/") && baud > 0,
            "Native serial device and baud rate required"
        );
        let path = CString::new(path.as_bytes())?;

        // Open without waiting for a carrier or taking the controlling tty.
        // Device flags follow serialport::TTYPort::open. The descriptor stays
        // nonblocking; existing eDMA work owns every data readiness wait.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                serial::O_RDWR
                    | serial::O_NOCTTY
                    | serial::O_NONBLOCK
                    | serial::O_CLOEXEC,
            )
        };
        ensure!(fd >= 0, "Serial port could not be opened");
        let mut port = Self {
            fd: Some(unsafe { OwnedFd::from_raw_fd(fd)? }),
            exclusive: false,
        };
        let result = async {
            // Lock before changing the device. A live original worker keeps
            // its flock and its settings if an overlapping open is attempted.
            ensure!(
                unsafe { libc::flock(fd, serial::LOCK_EX | serial::LOCK_NB) }
                    == 0,
                "Serial port is already reserved"
            );
            ensure!(
                unsafe { libc::ioctl(fd, serial::TIOCEXCL as _) } == 0,
                "Serial port could not be reserved"
            );
            port.exclusive = true;

            cfg_select! {
                target_os = "linux" => linux::configure(fd, baud),
                target_os = "macos" => macos::configure(fd, baud),
            }
        }
        .await;
        if let Err(error) = result {
            if let Err(error) = port.close().await {
                ::wasm_direct_core::tracing::warn!(
                    "failed to close a serial port: {error}"
                );
            }
            return Err(error);
        }
        Ok(port)
    }

    fn release(&mut self) {
        if self.exclusive {
            if let Some(fd) = &self.fd {
                // serialport::TTYPort's exclusive-mode release, before close.
                unsafe { libc::ioctl(fd.as_raw_fd(), serial::TIOCNXCL as _) };
            }
            self.exclusive = false;
        }
    }
}

impl Port for Serial {
    async fn read(&self, bytes: &mut Vec<u8>, count: u64) -> IoResult<u64> {
        // Partial transfer completes at the first received bytes. A 4096-byte
        // full transfer would conceal short PCM packets until its deadline.
        builtins::pipe::read(
            self.fd.as_ref().unwrap().as_raw_fd(),
            bytes,
            count,
            true,
        )
        .await
    }

    async fn write(&self, bytes: &[u8]) -> IoResult<()> {
        let fd = self.fd.as_ref().unwrap().as_raw_fd();
        let mut rest = bytes;
        while !rest.is_empty() {
            let count =
                builtins::pipe::write(rest, fd, rest.len() as u64, false)
                    .await?;
            if count == 0 {
                return Err(ErrorKind::WriteZero.into());
            }
            rest = &rest[count as usize..];
        }
        Ok(())
    }

    async fn clear_input(&self) -> IoResult<()> {
        let fd = self.fd.as_ref().unwrap().as_raw_fd();
        if unsafe { libc::tcflush(fd, serial::TCIFLUSH) } != 0 {
            bail!(Other, "Serial input could not be cleared");
        }
        Ok(())
    }

    async fn close(mut self) -> IoResult<()> {
        self.release();
        self.fd.take().unwrap().close().await
    }
}

impl Drop for Serial {
    fn drop(&mut self) {
        self.release();
    }
}
